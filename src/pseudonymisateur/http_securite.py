"""Sécurité HTTP (anti-CSRF, en-têtes OWASP) et décodage borné des requêtes."""

from __future__ import annotations

import base64
import binascii
import json
import logging
import secrets
import zlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

from pydantic import ValidationError
from starlette.datastructures import FormData, UploadFile
from starlette.exceptions import HTTPException
from starlette.formparsers import MultiPartException
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

from pseudonymisateur import config
from pseudonymisateur.modeles import DocumentExtrait

logger = logging.getLogger(__name__)

_TAILLE_CHUNK_UPLOAD = 64 * 1024
_TAILLE_MAX_DOC_SERIALISE = 50 * 1024 * 1024
_MARGE_MULTIPART_OCTETS = 2 * 1024 * 1024
_NB_MAX_CHAMPS_FORMULAIRE = 10_000
_METHODES_MUTATRICES = frozenset({"POST", "PUT", "DELETE", "PATCH"})
NOM_COOKIE_SESSION_DESKTOP = "pseudo_session_locale"
_ROUTES_PUBLIQUES_DESKTOP = frozenset({"/sante", "/favicon.ico", "/session/demarrer"})
_HOTES_LOCAUX_DESKTOP = frozenset({"127.0.0.1", "localhost"})
_CSP_STRICTE = (
    "default-src 'none'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


def est_requete_csrf_suspecte(request: Request) -> bool:
    """Vérifie Sec-Fetch-Site et Origin sur les requêtes mutatrices (anti-CSRF)."""
    if request.method.upper() not in _METHODES_MUTATRICES:
        return False

    sec_fetch_site = request.headers.get("sec-fetch-site", "").strip().lower()
    if sec_fetch_site and sec_fetch_site not in {"same-origin", "none"}:
        return True

    origin = request.headers.get("origin", "").strip()
    if origin:
        if origin.lower() == "null":
            # Certains navigateurs envoient Origin: null sur un POST natif same-origin :
            # on ne l'autorise que si Sec-Fetch-Site certifie explicitement same-origin.
            return sec_fetch_site != "same-origin"
        hote_origin = urlsplit(origin).netloc.lower()
        hote_requete = request.headers.get("host", "").strip().lower()
        if not hote_origin or hote_origin != hote_requete:
            return True

    return False


class MiddlewareSecuriteHTTP(BaseHTTPMiddleware):
    """Applique la protection anti-CSRF et les en-têtes de sécurité HTTP OWASP."""

    async def dispatch(self, request: Request, call_next: object) -> Response:
        """Bloque les POST cross-site et positionne les en-têtes de sécurité."""
        if est_requete_csrf_suspecte(request):
            logger.warning("Requête cross-site bloquée (protection CSRF) sur %s.", request.url.path)
            reponse = Response(
                "Requête cross-site refusée (protection CSRF).",
                status_code=403,
                media_type="text/plain; charset=utf-8",
            )
        else:
            reponse = await call_next(request)  # type: ignore[operator]

        reponse.headers["X-Content-Type-Options"] = "nosniff"
        reponse.headers["X-Frame-Options"] = "DENY"
        if "Referrer-Policy" not in reponse.headers:
            reponse.headers["Referrer-Policy"] = "same-origin"
        reponse.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        reponse.headers["Content-Security-Policy"] = _CSP_STRICTE
        if not request.url.path.startswith("/static/"):
            reponse.headers["Cache-Control"] = "no-store"
        return reponse


def _est_hote_local_autorise(en_tete_host: str) -> bool:
    """Vérifie que l'en-tête HTTP `Host` désigne la boucle locale (anti-DNS Rebinding)."""
    brut = en_tete_host.strip()
    if not brut or any(car in brut for car in ("@", "/", "\\", " ", "\t")):
        return False
    try:
        analyse = urlsplit(f"//{brut}")
        nom_hote = (analyse.hostname or "").lower()
        _ = analyse.port
    except ValueError:
        return False
    return nom_hote in _HOTES_LOCAUX_DESKTOP


class MiddlewareSessionLocale(BaseHTTPMiddleware):
    """Protège le mode Desktop local (anti-DNS Rebinding + cookie `HttpOnly; SameSite=Strict`).

    Actif uniquement en mode `--desktop` (Briefcase / poste isolé) : empêche tout
    processus ou onglet externe non autorisé d'accéder au serveur local `127.0.0.1`.
    """

    def __init__(self, app: object, valeur_cookie_attendue: str) -> None:
        super().__init__(app)  # type: ignore[arg-type]
        self._valeur_cookie = valeur_cookie_attendue

    async def dispatch(self, request: Request, call_next: object) -> Response:
        """Valide `Host` local puis exige le cookie de session hors routes publiques."""
        if not _est_hote_local_autorise(request.headers.get("host", "")):
            logger.warning(
                "Requête Desktop bloquée : en-tête Host non local (%s).",
                request.url.path,
            )
            return Response(
                "En-tête Host non autorisé en mode local.",
                status_code=403,
                media_type="text/plain; charset=utf-8",
            )

        chemin = request.url.path
        if chemin in _ROUTES_PUBLIQUES_DESKTOP or chemin.startswith("/static/"):
            return await call_next(request)  # type: ignore[operator]

        cookie_recu = request.cookies.get(NOM_COOKIE_SESSION_DESKTOP, "")
        if not cookie_recu or not secrets.compare_digest(cookie_recu, self._valeur_cookie):
            logger.warning("Accès local refusé sans session Desktop valide sur %s.", chemin)
            return Response(
                "Session locale requise : ouvrez l'application depuis son lanceur bureau.",
                status_code=403,
                media_type="text/plain; charset=utf-8",
            )
        return await call_next(request)  # type: ignore[operator]


def _verifier_content_length(request: Request, taille_max_requete: int) -> None:
    """Rejette immédiatement une requête dont `Content-Length` dépasse la limite autorisée."""
    brut = request.headers.get("content-length", "").strip()
    if not brut:
        return
    try:
        taille = int(brut)
    except ValueError as erreur:
        raise ValueError("En-tête Content-Length invalide.") from erreur
    if taille < 0 or taille > taille_max_requete:
        max_mo = max(1, taille_max_requete // (1024 * 1024))
        raise ValueError(
            f"La requête dépasse la taille maximale autorisée ({max_mo} Mo)."
        )


@asynccontextmanager
async def ouvrir_formulaire(
    request: Request,
    *,
    max_files: int = 1,
    taille_max_requete: int | None = None,
) -> AsyncIterator[FormData]:
    """Lit un formulaire HTTP borné (`max_files`, `Content-Length`) et ferme les fichiers tmp."""
    limite_requete = (
        config.TAILLE_MAX_UPLOAD_OCTETS + _MARGE_MULTIPART_OCTETS
        if taille_max_requete is None
        else taille_max_requete
    )
    _verifier_content_length(request, limite_requete)
    try:
        formulaire = await request.form(
            max_files=max_files,
            max_fields=_NB_MAX_CHAMPS_FORMULAIRE,
            max_part_size=config.TAILLE_MAX_UPLOAD_OCTETS,
        )
    except (MultiPartException, HTTPException) as erreur:
        raise ValueError(
            f"Le formulaire est invalide ou dépasse les limites autorisées "
            f"({config.TAILLE_MAX_UPLOAD_MO} Mo par fichier)."
        ) from erreur

    try:
        yield formulaire
    finally:
        await formulaire.close()


async def lire_formulaire(
    request: Request,
    *,
    max_files: int = 1,
    taille_max_requete: int | None = None,
) -> FormData:
    """Lit un formulaire HTTP avec des bornes adaptées aux gros documents."""
    limite_requete = (
        config.TAILLE_MAX_UPLOAD_OCTETS + _MARGE_MULTIPART_OCTETS
        if taille_max_requete is None
        else taille_max_requete
    )
    _verifier_content_length(request, limite_requete)
    try:
        return await request.form(
            max_files=max_files,
            max_fields=_NB_MAX_CHAMPS_FORMULAIRE,
            max_part_size=config.TAILLE_MAX_UPLOAD_OCTETS,
        )
    except (MultiPartException, HTTPException) as erreur:
        raise ValueError(
            f"Le formulaire est invalide ou dépasse la limite autorisée "
            f"({config.TAILLE_MAX_UPLOAD_MO} Mo)."
        ) from erreur


async def lire_upload_borne(fichier: UploadFile, taille_max: int) -> bytes:
    """Lit un fichier uploadé par blocs en coupant dès dépassement de `taille_max`."""
    morceaux: list[bytes] = []
    total = 0
    while True:
        bloc = await fichier.read(_TAILLE_CHUNK_UPLOAD)
        if not bloc:
            break
        total += len(bloc)
        if total > taille_max:
            raise ValueError(
                f"Le fichier dépasse la taille maximale autorisée "
                f"({config.TAILLE_MAX_UPLOAD_MO} Mo)."
            )
        morceaux.append(bloc)
    return b"".join(morceaux)


def compresser_octets_b64(octets: bytes) -> str:
    """Compresse des octets (zlib) et les encode en base64 ASCII."""
    return base64.b64encode(zlib.compress(octets, level=6)).decode("ascii")


def decompresser_octets_b64(
    donnees_b64: str,
    message_erreur: str,
    taille_max: int = _TAILLE_MAX_DOC_SERIALISE,
) -> bytes:
    """Décode et décompresse un flux base64/zlib avec protection anti-bombe zlib."""
    if not donnees_b64 or not donnees_b64.strip():
        raise ValueError(message_erreur)
    try:
        compresse = base64.b64decode(donnees_b64.encode("ascii"), validate=True)
        decompresseur = zlib.decompressobj()
        octets = decompresseur.decompress(compresse, taille_max)
        if decompresseur.unconsumed_tail:
            raise ValueError("Charge compressée trop volumineuse.")
        return octets
    except (binascii.Error, zlib.error, UnicodeEncodeError, ValueError) as erreur:
        raise ValueError(message_erreur) from erreur


def encoder_document(document: DocumentExtrait) -> str:
    """Sérialise et compresse un `DocumentExtrait` en base64 pour le transit sans état."""
    return compresser_octets_b64(document.model_dump_json().encode("utf-8"))


def decoder_document(donnees_b64: str) -> DocumentExtrait:
    """Décode un `DocumentExtrait` compressé avec protection anti-bombe zlib."""
    msg = (
        "Les données du document analysé sont invalides ou corrompues. "
        "Veuillez relancer l'étape 1."
    )
    try:
        octets_json = decompresser_octets_b64(donnees_b64, msg)
        return DocumentExtrait.model_validate_json(octets_json)
    except (UnicodeDecodeError, ValidationError, ValueError) as erreur:
        raise ValueError(msg) from erreur


def decoder_b64_borne(donnees_b64: str, nom_champ: str) -> bytes:
    """Décode une chaîne base64 en vérifiant sa validité et sa taille maximale."""
    if not donnees_b64 or not donnees_b64.strip():
        raise ValueError(f"Champ requis manquant ({nom_champ}).")
    try:
        octets = base64.b64decode(donnees_b64.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError) as erreur:
        raise ValueError(f"Format base64 invalide pour {nom_champ}.") from erreur
    if len(octets) > config.TAILLE_MAX_UPLOAD_OCTETS:
        raise ValueError(f"La taille de {nom_champ} dépasse la limite autorisée.")
    return octets


def decoder_b64_optionnel(donnees_b64: str, nom_champ: str) -> bytes:
    """Décode un champ base64 optionnel sans jamais faire échouer l'opération principale."""
    if not donnees_b64 or not donnees_b64.strip():
        return b""
    try:
        return decoder_b64_borne(donnees_b64, nom_champ)
    except ValueError:
        logger.warning("Champ optionnel %s ignoré (base64 invalide ou trop volumineux).", nom_champ)
        return b""


def decoder_liste_entites_json(chaine_json: str) -> set[str]:
    """Décode la liste JSON des valeurs initialement détectées pour calculer les exclusions."""
    if not chaine_json.strip():
        return set()
    try:
        donnees = json.loads(chaine_json)
    except json.JSONDecodeError as erreur:
        raise ValueError("Liste des entités de revue invalide.") from erreur
    if not isinstance(donnees, list) or not all(isinstance(v, str) for v in donnees):
        raise ValueError("Format inattendu pour la liste des entités de revue.")
    return set(donnees)
