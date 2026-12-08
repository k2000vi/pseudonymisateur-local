"""Validation de sécurité des fichiers uploadés (OWASP File Upload Cheat Sheet).

Vérifie la taille, l'extension, les signatures binaires (magic bytes), la sûreté
des archives ZIP bureautiques (anti-zip-bomb, anti path traversal, absence
d'entrées dupliquées, structure OOXML/ODF) et calcule les empreintes SHA-256.
"""

from __future__ import annotations

import hashlib
import io
import logging
import posixpath
import re
import unicodedata
import zipfile
import zlib
from pathlib import Path

from pseudonymisateur import config

logger = logging.getLogger(__name__)

_EXTENSIONS_ZIP: frozenset[str] = frozenset({".docx", ".xlsx", ".odt", ".ods"})
_SIGNATURE_PDF: bytes = b"%PDF-"
_SIGNATURE_ZIP_LOCALE: bytes = b"PK\x03\x04"
_TAILLE_CHUNK_VERIF_ZIP: int = 64 * 1024
_NB_MAX_ENTREES_ZIP: int = 2000
# Le contrôle de ratio ne s'applique qu'au-delà de 1 Mo décompressé pour éviter
# les faux positifs sur les XML répétitifs légitimes des fichiers .xlsx / .ods.
_SEUIL_OCTETS_RATIO_ZIP: int = 1024 * 1024
_TAILLE_MAX_MIMETYPE_ODF: int = 256

_PATTERN_CONTROLES_CSV: re.Pattern[str] = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_NOMS_RESERVES_WINDOWS: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)

_MIMETYPES_ODF: dict[str, str] = {
    ".odt": "application/vnd.oasis.opendocument.text",
    ".ods": "application/vnd.oasis.opendocument.spreadsheet",
}

_ENTREES_REQUISES_OOXML: dict[str, tuple[str, ...]] = {
    ".docx": ("[Content_Types].xml", "word/document.xml"),
    ".xlsx": ("[Content_Types].xml", "xl/workbook.xml"),
}


def calculer_empreinte_sha256_octets(contenu: bytes) -> str:
    """Calcule l'empreinte SHA-256 hexadécimale minuscule d'un contenu binaire."""
    return hashlib.sha256(contenu).hexdigest()


def calculer_empreinte_sha256_texte(texte: str) -> str:
    """Calcule l'empreinte SHA-256 hexadécimale minuscule d'une chaîne UTF-8."""
    return hashlib.sha256(texte.encode("utf-8")).hexdigest()


def assainir_nom_fichier(nom_fichier: str) -> str:
    """Assainit un nom de fichier utilisateur contre le path traversal et les caractères spéciaux.

    Args:
        nom_fichier: Nom brut transmis par le client.

    Returns:
        Un nom de fichier ASCII sûr, sans séparateur de chemin et borné en longueur.

    Raises:
        ValueError: Si le nom est vide, contient un octet nul ou ne laisse aucun nom exploitable.
    """
    if not nom_fichier or not nom_fichier.strip():
        raise ValueError("Le nom de fichier ne peut pas être vide.")
    if "\x00" in nom_fichier:
        raise ValueError("Le nom de fichier contient un caractère nul interdit.")

    # Extrait uniquement le dernier segment quel que soit le séparateur OS (\ ou /).
    nom_base = nom_fichier.replace("\\", "/").split("/")[-1].strip()
    if not nom_base or nom_base in {".", ".."}:
        raise ValueError("Nom de fichier invalide.")

    nom_normalise = unicodedata.normalize("NFKD", nom_base).encode("ascii", "ignore").decode()
    chemin = Path(nom_normalise)
    extension = re.sub(r"[^a-zA-Z0-9.]", "", chemin.suffix.lower())
    racine = re.sub(r"[^a-zA-Z0-9._-]", "_", chemin.stem)
    racine = re.sub(r"_+", "_", racine).strip("._-")

    if not racine:
        racine = "document"
    # Windows réserve aussi le premier segment avant point (ex. CON.rapport.pdf).
    if racine.split(".")[0].upper() in _NOMS_RESERVES_WINDOWS:
        racine = f"doc_{racine}"

    longueur_max_racine = max(1, config.LONGUEUR_MAX_NOM_FICHIER - len(extension))
    racine = racine[:longueur_max_racine]
    return f"{racine}{extension}"


def _verifier_chemin_entree_zip(nom_entree: str) -> str:
    """Valide un chemin d'entrée ZIP et retourne sa forme normalisée POSIX."""
    if "\x00" in nom_entree:
        raise ValueError("Archive invalide : entrée contenant un octet nul.")
    if nom_entree.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", nom_entree):
        raise ValueError("Archive invalide : chemin absolu interdit détecté.")

    chemin_normalise = nom_entree.replace("\\", "/")
    segments = [seg for seg in chemin_normalise.split("/") if seg]
    if ".." in segments:
        raise ValueError("Archive invalide : tentative de traversée de répertoire détectée.")

    if posixpath.normpath(chemin_normalise).startswith(".."):
        raise ValueError("Archive invalide : chemin interne hors racine.")

    return chemin_normalise


def _verifier_structure_archive(archive: zipfile.ZipFile, extension: str) -> None:
    """Vérifie la présence des fichiers internes attendus selon le format OOXML ou ODF."""
    noms = set(archive.namelist())

    if extension in _ENTREES_REQUISES_OOXML:
        manquants = [e for e in _ENTREES_REQUISES_OOXML[extension] if e not in noms]
        if manquants:
            raise ValueError(
                f"Fichier {extension} invalide : structure interne incomplète "
                f"({', '.join(manquants)} manquant)."
            )
        return

    if extension in _MIMETYPES_ODF:
        if "content.xml" not in noms or "mimetype" not in noms:
            raise ValueError(
                f"Fichier {extension} invalide : structure ODF incomplète "
                "(content.xml ou mimetype manquant)."
            )
        info_mime = archive.getinfo("mimetype")
        if info_mime.file_size > _TAILLE_MAX_MIMETYPE_ODF:
            raise ValueError(f"Fichier {extension} invalide : entrée mimetype surdimensionnée.")
        try:
            mimetype_contenu = archive.read("mimetype").decode("ascii", errors="strict").strip()
        except UnicodeDecodeError as erreur:
            raise ValueError(f"Fichier {extension} invalide : mimetype illisible.") from erreur

        attendu = _MIMETYPES_ODF[extension]
        if mimetype_contenu != attendu:
            raise ValueError(
                f"Fichier {extension} invalide : type interne inattendu ({mimetype_contenu!r})."
            )


def verifier_archive_zip_sure(contenu: bytes, extension: str | None = None) -> None:
    """Contrôle une archive ZIP bureautique contre les zip-bombs, symlinks et path traversal.

    Les tailles sont vérifiées à la fois dans les en-têtes ZIP et lors d'une lecture
    réelle par blocs afin de déjouer les en-têtes falsifiés. Les entrées dupliquées
    sont également rejetées pour empêcher les désynchronisations de parseurs.

    Args:
        contenu: Contenu binaire complet de l'archive.
        extension: Extension attendue (ex. ".docx", ".ods") pour valider la structure interne.

    Raises:
        ValueError: Si l'archive est corrompue, chiffrée, malveillante ou non conforme.
    """
    if not contenu.startswith(_SIGNATURE_ZIP_LOCALE):
        raise ValueError("Signature binaire ZIP invalide pour ce format bureautique.")

    try:
        archive = zipfile.ZipFile(io.BytesIO(contenu))
    except zipfile.BadZipFile as erreur:
        raise ValueError("Archive bureautique corrompue ou non conforme au format ZIP.") from erreur

    with archive:
        entrees = archive.infolist()
        if not entrees:
            raise ValueError("Archive bureautique vide.")
        if len(entrees) > _NB_MAX_ENTREES_ZIP:
            raise ValueError(
                f"Archive rejetée : nombre d'entrées excessif (max {_NB_MAX_ENTREES_ZIP})."
            )

        noms_vus: set[str] = set()
        total_declare = 0
        total_reel = 0

        for info in entrees:
            chemin_normalise = _verifier_chemin_entree_zip(info.filename)
            if chemin_normalise in noms_vus:
                raise ValueError("Archive rejetée : entrées dupliquées détectées.")
            noms_vus.add(chemin_normalise)

            # Rejette les archives protégées par mot de passe (bit 0 du drapeau général).
            if info.flag_bits & 0x1:
                raise ValueError(
                    "Les documents bureautiques protégés par mot de passe ne sont pas acceptés."
                )

            # Rejette les liens symboliques Unix embarqués dans le ZIP.
            mode_unix = info.external_attr >> 16
            if (mode_unix & 0o170000) == 0o120000:
                raise ValueError("Archive rejetée : lien symbolique interdit détecté.")

            if info.is_dir():
                continue

            total_declare += info.file_size
            if total_declare > config.TAILLE_MAX_DECOMPRESSEE_ZIP_OCTETS:
                raise ValueError(
                    "Archive rejetée : taille décompressée déclarée excessive "
                    "(protection anti-zip-bomb)."
                )

            if info.file_size > _SEUIL_OCTETS_RATIO_ZIP:
                ratio_declare = info.file_size / max(info.compress_size, 1)
                if ratio_declare > config.RATIO_MAX_COMPRESSION_ZIP:
                    raise ValueError(
                        "Archive rejetée : taux de compression anormal (protection anti-zip-bomb)."
                    )

            # Lecture réelle bornée pour contrer les en-têtes ZIP falsifiés.
            taille_entree_reelle = 0
            try:
                with archive.open(info, "r") as flux:
                    while True:
                        bloc = flux.read(_TAILLE_CHUNK_VERIF_ZIP)
                        if not bloc:
                            break
                        taille_entree_reelle += len(bloc)
                        total_reel += len(bloc)
                        if total_reel > config.TAILLE_MAX_DECOMPRESSEE_ZIP_OCTETS:
                            raise ValueError(
                                "Archive rejetée : taille décompressée réelle excessive "
                                "(protection anti-zip-bomb)."
                            )
                        if taille_entree_reelle > _SEUIL_OCTETS_RATIO_ZIP:
                            ratio_reel = taille_entree_reelle / max(info.compress_size, 1)
                            if ratio_reel > config.RATIO_MAX_COMPRESSION_ZIP:
                                raise ValueError(
                                    "Archive rejetée : taux de compression réel excessif "
                                    "(protection anti-zip-bomb)."
                                )
            except (zipfile.BadZipFile, RuntimeError, zlib.error, EOFError) as erreur:
                raise ValueError(
                    "Archive bureautique illisible ou corrompue lors de la vérification."
                ) from erreur

        if extension is not None:
            _verifier_structure_archive(archive, extension)


def _valider_contenu_csv(contenu: bytes) -> None:
    """Vérifie qu'un fichier CSV est bien un fichier texte sans octets ni contrôles binaires."""
    if b"\x00" in contenu:
        raise ValueError("Fichier CSV invalide : contenu binaire détecté.")

    texte_decode: str | None = None
    for encodage in ("utf-8-sig", "cp1252"):
        try:
            texte_decode = contenu.decode(encodage)
            break
        except UnicodeDecodeError:
            continue

    if texte_decode is None:
        raise ValueError("Fichier CSV illisible : encodage non supporté (attendu UTF-8 ou CP1252).")

    if _PATTERN_CONTROLES_CSV.search(texte_decode) is not None:
        raise ValueError("Fichier CSV invalide : caractères de contrôle non textuels détectés.")


def valider_fichier_uploade(nom_fichier: str, contenu: bytes) -> str:
    """Valide strictement un fichier uploadé avant tout traitement métier.

    Applique les recommandations OWASP File Upload : contrôle du nom, de la taille,
    de l'extension autorisée et des signatures binaires (magic bytes).

    Args:
        nom_fichier: Nom brut du fichier transmis par l'utilisateur.
        contenu: Contenu binaire complet du fichier.

    Returns:
        L'extension validée en minuscules (ex. ".pdf", ".docx", ".csv").

    Raises:
        ValueError: Si le fichier ne satisfait pas les règles de sécurité.
    """
    nom_sain = assainir_nom_fichier(nom_fichier)
    extension = Path(nom_sain).suffix.lower()

    if extension not in config.EXTENSIONS_AUTORISEES:
        formats = ", ".join(sorted(config.EXTENSIONS_AUTORISEES))
        raise ValueError(
            f"Extension de fichier non autorisée ({extension or 'aucune'}). "
            f"Formats acceptés : {formats}."
        )

    taille = len(contenu)
    if taille == 0:
        raise ValueError("Le fichier fourni est vide.")
    if taille > config.TAILLE_MAX_UPLOAD_OCTETS:
        raise ValueError(
            f"Le fichier dépasse la taille maximale autorisée ({config.TAILLE_MAX_UPLOAD_MO} Mo)."
        )

    if extension == ".pdf":
        if len(contenu) < 8 or not contenu.startswith(_SIGNATURE_PDF):
            raise ValueError("Fichier PDF invalide : signature binaire %PDF- absente.")
    elif extension in _EXTENSIONS_ZIP:
        verifier_archive_zip_sure(contenu, extension=extension)
    elif extension == ".csv":
        _valider_contenu_csv(contenu)

    logger.info("Fichier validé : extension=%s, taille=%d octets", extension, taille)
    return extension
