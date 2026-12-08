"""Application web FastHTML du pseudonymisateur local multi-formats.

Conçue sans état global mutable partagé entre utilisateurs (compatible serveur
interne Docker multi-utilisateurs ET futur emballage desktop), sans CDN externe,
avec nettoyage garanti des fichiers temporaires, protection CSRF et en-têtes OWASP.
"""

from __future__ import annotations

import base64
import secrets
import tempfile
from collections.abc import Callable
from pathlib import Path

from fasthtml.common import FastHTML, to_xml
from pydantic import ValidationError
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from pseudonymisateur import __version__, config
from pseudonymisateur.desktop import EtatSessionDesktop, page_application_arretee
from pseudonymisateur.detecteur import detecter_entites, pretraiter_texte_casse
from pseudonymisateur.exporteurs import (
    generer_docx_depuis_markdown,
    generer_xlsx_depuis_markdown,
)
from pseudonymisateur.extracteurs import construire_document_depuis_texte, extraire_document
from pseudonymisateur.gestionnaire_jobs import GestionnaireJobsOCR
from pseudonymisateur.http_securite import (
    NOM_COOKIE_SESSION_DESKTOP,
    MiddlewareSecuriteHTTP,
    MiddlewareSessionLocale,
    decoder_b64_borne,
    decoder_b64_optionnel,
    decoder_document,
    decoder_liste_entites_json,
    decompresser_octets_b64,
    encoder_document,
    lire_upload_borne,
    ouvrir_formulaire,
)
from pseudonymisateur.modeles import RapportRGPD
from pseudonymisateur.ocr_compilateur import ocr_disponible
from pseudonymisateur.pseudonymiseur import pseudonymiser_tableur, pseudonymiser_texte
from pseudonymisateur.rapport_rgpd import (
    construire_rapport_rgpd,
    generer_rapport_html,
    generer_rapport_markdown,
)
from pseudonymisateur.restaurateur import restaurer_texte_avec_comparaison
from pseudonymisateur.routes_ocr import enregistrer_routes_ocr, reponse_job_ocr
from pseudonymisateur.securite_fichiers import assainir_nom_fichier
from pseudonymisateur.ui_composants import (
    alerte_erreur,
    alerte_pdf_scanne,
    fragment_resultat_pseudonymisation,
    fragment_resultat_restauration,
    fragment_revue_humaine,
    page_accueil,
)

_DOSSIER_STATIC = Path(__file__).parent / "static"
_TAILLE_MAX_EXPORT_DOC = 10 * 1024 * 1024


def _reponse_fragment(composant: object) -> HTMLResponse:
    """Sérialise un composant FastHTML en fragment HTML pur (sans wrapper <html>)."""
    return HTMLResponse(content=to_xml(composant))


def creer_application(
    gestionnaire_jobs: GestionnaireJobsOCR | None = None,
    *,
    mode_desktop: bool = False,
    etat_session_desktop: EtatSessionDesktop | None = None,
    callback_arret: Callable[[], None] | None = None,
):
    """Instancie et configure l'application FastHTML (100 % hors-ligne, sans écriture disque)."""
    gestionnaire = gestionnaire_jobs if gestionnaire_jobs is not None else GestionnaireJobsOCR()
    session_desktop = (
        etat_session_desktop
        if etat_session_desktop is not None
        else (EtatSessionDesktop() if mode_desktop else None)
    )

    # FastHTML direct (sans route statique wildcard) + clé éphémère en mémoire (Docker read_only).
    app = FastHTML(
        default_hdrs=False,
        pico=False,
        surreal=False,
        htmx=False,
        live=False,
        canonical=False,
        secret_key=secrets.token_hex(32),
        on_shutdown=[gestionnaire.fermer],
    )
    rt = app.route
    if mode_desktop and session_desktop is not None:
        # Monté avant MiddlewareSecuriteHTTP afin que les en-têtes OWASP et anti-CSRF
        # s'appliquent toujours en couche externe (y compris sur les 403).
        app.add_middleware(
            MiddlewareSessionLocale,
            valeur_cookie_attendue=session_desktop.valeur_cookie,
        )
    app.add_middleware(MiddlewareSecuriteHTTP)
    app.state.gestionnaire_jobs = gestionnaire
    app.state.mode_desktop = mode_desktop
    app.state.etat_session_desktop = session_desktop

    @rt("/static/{nom_asset}")
    def servir_asset_local(nom_asset: str) -> Response:
        """Sert uniquement les assets statiques autorisés du package (100 % hors-ligne)."""
        assets_autorises = {
            "style.css": "text/css; charset=utf-8",
            "app.js": "application/javascript; charset=utf-8",
            "logo.png": "image/png",
        }
        media_type = assets_autorises.get(nom_asset)
        if media_type is None:
            return Response("Ressource introuvable.", status_code=404)
        contenu = (_DOSSIER_STATIC / nom_asset).read_bytes()
        return Response(content=contenu, media_type=media_type)

    @rt("/favicon.ico")
    def favicon() -> Response:
        """Évite les erreurs 404 parasites du navigateur sur /favicon.ico."""
        return Response(status_code=204)

    @rt("/sante")
    def sante() -> JSONResponse:
        """Endpoint de supervision pour le HEALTHCHECK Docker et le lanceur Desktop."""
        return JSONResponse(
            {
                "statut": "ok",
                "version": __version__,
                "mode": "desktop" if mode_desktop else "serveur",
                "ocr_disponible": ocr_disponible(),
            }
        )

    @rt("/")
    def accueil():
        """Affiche la page d'accueil de l'application."""
        return page_accueil(mode_desktop=mode_desktop)

    async def analyser(request: Request):
        """Extrait le document (fichier ou texte collé) et prépare l'écran de revue humaine."""
        contenu_upload: bytes | None = None
        nom_upload: str | None = None
        ocr_auto = False
        try:
            async with ouvrir_formulaire(request, max_files=1) as formulaire:
                fichier = formulaire.get("fichier")
                texte_brut = str(formulaire.get("texte_brut") or "")
                filtre_renforce = str(formulaire.get("activer_filtre_renforce") or "") == "1"
                ocr_auto = str(formulaire.get("activer_ocr_auto") or "") == "1"

                a_un_fichier = (
                    isinstance(fichier, UploadFile)
                    and bool(fichier.filename)
                    and bool(fichier.filename.strip())
                )
                if a_un_fichier:
                    assert isinstance(fichier, UploadFile)
                    contenu_upload = await lire_upload_borne(
                        fichier,
                        config.TAILLE_MAX_UPLOAD_OCTETS,
                    )
                    nom_upload = fichier.filename
                    nom_sain = assainir_nom_fichier(nom_upload or "document")
                    with tempfile.TemporaryDirectory(prefix="pseudo_") as dossier_tmp:
                        chemin_tmp = Path(dossier_tmp) / nom_sain
                        chemin_tmp.write_bytes(contenu_upload)
                        document = extraire_document(chemin_tmp, nom_fichier=nom_upload)
                elif texte_brut.strip():
                    document = construire_document_depuis_texte(texte_brut)
                else:
                    raise ValueError(
                        "Veuillez sélectionner un fichier ou coller un texte à analyser."
                    )
        except ValueError as erreur:
            return _reponse_fragment(alerte_erreur(str(erreur)))

        if document.est_scan:
            if ocr_auto and ocr_disponible() and contenu_upload is not None and nom_upload:
                try:
                    job_id = gestionnaire.soumettre_analyse_scan(
                        nom_fichier=nom_upload,
                        contenu_pdf=contenu_upload,
                        activer_filtre_renforce=filtre_renforce,
                    )
                    job = gestionnaire.obtenir_job(job_id)
                    if job is not None:
                        return reponse_job_ocr(gestionnaire, job)
                except ValueError as erreur:
                    return _reponse_fragment(alerte_erreur(str(erreur)))
            return _reponse_fragment(
                alerte_pdf_scanne(document.nom_fichier, ocr_actif=ocr_disponible())
            )

        texte_prepare = pretraiter_texte_casse(document.texte)
        entites = detecter_entites(texte_prepare, activer_filtre_renforce=filtre_renforce)
        document_b64 = encoder_document(document)
        return _reponse_fragment(
            fragment_revue_humaine(document, entites, document_b64, filtre_renforce)
        )

    async def pseudonymiser(request: Request):
        """Applique la revue humaine, chiffre le mapping et construit la fiche RGPD."""
        try:
            async with ouvrir_formulaire(request, max_files=0) as formulaire:
                document_b64 = str(formulaire.get("document_json_b64") or "")
                mot_de_passe = str(formulaire.get("mot_de_passe") or "")
                responsable = str(formulaire.get("responsable") or "")
                finalite = str(formulaire.get("finalite") or "")
                mode_cle_brut = str(formulaire.get("mode_cle") or "fichier").strip().lower()
                mode_cle = "rapide" if mode_cle_brut == "rapide" else "fichier"
                filtre_renforce = str(formulaire.get("activer_filtre_renforce") or "") == "1"
                activer_detection_auto = str(formulaire.get("activer_detection_auto") or "") == "1"

                if not responsable.strip() or not finalite.strip():
                    raise ValueError(
                        "Veuillez renseigner le responsable et la finalité du traitement "
                        "pour la fiche de traçabilité RGPD."
                    )

                if "valeurs_exclues_json" in formulaire:
                    valeurs_exclues = decoder_liste_entites_json(
                        str(formulaire.get("valeurs_exclues_json") or "")
                    )
                else:
                    toutes_entites = decoder_liste_entites_json(
                        str(formulaire.get("toutes_entites_json") or "")
                    )
                    entites_conservees = {str(v) for v in formulaire.getlist("entites_conservees")}
                    valeurs_exclues = toutes_entites - entites_conservees

                termes_bruts = str(formulaire.get("termes_manuels") or "")
                termes_manuels = [
                    ligne.strip() for ligne in termes_bruts.splitlines() if ligne.strip()
                ]
                colonnes_a_masquer = [str(c) for c in formulaire.getlist("colonnes_a_masquer")]

            document = decoder_document(document_b64)
            if document.colonnes_tableur and document.lignes_tableur is not None:
                resultat = pseudonymiser_tableur(
                    document=document,
                    colonnes_a_masquer=colonnes_a_masquer,
                    mot_de_passe=mot_de_passe,
                    activer_detection_auto=activer_detection_auto,
                    activer_filtre_renforce=filtre_renforce,
                    termes_manuels=termes_manuels,
                    valeurs_exclues=valeurs_exclues,
                )
            else:
                resultat = pseudonymiser_texte(
                    texte=document.texte,
                    mot_de_passe=mot_de_passe,
                    empreinte_document=document.empreinte_sha256,
                    nom_document=document.nom_fichier,
                    activer_filtre_renforce=filtre_renforce,
                    termes_manuels=termes_manuels,
                    valeurs_exclues=valeurs_exclues,
                )
            rapport = construire_rapport_rgpd(
                resultat=resultat,
                responsable_traitement=responsable,
                finalite=finalite,
            )
        except ValueError as erreur:
            return _reponse_fragment(alerte_erreur(str(erreur)))
        except ValidationError:
            return _reponse_fragment(
                alerte_erreur("Les informations saisies ne respectent pas le format attendu.")
            )

        mapping_b64 = base64.b64encode(resultat.mapping_chiffre).decode("ascii")
        rapport_b64 = base64.b64encode(rapport.model_dump_json().encode("utf-8")).decode("ascii")
        texte_ref_b64 = (
            base64.b64encode(resultat.texte_reference_chiffre).decode("ascii")
            if resultat.texte_reference_chiffre
            else ""
        )
        return _reponse_fragment(
            fragment_resultat_pseudonymisation(
                resultat,
                rapport,
                mapping_b64,
                rapport_b64,
                est_tableur=bool(document.colonnes_tableur),
                mode_cle=mode_cle,
                texte_reference_b64=texte_ref_b64,
            )
        )

    async def restaurer(request: Request):
        """Restaure les valeurs originales à partir d'un fichier .mapping.enc ou du blob courant."""
        try:
            async with ouvrir_formulaire(request, max_files=1) as formulaire:
                texte_reponse = str(formulaire.get("texte_reponse_ia") or "")
                mot_de_passe = str(formulaire.get("mot_de_passe") or "")
                fichier_mapping = formulaire.get("fichier_mapping")
                mapping_b64 = str(formulaire.get("mapping_chiffre_b64") or "")
                texte_ref_b64 = str(formulaire.get("texte_reference_chiffre_b64") or "")

                if not texte_reponse.strip():
                    raise ValueError("Veuillez coller la réponse de l'IA à restaurer.")
                if (
                    isinstance(fichier_mapping, UploadFile)
                    and fichier_mapping.filename
                    and fichier_mapping.filename.strip()
                ):
                    donnees_chiffrees = await lire_upload_borne(
                        fichier_mapping,
                        config.TAILLE_MAX_UPLOAD_OCTETS,
                    )
                elif mapping_b64.strip():
                    donnees_chiffrees = decoder_b64_borne(mapping_b64, "mapping_chiffre")
                else:
                    raise ValueError("Veuillez fournir le fichier clé (.mapping.enc).")

                texte_ref_chiffre = decoder_b64_optionnel(texte_ref_b64, "texte_reference")

            resultat, comparaison = restaurer_texte_avec_comparaison(
                texte_reponse,
                donnees_chiffrees,
                mot_de_passe,
                texte_reference_chiffre=texte_ref_chiffre,
            )
        except ValueError as erreur:
            return _reponse_fragment(alerte_erreur(str(erreur)))

        return _reponse_fragment(
            fragment_resultat_restauration(resultat, comparaison=comparaison)
        )

    async def telecharger_mapping(request: Request) -> Response:
        """Renvoie le fichier `.mapping.enc` en pièce jointe téléchargeable."""
        try:
            async with ouvrir_formulaire(request, max_files=0) as formulaire:
                mapping_b64 = str(formulaire.get("mapping_chiffre_b64") or "")
                nom_doc = str(formulaire.get("nom_document") or "document")
            donnees = decoder_b64_borne(mapping_b64, "mapping_chiffre")
            base = Path(assainir_nom_fichier(nom_doc)).stem or "document"
            nom_telechargement = assainir_nom_fichier(f"{base}.mapping.enc")
        except ValueError as erreur:
            return Response(str(erreur), status_code=400, media_type="text/plain; charset=utf-8")

        return Response(
            content=donnees,
            media_type="application/octet-stream",
            headers={"Content-Disposition": f'attachment; filename="{nom_telechargement}"'},
        )

    async def telecharger_rapport(request: Request) -> Response:
        """Renvoie la fiche de traçabilité RGPD au format HTML ou Markdown."""
        fmt = str(request.path_params.get("fmt") or "")
        if fmt not in {"html", "md"}:
            return Response("Format de rapport non supporté.", status_code=400)

        try:
            async with ouvrir_formulaire(request, max_files=0) as formulaire:
                rapport_b64 = str(formulaire.get("rapport_json_b64") or "")
            octets = decoder_b64_borne(rapport_b64, "rapport_rgpd")
            rapport = RapportRGPD.model_validate_json(octets)
        except (ValueError, ValidationError) as erreur:
            return Response(str(erreur), status_code=400, media_type="text/plain; charset=utf-8")

        nom_fichier = assainir_nom_fichier(f"rapport-rgpd-{rapport.reference}.{fmt}")
        if fmt == "html":
            contenu = generer_rapport_html(rapport)
            media = "text/html; charset=utf-8"
        else:
            contenu = generer_rapport_markdown(rapport)
            media = "text/markdown; charset=utf-8"

        return Response(
            content=contenu.encode("utf-8"),
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="{nom_fichier}"'},
        )

    async def telecharger_document(request: Request) -> Response:
        """Génère et renvoie un fichier Word (.docx) ou Excel (.xlsx) neuf sans métadonnées."""
        fmt = str(request.path_params.get("fmt") or "")
        if fmt not in {"docx", "xlsx"}:
            return Response("Format de document non supporté.", status_code=400)

        try:
            async with ouvrir_formulaire(request, max_files=0) as formulaire:
                contenu_b64 = str(formulaire.get("contenu_b64") or "")
                nom_doc = str(formulaire.get("nom_document") or "document")
                variante = str(formulaire.get("variante") or "pseudonymise").strip().lower()
            suffixe = "restaure" if variante == "restaure" else "pseudonymise"
            octets_txt = decompresser_octets_b64(
                contenu_b64,
                "Le contenu du document à exporter est manquant, invalide ou trop volumineux.",
                taille_max=_TAILLE_MAX_EXPORT_DOC,
            )
            texte_source = octets_txt.decode("utf-8")
            base = Path(assainir_nom_fichier(nom_doc)).stem or "document"
            nom_telechargement = assainir_nom_fichier(f"{base}-{suffixe}.{fmt}")
            if fmt == "xlsx":
                donnees = generer_xlsx_depuis_markdown(texte_source, nom_feuille=base)
                media = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
            else:
                donnees = generer_docx_depuis_markdown(
                    texte_source,
                    mode_pseudonymise=(suffixe == "pseudonymise"),
                )
                media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        except (ValueError, UnicodeDecodeError) as erreur:
            return Response(str(erreur), status_code=400, media_type="text/plain; charset=utf-8")

        return Response(
            content=donnees,
            media_type=media,
            headers={"Content-Disposition": f'attachment; filename="{nom_telechargement}"'},
        )

    # Enregistrement direct Starlette pour les routes POST : évite le pré-parsing FastHTML
    # borné à 1 000 champs / 1 Mo et laisse `lire_formulaire` appliquer nos bornes (10k / 25 Mo).
    app.router.routes.extend(
        [
            Route("/analyser", analyser, methods=["POST"]),
            Route("/pseudonymiser", pseudonymiser, methods=["POST"]),
            Route("/restaurer", restaurer, methods=["POST"]),
            Route("/telecharger/mapping", telecharger_mapping, methods=["POST"]),
            Route("/telecharger/rapport/{fmt}", telecharger_rapport, methods=["POST"]),
            Route("/telecharger/document/{fmt}", telecharger_document, methods=["POST"]),
        ]
    )
    if mode_desktop and session_desktop is not None:
        async def session_demarrer(request: Request) -> Response:
            """Échange le jeton de démarrage à usage unique contre un cookie HttpOnly."""
            cookie_existant = request.cookies.get(NOM_COOKIE_SESSION_DESKTOP, "")
            if cookie_existant and secrets.compare_digest(
                cookie_existant,
                session_desktop.valeur_cookie,
            ):
                return RedirectResponse(
                    url="/",
                    status_code=303,
                    headers={"Referrer-Policy": "no-referrer"},
                )

            jeton = str(request.query_params.get("jeton") or "")
            valeur_cookie = session_desktop.echanger_jeton(jeton)
            if valeur_cookie is None:
                return Response(
                    "Lien de démarrage invalide ou déjà utilisé. "
                    "Relancez l'application depuis son raccourci.",
                    status_code=403,
                    media_type="text/plain; charset=utf-8",
                    headers={"Referrer-Policy": "no-referrer"},
                )

            reponse = RedirectResponse(
                url="/",
                status_code=303,
                headers={"Referrer-Policy": "no-referrer"},
            )
            reponse.set_cookie(
                key=NOM_COOKIE_SESSION_DESKTOP,
                value=valeur_cookie,
                httponly=True,
                samesite="strict",
                path="/",
            )
            return reponse

        async def quitter_application(_request: Request) -> HTMLResponse:
            """Purge la mémoire vive et arrête proprement le serveur local Desktop."""
            gestionnaire.fermer()
            if callback_arret is not None:
                callback_arret()
            return HTMLResponse(content=to_xml(page_application_arretee()))

        app.router.routes.extend(
            [
                Route("/session/demarrer", session_demarrer, methods=["GET"]),
                Route("/quitter", quitter_application, methods=["POST"]),
            ]
        )

    enregistrer_routes_ocr(app, gestionnaire)

    return app


app = creer_application()
