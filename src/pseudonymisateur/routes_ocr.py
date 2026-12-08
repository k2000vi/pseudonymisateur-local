"""Routes HTTP Starlette pour le module OCR 100 % hors-ligne et l'auto-OCR."""

from __future__ import annotations

from fasthtml.common import to_xml
from starlette.datastructures import UploadFile
from starlette.requests import Request
from starlette.responses import HTMLResponse, Response
from starlette.routing import Route

from pseudonymisateur import config
from pseudonymisateur.detecteur import detecter_entites, pretraiter_texte_casse
from pseudonymisateur.gestionnaire_jobs import (
    EtatJobOCR,
    GestionnaireJobsOCR,
    est_job_id_valide,
)
from pseudonymisateur.http_securite import (
    _MARGE_MULTIPART_OCTETS,
    encoder_document,
    lire_upload_borne,
    ouvrir_formulaire,
)
from pseudonymisateur.modeles import DocumentExtrait
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_texte,
)
from pseudonymisateur.ui_composants import alerte_erreur, fragment_revue_humaine
from pseudonymisateur.ui_ocr import fragment_ocr_purge, fragment_suivi_ocr


def _reponse_fragment(composant: object) -> HTMLResponse:
    """Sérialise un composant FastHTML en fragment HTML pur."""
    return HTMLResponse(content=to_xml(composant))


def _preparer_revue_depuis_document(
    document: DocumentExtrait,
    activer_filtre_renforce: bool,
) -> HTMLResponse:
    """Détecte les entités d'un `DocumentExtrait` OCRisé et renvoie l'étape 2."""
    texte_prepare = pretraiter_texte_casse(document.texte)
    entites = detecter_entites(texte_prepare, activer_filtre_renforce=activer_filtre_renforce)
    document_b64 = encoder_document(document)
    return _reponse_fragment(
        fragment_revue_humaine(document, entites, document_b64, activer_filtre_renforce)
    )


def reponse_job_ocr(gestionnaire: GestionnaireJobsOCR, job: EtatJobOCR) -> HTMLResponse:
    """Rend le fragment adapté à l'état d'un job (élimine toute race condition auto-OCR)."""
    if (
        job.mode == "analyse"
        and job.statut == "termine"
        and job.document_extrait is not None
    ):
        document = job.document_extrait
        filtre = job.activer_filtre_renforce
        # Purge immédiate dès transfert vers l'étape 2 : zéro donnée résiduelle en RAM.
        gestionnaire.supprimer_job(job.job_id)
        return _preparer_revue_depuis_document(document, filtre)

    return _reponse_fragment(fragment_suivi_ocr(job))


def enregistrer_routes_ocr(app: object, gestionnaire: GestionnaireJobsOCR) -> None:
    """Enregistre les routes POST/GET OCR sur le routeur Starlette de l'application."""

    async def ocr_lancer(request: Request) -> HTMLResponse:
        """Valide un ou plusieurs PDF scannés (taille unitaire + lot) et lance le job."""
        try:
            async with ouvrir_formulaire(
                request,
                max_files=config.OCR_MAX_PDFS_PAR_JOB,
                taille_max_requete=config.OCR_MAX_TAILLE_LOT_OCTETS + _MARGE_MULTIPART_OCTETS,
            ) as formulaire:
                titre = str(formulaire.get("titre") or "")
                entrees_fichiers = formulaire.getlist("fichiers_pdf")

                fichiers_pdf: list[tuple[str, bytes]] = []
                taille_cumulee = 0
                for element in entrees_fichiers:
                    if (
                        isinstance(element, UploadFile)
                        and element.filename
                        and element.filename.strip()
                    ):
                        if len(fichiers_pdf) >= config.OCR_MAX_PDFS_PAR_JOB:
                            raise ValueError(
                                f"Trop de fichiers PDF fournis. Limite autorisée : "
                                f"{config.OCR_MAX_PDFS_PAR_JOB} PDF par compilation."
                            )
                        octets = await lire_upload_borne(element, config.TAILLE_MAX_UPLOAD_OCTETS)
                        taille_cumulee += len(octets)
                        if taille_cumulee > config.OCR_MAX_TAILLE_LOT_OCTETS:
                            raise ValueError(
                                f"La taille cumulée des PDF dépasse la limite autorisée "
                                f"({config.OCR_MAX_TAILLE_LOT_MO} Mo par compilation)."
                            )
                        fichiers_pdf.append((element.filename, octets))

                if not fichiers_pdf:
                    raise ValueError("Veuillez sélectionner au moins un fichier PDF scanné.")

                job_id = gestionnaire.soumettre_compilation(fichiers_pdf, titre=titre)
                job = gestionnaire.obtenir_job(job_id)
                if job is None:
                    raise ValueError(
                        "Impossible d'initialiser le suivi de la lecture des documents."
                    )
        except ValueError as erreur:
            return _reponse_fragment(alerte_erreur(str(erreur)))

        return reponse_job_ocr(gestionnaire, job)

    async def ocr_analyser_scan(request: Request) -> HTMLResponse:
        """Démarre un OCR automatique sur le PDF scanné soumis à l'étape 1."""
        try:
            async with ouvrir_formulaire(request, max_files=1) as formulaire:
                fichier = formulaire.get("fichier")
                filtre_renforce = str(formulaire.get("activer_filtre_renforce") or "") == "1"

                if not (
                    isinstance(fichier, UploadFile)
                    and fichier.filename
                    and fichier.filename.strip()
                ):
                    raise ValueError(
                        "Veuillez sélectionner le fichier PDF scanné à lire."
                    )

                contenu = await lire_upload_borne(fichier, config.TAILLE_MAX_UPLOAD_OCTETS)
                job_id = gestionnaire.soumettre_analyse_scan(
                    nom_fichier=fichier.filename,
                    contenu_pdf=contenu,
                    activer_filtre_renforce=filtre_renforce,
                )
                job = gestionnaire.obtenir_job(job_id)
                if job is None:
                    raise ValueError(
                        "Impossible d'initialiser le suivi de la lecture automatique."
                    )
        except ValueError as erreur:
            return _reponse_fragment(alerte_erreur(str(erreur)))

        return reponse_job_ocr(gestionnaire, job)

    async def ocr_statut(request: Request) -> HTMLResponse:
        """Renvoie l'avancement d'un job OCR ou bascule sur l'étape 2 en fin d'auto-OCR."""
        job_id = str(request.path_params.get("job_id") or "")
        job = gestionnaire.obtenir_job(job_id)
        if job is None:
            return _reponse_fragment(
                alerte_erreur(
                    "Ce traitement a expiré ou n'existe plus. Veuillez relancer l'opération."
                )
            )

        return reponse_job_ocr(gestionnaire, job)

    async def ocr_telecharger(request: Request) -> Response:
        """Renvoie le Markdown compilé d'un job de compilation terminé en `.md`."""
        job_id = str(request.path_params.get("job_id") or "")
        if not est_job_id_valide(job_id):
            return Response(
                "Identifiant de tâche OCR invalide.",
                status_code=400,
                media_type="text/plain; charset=utf-8",
            )

        job = gestionnaire.obtenir_job(job_id)
        if (
            job is None
            or job.mode != "compilation"
            or job.statut != "termine"
            or job.markdown_resultat is None
        ):
            return Response(
                "Résultat OCR introuvable, expiré ou encore en cours de traitement.",
                status_code=404,
                media_type="text/plain; charset=utf-8",
            )

        nom_fichier = assainir_nom_fichier(job.nom_document)
        if not nom_fichier.endswith(".md"):
            nom_fichier = assainir_nom_fichier(f"{nom_fichier}.md")
        return Response(
            content=job.markdown_resultat.encode("utf-8"),
            media_type="text/markdown; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{nom_fichier}"'},
        )

    async def ocr_vers_pseudonymiseur(request: Request) -> HTMLResponse:
        """Transfère le Markdown d'une compilation OCR vers l'étape 2 (revue humaine)."""
        job_id = str(request.path_params.get("job_id") or "")
        job = gestionnaire.obtenir_job(job_id)
        if (
            job is None
            or job.mode != "compilation"
            or job.statut != "termine"
            or not (job.markdown_resultat or "").strip()
        ):
            return _reponse_fragment(
                alerte_erreur(
                    "Ce texte extrait n'est plus disponible en mémoire. "
                    "Veuillez relancer l'extraction."
                )
            )

        markdown = job.markdown_resultat or ""
        document = DocumentExtrait(
            nom_fichier=assainir_nom_fichier(job.nom_document),
            format_source="pdf_scan",
            empreinte_sha256=calculer_empreinte_sha256_texte(markdown),
            texte=markdown,
            est_scan=False,
        )
        return _preparer_revue_depuis_document(document, activer_filtre_renforce=False)

    async def ocr_purger(request: Request) -> HTMLResponse:
        """Supprime immédiatement un résultat OCR de la mémoire vive du serveur."""
        job_id = str(request.path_params.get("job_id") or "")
        gestionnaire.supprimer_job(job_id)
        return _reponse_fragment(fragment_ocr_purge())

    app.router.routes.extend(  # type: ignore[attr-defined]
        [
            Route("/ocr/lancer", ocr_lancer, methods=["POST"]),
            Route("/ocr/analyser-scan", ocr_analyser_scan, methods=["POST"]),
            Route("/ocr/statut/{job_id}", ocr_statut, methods=["GET"]),
            Route("/ocr/telecharger/{job_id}", ocr_telecharger, methods=["GET"]),
            Route(
                "/ocr/vers-pseudonymiseur/{job_id}",
                ocr_vers_pseudonymiseur,
                methods=["POST"],
            ),
            Route("/ocr/purger/{job_id}", ocr_purger, methods=["POST"]),
        ]
    )
