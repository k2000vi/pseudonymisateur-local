"""Composants FastHTML pour l'onglet OCR 100 % hors-ligne et le suivi temps réel."""

from __future__ import annotations

from fasthtml.common import (
    H2,
    H3,
    A,
    Button,
    Div,
    Form,
    Input,
    Label,
    Li,
    NotStr,
    P,
    Progress,
    Section,
    Span,
    Strong,
    Textarea,
    Ul,
)

from pseudonymisateur import config
from pseudonymisateur.gestionnaire_jobs import EtatJobOCR
from pseudonymisateur.rendu_apercu import rendre_apercu_restaure_html
from pseudonymisateur.ui_champs import alerte_erreur, zone_dropzone
from pseudonymisateur.ui_icones import (
    icone_bouclier,
    icone_check,
    icone_copier,
    icone_info,
    icone_scan,
    icone_telecharger,
)

_NB_LOGS_AFFICHES = 8


def panneau_ocr(ocr_actif: bool = True) -> Section:
    """Construit l'onglet 3 : compilateur OCR multi-PDF vers Markdown (100 % hors-ligne)."""
    alerte_indisponible = (
        Div(
            icone_info(),
            Div(
                Strong("Module de lecture des scans indisponible : "),
                "les composants de reconnaissance de texte ne sont pas installés "
                "sur ce serveur.",
            ),
            cls="alerte alerte-avertissement",
            role="status",
        )
        if not ocr_actif
        else ""
    )

    attrs_bouton: dict[str, object] = {"type": "submit", "cls": "btn btn-primaire btn-lg"}
    if not ocr_actif:
        attrs_bouton["disabled"] = True

    return Section(
        Div(
            Div(
                H2("PDF scannés — Extraire et fusionner le texte"),
                P(
                    "Transformez un ou plusieurs PDF scannés (documents numérisés ou "
                    "photographiés) en texte exploitable directement sur le réseau interne, "
                    "sans aucun envoi vers internet.",
                    cls="sous-titre-carte",
                ),
                cls="entete-carte",
            ),
            alerte_indisponible,
            Form(
                Div(
                    Div(
                        Label(
                            "Fichiers PDF scannés (un ou plusieurs)",
                            fr="fichiers_pdf",
                            cls="label-section",
                        ),
                        zone_dropzone(
                            id_champ="fichiers_pdf",
                            nom_champ="fichiers_pdf",
                            accept=".pdf",
                            titre="Glissez-déposez un ou plusieurs PDF scannés ici",
                            sous_titre=(
                                f"jusqu'à {config.OCR_MAX_PDFS_PAR_JOB} PDF · "
                                f"{config.TAILLE_MAX_UPLOAD_MO} Mo/fichier "
                                f"({config.OCR_MAX_TAILLE_LOT_MO} Mo max par lot) · "
                                f"{config.OCR_MAX_PAGES_PAR_PDF} pages max/PDF"
                            ),
                            requis=True,
                            multiple=True,
                        ),
                        cls="colonne-source",
                    ),
                    Div(
                        Div(
                            Label(
                                "Titre du document final",
                                fr="titre_ocr",
                                cls="label-section",
                            ),
                            Input(
                                id="titre_ocr",
                                name="titre",
                                type="text",
                                maxlength="140",
                                placeholder="Ex. Dossier marché public — pièces scannées",
                            ),
                            P(
                                "Utilisé comme titre principal du document et nom du fichier "
                                "téléchargé (facultatif).",
                                cls="aide",
                            ),
                            cls="champ",
                        ),
                        Div(
                            icone_info(),
                            Div(
                                Strong("100 % hors internet et éphémère : "),
                                f"les images temporaires sont supprimées immédiatement après "
                                f"lecture et le texte extrait est effacé automatiquement après "
                                f"{config.TTL_JOB_OCR_SECONDES // 60} minutes.",
                            ),
                            cls="alerte alerte-info",
                        ),
                        Button(
                            icone_scan(),
                            "Extraire le texte des PDF scannés",
                            **attrs_bouton,
                        ),
                        cls="panneau-securite",
                    ),
                    cls="grille-restauration",
                ),
                action="/ocr/lancer",
                method="post",
                enctype="multipart/form-data",
                id="form-ocr-lancer",
                **{"data-ajax-target": "#zone-suivi-ocr"},
            ),
            cls="carte",
        ),
        Div(id="zone-suivi-ocr", **{"aria-live": "polite"}),
        id="panneau-ocr",
        cls="panneau",
    )


def fragment_suivi_ocr(job: EtatJobOCR) -> Div:
    """Rend l'état courant d'un job OCR (jauge `<progress>` CSP-safe ou résultat final)."""
    if job.statut == "erreur":
        return alerte_erreur(
            job.message_erreur or "La lecture du document scanné a échoué."
        )

    if job.statut in {"en_attente", "en_cours"}:
        pourcent = job.pourcentage
        libelle_pages = (
            f"Page {job.page_courante} / {job.total_pages}"
            if job.total_pages > 0
            else "Préparation des pages..."
        )
        dernier_logs = job.logs[-_NB_LOGS_AFFICHES:]
        titre_etat = (
            f"Lecture du PDF scanné en cours ({job.nom_document})"
            if job.mode == "analyse"
            else f"Extraction du texte en cours — {job.titre}"
        )
        return Div(
            Div(
                Div(
                    icone_scan(),
                    Div(
                        H3(titre_etat),
                        P(
                            f"{libelle_pages} · {pourcent} %",
                            cls="sous-titre-carte",
                        ),
                    ),
                    cls="entete-ocr-suivi",
                ),
                Progress(
                    value=str(pourcent),
                    max="100",
                    cls="barre-progression",
                    **{"aria-label": f"Progression de la lecture du scan : {pourcent} %"},
                ),
                Ul(*[Li(ligne) for ligne in dernier_logs], cls="journal-ocr")
                if dernier_logs
                else "",
                cls="carte carte-ocr-suivi",
            ),
            **{
                "data-ocr-poll": f"/ocr/statut/{job.job_id}",
                "data-ocr-mode": job.mode,
            },
        )

    markdown = job.markdown_resultat or ""
    id_texte = f"texte-ocr-{job.job_id}"
    id_vue_apercu = f"vue-ocr-apercu-{job.job_id}"
    id_vue_brut = f"vue-ocr-brut-{job.job_id}"
    apercu_html = rendre_apercu_restaure_html(markdown)
    minutes_ttl = max(1, config.TTL_JOB_OCR_SECONDES // 60)

    return Div(
        Div(
            Div(
                Div(
                    H2(f"Extraction terminée — {job.titre}"),
                    Div(
                        Span(f"{job.total_pages} page(s)", cls="meta-pill"),
                        Span(f"{len(markdown)} caractères", cls="meta-pill"),
                        cls="ligne-meta",
                    ),
                ),
                cls="entete-carte",
            ),
            Div(
                icone_check(),
                Div(
                    Strong("Texte extrait 100 % localement : "),
                    "vous pouvez l'envoyer directement vers le Pseudonymiseur en un clic "
                    "ou télécharger le fichier texte.",
                ),
                cls="alerte alerte-succes",
            ),
            Div(
                Button(
                    icone_bouclier(),
                    "Envoyer ce texte vers le Pseudonymiseur",
                    type="button",
                    cls="btn btn-primaire",
                    **{"data-ocr-vers-pseudo": f"/ocr/vers-pseudonymiseur/{job.job_id}"},
                ),
                A(
                    icone_telecharger(),
                    "Télécharger le texte (.md)",
                    href=f"/ocr/telecharger/{job.job_id}",
                    cls="btn btn-contour",
                ),
                Button(
                    icone_copier(),
                    "Copier le texte",
                    type="button",
                    cls="btn btn-contour",
                    **{"data-copier-id": id_texte},
                ),
                Button(
                    "Effacer de la mémoire",
                    type="button",
                    cls="btn btn-contour btn-sm",
                    **{"data-ocr-purger": f"/ocr/purger/{job.job_id}"},
                ),
                cls="barre-actions-export",
            ),
            Div(
                Div(
                    Button(
                        "Aperçu mis en forme",
                        type="button",
                        cls="vue-btn actif",
                        role="tab",
                        **{"data-vue-cible": id_vue_apercu, "aria-selected": "true"},
                    ),
                    Button(
                        "Texte brut",
                        type="button",
                        cls="vue-btn",
                        role="tab",
                        **{"data-vue-cible": id_vue_brut, "aria-selected": "false"},
                    ),
                    cls="onglets-vue",
                    role="tablist",
                ),
                Div(
                    Div(
                        NotStr(apercu_html),
                        cls="feuille-apercu feuille-apercu-scroll",
                    ),
                    id=id_vue_apercu,
                    cls="panneau-vue actif",
                    role="tabpanel",
                ),
                Div(
                    Textarea(
                        markdown,
                        id=id_texte,
                        readonly=True,
                        cls="editeur-resultat",
                    ),
                    id=id_vue_brut,
                    cls="panneau-vue",
                    role="tabpanel",
                ),
                **{"data-groupe-vue": f"ocr-{job.job_id}"},
            ),
            P(
                f"Sécurité : ce texte reste uniquement en mémoire vive et sera effacé "
                f"automatiquement sous {minutes_ttl} min.",
                cls="aide",
            ),
            cls="carte",
        )
    )


def fragment_ocr_purge() -> Div:
    """Confirme l'effacement manuel d'un résultat OCR de la mémoire serveur."""
    return Div(
        icone_check(),
        Div("Le texte extrait a été effacé de la mémoire du serveur."),
        cls="alerte alerte-info",
        role="status",
    )
