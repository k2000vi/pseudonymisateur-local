"""Fragments FastHTML de l'étape 3 (résultat pseudonymisé + ré-export restauration)."""

from __future__ import annotations

from fasthtml.common import (
    H2,
    Button,
    Div,
    Form,
    Input,
    Label,
    NotStr,
    P,
    Span,
    Strong,
    Textarea,
)

from pseudonymisateur.constantes import (
    AVERTISSEMENT_CONFORMITE_RGPD,
    LIBELLES_TYPES_ENTITES,
)
from pseudonymisateur.http_securite import compresser_octets_b64
from pseudonymisateur.modeles import RapportRGPD, ResultatPseudonymisation
from pseudonymisateur.rendu_apercu import rendre_apercu_pseudonymise_html
from pseudonymisateur.ui_icones import (
    icone_check,
    icone_cle,
    icone_copier,
    icone_info,
    icone_telecharger,
)
from pseudonymisateur.ui_restauration import ecran_etape_4, fragment_resultat_restauration

CONSIGNE_IA_DEFAUT: str = (
    "Consigne importante : conserve exactement les repères entre doubles crochets "
    "[[...]] tels quels dans ta réponse, sans les traduire ni les modifier."
)


def _ecran_etape_3(
    resultat: ResultatPseudonymisation,
    rapport: RapportRGPD,
    mapping_b64: str,
    rapport_b64: str,
    est_tableur: bool,
    est_mode_rapide: bool,
) -> Div:
    """Construit l'écran 3 du Wizard : aperçu, exports et passage explicite vers l'étape 4."""
    badges = [
        Span(LIBELLES_TYPES_ENTITES.get(cat, cat), cls="badge")
        for cat in resultat.categories_detectees
    ]
    apercu_html = rendre_apercu_pseudonymise_html(
        resultat.texte_pseudonymise,
        est_tableur=est_tableur,
    )
    libelle_vue = "Aperçu tableau" if est_tableur else "Aperçu document"
    classe_feuille = "feuille-apercu feuille-tableur" if est_tableur else "feuille-apercu"
    contenu_pseudo_b64 = compresser_octets_b64(resultat.texte_pseudonymise.encode("utf-8"))
    fmt_export = "xlsx" if est_tableur else "docx"
    libelle_export = (
        "Télécharger en Excel (.xlsx)" if est_tableur else "Télécharger en Word (.docx)"
    )

    bouton_export_doc = Form(
        Input(type="hidden", name="contenu_b64", value=contenu_pseudo_b64),
        Input(type="hidden", name="nom_document", value=resultat.nom_document),
        Input(type="hidden", name="variante", value="pseudonymise"),
        Button(
            icone_telecharger(),
            libelle_export,
            type="submit",
            cls="btn btn-accent" if est_mode_rapide else "btn btn-contour",
            title="Fichier neuf purgé des métadonnées d'auteur (prêt pour l'IA)",
        ),
        action=f"/telecharger/document/{fmt_export}",
        method="post",
    )

    bouton_cle = (
        Span(
            icone_cle(),
            "Aller-retour rapide actif (clé éphémère en mémoire)",
            cls="pill-session-rapide",
        )
        if est_mode_rapide
        else Form(
            Input(type="hidden", name="mapping_chiffre_b64", value=mapping_b64),
            Input(type="hidden", name="nom_document", value=resultat.nom_document),
            Button(
                icone_telecharger(),
                "Télécharger la clé (.mapping.enc)",
                type="submit",
                cls="btn btn-accent",
            ),
            action="/telecharger/mapping",
            method="post",
        )
    )

    return Div(
        Div(
            Div(
                H2("Étape 3 - Texte pseudonymisé prêt pour une IA externe"),
                Div(
                    Span(
                        icone_check(),
                        f"{resultat.nombre_placeholders} donnée(s) masquée(s)",
                        cls="pill-succes",
                    ),
                    Span(f"Réf. {rapport.reference}", cls="meta-pill"),
                    cls="ligne-meta",
                ),
                P(
                    "Vos données sensibles sont protégées. Copiez ou téléchargez le document "
                    "pour l'envoyer à une IA externe, puis passez à l'étape 4 "
                    "dès que vous avez sa réponse.",
                    cls="sous-titre-carte",
                ),
                cls="entete-carte",
            ),
            Div(*badges, cls="badges") if badges else "",
            Div(
                Button(
                    icone_copier(),
                    "Copier pour l'IA",
                    type="button",
                    cls="btn btn-primaire",
                    **{
                        "data-copier-id": "texte_pseudonymise_sortie",
                        "data-consigne-id": "inclure_consigne_ia",
                        "data-consigne-texte": CONSIGNE_IA_DEFAUT,
                    },
                ),
                bouton_export_doc,
                bouton_cle,
                Form(
                    Input(type="hidden", name="rapport_json_b64", value=rapport_b64),
                    Button(
                        icone_telecharger(),
                        "Attestation RGPD",
                        type="submit",
                        cls="btn btn-contour",
                        title="Ouvrir ou imprimer en PDF l'attestation RGPD",
                    ),
                    action="/telecharger/rapport/html",
                    method="post",
                ),
                cls="barre-exports",
            ),
            Label(
                Input(id="inclure_consigne_ia", type="checkbox", checked=True),
                Span(
                    "Joindre automatiquement la consigne pour que l'IA conserve les repères "
                    "sans les modifier"
                ),
                cls="case-option case-consigne",
            ),
            Div(
                Div(
                    Div(
                        Button(
                            libelle_vue,
                            type="button",
                            cls="vue-btn actif",
                            role="tab",
                            **{"data-vue-cible": "vue-pseudo-apercu", "aria-selected": "true"},
                        ),
                        Button(
                            "Texte brut (format IA)",
                            type="button",
                            cls="vue-btn",
                            role="tab",
                            **{"data-vue-cible": "vue-pseudo-brut", "aria-selected": "false"},
                        ),
                        cls="onglets-vue",
                        role="tablist",
                    ),
                    Span(
                        "Le bouton « Copier pour l'IA » envoie le format léger optimisé.",
                        cls="aide-inline",
                    ),
                    cls="barre-outils-tableau",
                ),
                Div(
                    Div(NotStr(apercu_html), cls=classe_feuille),
                    id="vue-pseudo-apercu",
                    cls="panneau-vue actif",
                    role="tabpanel",
                ),
                Div(
                    Div(
                        Label(
                            "Texte brut optimisé IA (lecture seule)",
                            fr="texte_pseudonymise_sortie",
                            cls="label-section",
                        ),
                        Form(
                            Input(type="hidden", name="rapport_json_b64", value=rapport_b64),
                            Button(
                                icone_telecharger(),
                                "Attestation RGPD (Markdown)",
                                type="submit",
                                cls="btn btn-contour btn-xs",
                            ),
                            action="/telecharger/rapport/md",
                            method="post",
                            cls="form-inline",
                        ),
                        cls="actions-volet-brut",
                    ),
                    Textarea(
                        resultat.texte_pseudonymise,
                        id="texte_pseudonymise_sortie",
                        cls="editeur-resultat",
                        readonly=True,
                    ),
                    id="vue-pseudo-brut",
                    cls="panneau-vue",
                    role="tabpanel",
                ),
                cls="champ",
                **{"data-groupe-vue": "pseudo"},
            ),
            Div(
                icone_info(),
                Div(Strong("Rappel RGPD (Art. 4(5)) : "), AVERTISSEMENT_CONFORMITE_RGPD),
                cls="alerte alerte-avertissement",
            ),
            Div(
                Div(
                    Button(
                        "← Modifier la vérification",
                        type="button",
                        cls="btn btn-contour",
                        **{"data-aller-etape": "2"},
                    ),
                    Button(
                        "Nouveau document",
                        type="button",
                        cls="btn btn-contour",
                        **{"data-nouveau-document": "1"},
                    ),
                    cls="barre-outils-actions",
                ),
                Button(
                    "J'ai la réponse de l'IA → Passer à la restauration",
                    type="button",
                    cls="btn btn-primaire btn-lg",
                    **{"data-aller-etape": "4"},
                ),
                cls="barre-actions-carte",
            ),
            cls="carte",
        ),
        id="ecran-etape-3",
        cls="ecran-etape actif",
        **{"data-ecran-etape": "3"},
    )


def fragment_resultat_pseudonymisation(
    resultat: ResultatPseudonymisation,
    rapport: RapportRGPD,
    mapping_b64: str,
    rapport_b64: str,
    est_tableur: bool = False,
    mode_cle: str = "fichier",
    texte_reference_b64: str = "",
) -> Div:
    """Rend les écrans séparés Étape 3 et Étape 4 du parcours Wizard."""
    est_mode_rapide = mode_cle == "rapide"
    return Div(
        _ecran_etape_3(resultat, rapport, mapping_b64, rapport_b64, est_tableur, est_mode_rapide),
        ecran_etape_4(
            mapping_b64,
            est_mode_rapide,
            texte_reference_b64=texte_reference_b64,
        ),
        **{"data-etape-rendue": "3"},
    )


__all__ = [
    "CONSIGNE_IA_DEFAUT",
    "fragment_resultat_pseudonymisation",
    "fragment_resultat_restauration",
]
