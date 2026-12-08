"""Fragments FastHTML de l'étape 4 (formulaire restauration inline + résultat restauré)."""

from __future__ import annotations

import uuid

from fasthtml.common import (
    H2,
    H3,
    Button,
    Code,
    Details,
    Div,
    Form,
    Input,
    Label,
    NotStr,
    P,
    Span,
    Strong,
    Summary,
    Textarea,
)

from pseudonymisateur.comparateur import ResultatComparaison
from pseudonymisateur.http_securite import compresser_octets_b64
from pseudonymisateur.modeles import ResultatRestauration
from pseudonymisateur.rendu_apercu import rendre_apercu_restaure_html
from pseudonymisateur.ui_accueil import champ_mot_de_passe
from pseudonymisateur.ui_icones import (
    icone_check,
    icone_cle,
    icone_copier,
    icone_info,
    icone_telecharger,
)


def ecran_etape_4(
    mapping_b64: str,
    est_mode_rapide: bool,
    texte_reference_b64: str = "",
) -> Div:
    """Construit l'écran 4 du Wizard : collage réponse IA et restauration finale."""
    bloc_mdp_etape4 = (
        Div(
            icone_cle(),
            Div(
                Strong("Restauration automatique en 1 clic"),
                P(
                    "La clé chiffrée de cette session est active en mémoire vive : "
                    "aucun mot de passe à retaper tant que cet onglet reste ouvert.",
                    cls="aide",
                ),
            ),
            cls="info-session-rapide",
        )
        if est_mode_rapide
        else champ_mot_de_passe(
            id_champ="mdp_restauration_inline",
            libelle="Mot de passe saisi à l'étape 2",
        )
    )

    return Div(
        Div(
            Div(
                Div(
                    H2("Étape 4 - Restaurer la réponse de l'IA"),
                    Button(
                        "← Revoir l'étape 3 (copie & exports)",
                        type="button",
                        cls="btn btn-contour btn-sm",
                        **{"data-aller-etape": "3"},
                    ),
                    cls="barre-outils-tableau",
                ),
                P(
                    "Collez ici la réponse de votre IA externe pour réinjecter "
                    "vos vraies données localement (ou utilisez plus tard l'onglet "
                    "« Restaurer » avec votre fichier ",
                    Code(".mapping.enc"),
                    ").",
                    cls="sous-titre-carte",
                ),
                cls="entete-carte",
            ),
            Form(
                Input(type="hidden", name="mapping_chiffre_b64", value=mapping_b64),
                (
                    Input(
                        type="hidden",
                        name="texte_reference_chiffre_b64",
                        value=texte_reference_b64,
                    )
                    if texte_reference_b64
                    else ""
                ),
                Div(
                    Div(
                        Label(
                            "Réponse de l'IA à restaurer",
                            fr="texte_reponse_ia_inline",
                            cls="label-section",
                        ),
                        Textarea(
                            id="texte_reponse_ia_inline",
                            name="texte_reponse_ia",
                            cls="editeur-manuels",
                            required=True,
                            placeholder="Collez ici la réponse produite par l'IA...",
                        ),
                        cls="champ",
                    ),
                    Div(
                        bloc_mdp_etape4,
                        Button(
                            icone_cle(),
                            "Restaurer mes données",
                            type="submit",
                            cls="btn btn-primaire btn-bloc",
                        ),
                        cls="panneau-securite",
                    ),
                    cls="grille-restauration",
                ),
                action="/restaurer",
                method="post",
                id="form-restauration-inline",
                **{
                    "data-ajax-target": "#zone-resultat-restauration-inline",
                    "data-mode-cle": "rapide" if est_mode_rapide else "fichier",
                },
            ),
            Div(id="zone-resultat-restauration-inline"),
            cls="carte",
        ),
        id="ecran-etape-4",
        cls="ecran-etape",
        **{"data-ecran-etape": "4"},
    )


def _construire_panneau_modifications(
    comparaison: ResultatComparaison,
    id_vue_diff: str,
    id_zone_diff: str,
) -> Div:
    """Construit le panneau HTML de l'onglet « Modifications » (diff étape 1 vs étape 4)."""
    elements: list[object] = []
    if comparaison.disponible:
        filtre_modifs = (
            Label(
                Input(
                    type="checkbox",
                    **{"data-filtre-diff": id_zone_diff},
                ),
                Span("Afficher uniquement les passages modifiés"),
                cls="toggle-inline",
            )
            if comparaison.nb_paragraphes_identiques > 0 and comparaison.total_changements > 0
            else ""
        )
        elements.append(
            Div(
                Div(
                    Span(
                        f"{comparaison.nb_paragraphes_modifies} modifié(s)",
                        cls="diff-compteur diff-compteur-modif",
                    ),
                    Span(
                        f"{comparaison.nb_paragraphes_ajoutes} ajouté(s)",
                        cls="diff-compteur diff-compteur-ajout",
                    ),
                    Span(
                        f"{comparaison.nb_paragraphes_supprimes} supprimé(s)",
                        cls="diff-compteur diff-compteur-suppr",
                    ),
                    Span(
                        f"{comparaison.nb_paragraphes_identiques} inchangé(s)",
                        cls="diff-compteur diff-compteur-egal",
                    ),
                    cls="diff-compteurs",
                ),
                filtre_modifs,
                cls="barre-outils-tableau diff-resume",
            )
        )

    if comparaison.message_info:
        elements.append(
            Div(
                icone_info(),
                Div(comparaison.message_info),
                cls="alerte alerte-info",
            )
        )

    if comparaison.disponible and comparaison.html_diff:
        elements.append(
            Div(
                NotStr(comparaison.html_diff),
                id=id_zone_diff,
                cls="feuille-apercu feuille-diff",
            )
        )

    return Div(
        *elements,
        id=id_vue_diff,
        cls="panneau-vue",
        role="tabpanel",
    )


def fragment_resultat_restauration(
    resultat: ResultatRestauration,
    comparaison: ResultatComparaison | None = None,
) -> Div:
    """Rend le document restauré avec bandeau de fin de parcours et bouton Nouveau document."""
    alertes = []
    if resultat.placeholders_non_utilises:
        nb_non_repris = len(resultat.placeholders_non_utilises)
        alertes.append(
            Div(
                icone_info(),
                Details(
                    Summary(
                        Strong(
                            f"{nb_non_repris} repère(s) du document d'origine non repris "
                            "dans cette réponse "
                        ),
                        "(normal si l'IA a produit un résumé)",
                    ),
                    P(", ".join(resultat.placeholders_non_utilises), cls="liste-reperes-detail"),
                    cls="details-reperes",
                ),
                cls="alerte alerte-info",
            )
        )
    if resultat.placeholders_inconnus:
        alertes.append(
            Div(
                icone_info(),
                Div(
                    Strong("Repères inconnus ou modifiés par l'IA : "),
                    ", ".join(resultat.placeholders_inconnus),
                ),
                cls="alerte alerte-avertissement",
            )
        )

    suffixe = uuid.uuid4().hex[:8]
    id_zone_texte = f"texte_restaure_{suffixe}"
    id_zone_apercu = f"apercu_restaure_{suffixe}"
    id_vue_apercu = f"vue_rest_apercu_{suffixe}"
    id_vue_diff = f"vue_rest_diff_{suffixe}"
    id_zone_diff = f"zone_diff_{suffixe}"
    id_vue_brut = f"vue_rest_brut_{suffixe}"
    a_surlignage = bool(resultat.plages_restaurees)
    apercu_html = rendre_apercu_restaure_html(
        resultat.texte_restaure,
        plages_restaurees=resultat.plages_restaurees,
    )
    contenu_restaure_b64 = compresser_octets_b64(resultat.texte_restaure.encode("utf-8"))

    onglet_modifications: object = ""
    panneau_modifications: object = ""
    if comparaison is not None:
        libelle_badge = (
            str(comparaison.total_changements) if comparaison.disponible else "i"
        )
        onglet_modifications = Button(
            "Modifications ",
            Span(libelle_badge, cls="badge-onglet-diff"),
            type="button",
            cls="vue-btn",
            role="tab",
            **{"data-vue-cible": id_vue_diff, "aria-selected": "false"},
        )
        panneau_modifications = _construire_panneau_modifications(
            comparaison,
            id_vue_diff,
            id_zone_diff,
        )

    controle_surlignage = (
        Label(
            Input(
                type="checkbox",
                checked=True,
                **{"data-toggle-surlignage": id_zone_apercu},
            ),
            Span("Surligner les données restaurées"),
            cls="toggle-inline",
        )
        if a_surlignage
        else ""
    )

    return Div(
        Div(
            Div(
                icone_check(),
                Div(
                    Strong("Parcours terminé ✓ — Vos données d'origine ont été restaurées."),
                    P(
                        "Copiez le document mis en forme vers Word/Outlook ou téléchargez-le "
                        "en .docx. Vous pouvez ensuite traiter un nouveau document.",
                        cls="aide",
                    ),
                ),
                Button(
                    "Traiter un nouveau document",
                    type="button",
                    cls="btn btn-contour btn-sm",
                    **{"data-nouveau-document": "1"},
                ),
                cls="bandeau-termine",
                role="status",
            ),
            Div(
                Div(
                    H3("Document restauré (100 % local)"),
                    Span(
                        icone_check(),
                        f"{resultat.placeholders_restaures} / {resultat.placeholders_total} "
                        "donnée(s) restaurée(s)",
                        cls="pill-succes",
                    ),
                    cls="barre-outils-titre",
                ),
                Div(
                    Button(
                        icone_copier(),
                        "Copier pour Word / Outlook",
                        type="button",
                        cls="btn btn-primaire btn-sm",
                        **{
                            "data-copier-riche-id": id_zone_apercu,
                            "data-copier-fallback-id": id_zone_texte,
                        },
                    ),
                    Form(
                        Input(type="hidden", name="contenu_b64", value=contenu_restaure_b64),
                        Input(type="hidden", name="nom_document", value="document"),
                        Input(type="hidden", name="variante", value="restaure"),
                        Button(
                            icone_telecharger(),
                            "Télécharger en Word (.docx)",
                            type="submit",
                            cls="btn btn-contour btn-sm",
                            title="Document Word neuf sans métadonnées",
                        ),
                        action="/telecharger/document/docx",
                        method="post",
                        cls="form-inline",
                    ),
                    cls="barre-outils-actions",
                ),
                cls="barre-outils-tableau",
            ),
            *alertes,
            Div(
                Div(
                    Button(
                        "Aperçu mis en forme",
                        type="button",
                        cls="vue-btn actif",
                        role="tab",
                        **{"data-vue-cible": id_vue_apercu, "aria-selected": "true"},
                    ),
                    onglet_modifications,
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
                    (
                        Div(
                            controle_surlignage,
                            cls="actions-volet-brut barre-onglets-restaure",
                        )
                        if a_surlignage
                        else ""
                    ),
                    Div(
                        NotStr(apercu_html),
                        id=id_zone_apercu,
                        cls=(
                            "feuille-apercu feuille-restauree surlignage-actif"
                            if a_surlignage
                            else "feuille-apercu feuille-restauree"
                        ),
                    ),
                    id=id_vue_apercu,
                    cls="panneau-vue actif",
                    role="tabpanel",
                ),
                panneau_modifications,
                Div(
                    Div(
                        Span("Version texte brut", cls="aide-inline"),
                        Button(
                            icone_copier(),
                            "Copier le texte brut",
                            type="button",
                            cls="btn btn-contour btn-xs",
                            **{"data-copier-id": id_zone_texte},
                        ),
                        cls="actions-volet-brut",
                    ),
                    Textarea(
                        resultat.texte_restaure,
                        id=id_zone_texte,
                        cls="editeur-resultat",
                        readonly=True,
                    ),
                    id=id_vue_brut,
                    cls="panneau-vue",
                    role="tabpanel",
                ),
                cls="champ bloc-vues-restaure",
                **{"data-groupe-vue": f"restaure-{suffixe}"},
            ),
            cls="carte carte-restauree",
        ),
        **{"data-etape-rendue": "4"},
    )
