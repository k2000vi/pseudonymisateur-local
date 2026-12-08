"""Fragments dynamiques FastHTML de revue humaine (et ré-exports UI)."""

from __future__ import annotations

import json
from collections import Counter

from fasthtml.common import (
    H2,
    H3,
    Button,
    Code,
    Div,
    Form,
    Input,
    Label,
    NotStr,
    Option,
    P,
    Select,
    Span,
    Strong,
    Table,
    Tbody,
    Td,
    Textarea,
    Th,
    Thead,
    Tr,
)

from pseudonymisateur.constantes import LIBELLES_TYPES_ENTITES
from pseudonymisateur.detecteur import pretraiter_texte_casse
from pseudonymisateur.modeles import DocumentExtrait, EntiteSensible
from pseudonymisateur.rendu_apercu import rendre_apercu_source_surligne_html
from pseudonymisateur.ui_accueil import alerte_erreur, alerte_pdf_scanne, page_accueil
from pseudonymisateur.ui_champs import panneau_cle_et_rgpd
from pseudonymisateur.ui_icones import icone_bouclier, icone_info
from pseudonymisateur.ui_resultats import (
    fragment_resultat_pseudonymisation,
    fragment_resultat_restauration,
)

_NB_LIGNES_APERCU_ETAPE2: int = 10


def _bloc_colonnes_tableur(document: DocumentExtrait) -> Div:
    """Rend la sélection de colonnes par puces ET par clic direct sur les en-têtes Excel."""
    colonnes = document.colonnes_tableur or []
    lignes = document.lignes_tableur or []

    puces = [
        Label(
            Input(
                type="checkbox",
                name="colonnes_a_masquer",
                value=col,
                **{"data-colonne-checkbox": str(idx_col)},
            ),
            Span(col),
            cls="puce-colonne",
        )
        for idx_col, col in enumerate(colonnes)
    ]

    entetes_excel = [
        Th(
            Span(col, cls="th-colonne-nom"),
            Span("Masquer", cls="th-colonne-etat"),
            cls="th-colonne-cliquable",
            role="button",
            tabindex="0",
            title=f"Cliquer pour masquer ou conserver la colonne « {col} »",
            **{
                "data-colonne-toggle": str(idx_col),
                "aria-pressed": "false",
            },
        )
        for idx_col, col in enumerate(colonnes)
    ]

    apercu_lignes = [
        Tr(
            Td(str(idx), cls="col-index-excel"),
            *[
                Td(ligne.get(col, "")[:80], **{"data-colonne-index": str(idx_col)})
                for idx_col, col in enumerate(colonnes)
            ],
        )
        for idx, ligne in enumerate(lignes[:_NB_LIGNES_APERCU_ETAPE2], 1)
    ]

    note_lignes = (
        P(
            f"Aperçu des {_NB_LIGNES_APERCU_ETAPE2} premières lignes sur {len(lignes)} "
            "(toutes les lignes seront traitées).",
            cls="note-troncature",
        )
        if len(lignes) > _NB_LIGNES_APERCU_ETAPE2
        else ""
    )

    return Div(
        Div(
            H3(f"Mode tableur détecté ({len(colonnes)} colonnes · {len(lignes)} lignes)"),
            P(
                "Cliquez directement sur l'en-tête d'une colonne du tableau (ou sur sa puce) "
                "pour la masquer intégralement tout en conservant les regroupements.",
                cls="aide",
            ),
        ),
        Div(*puces, cls="grille-puces"),
        Label(
            Input(type="checkbox", name="activer_detection_auto", value="1", checked=True),
            Span("Détecter aussi automatiquement les données sensibles dans les autres colonnes"),
            cls="case-option",
        ),
        Div(
            Div(
                Table(
                    Thead(Tr(Th("#", cls="col-index-excel"), *entetes_excel)),
                    Tbody(*apercu_lignes),
                    cls="table-apercu table-excel",
                ),
                cls="tableau-wrapper tableau-apercu-scroll",
            ),
            note_lignes,
        )
        if apercu_lignes
        else "",
        cls="section-tableur",
    )


def fragment_revue_humaine(
    document: DocumentExtrait,
    entites: list[EntiteSensible],
    document_b64: str,
    activer_filtre_renforce: bool,
) -> Div:
    """Rend l'étape 2 : aperçu interactif (clic pastilles/colonnes + sélection) + clé/RGPD."""
    compteur_valeurs: Counter[tuple[str, str]] = Counter(
        (e.type_entite, e.valeur_originale) for e in entites
    )
    entites_triees = sorted(compteur_valeurs.items(), key=lambda item: (item[0][0], item[0][1]))

    lignes_entites = []
    valeurs_toutes: list[str] = []
    compteur_categories: Counter[str] = Counter()
    for (type_entite, valeur), nb in entites_triees:
        libelle = LIBELLES_TYPES_ENTITES.get(type_entite, type_entite)
        valeurs_toutes.append(valeur)
        compteur_categories[type_entite] += 1
        lignes_entites.append(
            Tr(
                Td(
                    Input(
                        type="checkbox",
                        name="entites_conservees",
                        value=valeur,
                        checked=True,
                    ),
                    cls="col-case",
                ),
                Td(Span(libelle, cls="badge")),
                Td(Code(valeur)),
                Td(str(nb), cls="col-num"),
                cls="ligne-entite-revue",
                **{
                    "data-entite-cat": type_entite,
                    "data-entite-texte": valeur.lower(),
                },
            )
        )
    toutes_entites_json = json.dumps(valeurs_toutes, ensure_ascii=False)
    nb_total = len(entites_triees)

    options_categories = [
        Option(f"Toutes les catégories ({nb_total})", value=""),
        *[
            Option(
                f"{LIBELLES_TYPES_ENTITES.get(cat, cat)} ({compte})",
                value=cat,
            )
            for cat, compte in sorted(compteur_categories.items())
        ],
    ]

    tableau_liste = (
        Div(
            Div(
                Div(
                    H3("Données sensibles détectées automatiquement"),
                    Span(
                        f"{nb_total} valeur(s)",
                        id="compteur-lignes-filtrees",
                        cls="compteur-pill",
                    ),
                    cls="barre-outils-titre",
                ),
                Div(
                    Button(
                        "Tout cocher",
                        type="button",
                        cls="btn btn-contour btn-sm",
                        title="Cocher toutes les lignes actuellement affichées",
                        **{"data-basculer-entites": "tous"},
                    ),
                    Button(
                        "Tout décocher",
                        type="button",
                        cls="btn btn-contour btn-sm",
                        title="Décocher toutes les lignes actuellement affichées",
                        **{"data-basculer-entites": "aucun"},
                    ),
                    cls="barre-outils-actions",
                ),
                cls="barre-outils-tableau",
            ),
            Div(
                Input(
                    id="filtre-recherche-entites",
                    type="search",
                    placeholder="Rechercher une donnée (ex. nom, email, date)...",
                    cls="champ-filtre-recherche",
                    **{"aria-label": "Rechercher dans les données détectées"},
                ),
                Select(
                    *options_categories,
                    id="filtre-categorie-entites",
                    cls="select-champ select-filtre-cat",
                    **{"aria-label": "Filtrer par catégorie de données"},
                ),
                cls="barre-filtres-entites",
            ),
            P(
                "Décochez tout faux positif à conserver en clair (les boutons Tout cocher / "
                "Tout décocher s'appliquent aux lignes filtrées).",
                cls="aide",
            ),
            Div(
                Table(
                    Thead(
                        Tr(
                            Th("Masquer", cls="col-case"),
                            Th("Catégorie"),
                            Th("Donnée détectée"),
                            Th("Occ.", cls="col-num"),
                        )
                    ),
                    Tbody(*lignes_entites),
                ),
                cls="tableau-wrapper tableau-scroll",
            ),
        )
        if lignes_entites
        else Div(
            icone_info(),
            Div(
                "Aucune donnée sensible détectée automatiquement. Sélectionnez un mot "
                "dans l'aperçu ou ajoutez des termes manuels ci-dessous."
            ),
            cls="alerte alerte-info",
        )
    )

    if document.colonnes_tableur:
        bloc_revue = Div(tableau_liste, cls="section-entites")
    else:
        apercu_html = rendre_apercu_source_surligne_html(
            pretraiter_texte_casse(document.texte),
            entites,
        )
        bloc_revue = Div(
            Div(
                Div(
                    Button(
                        "Aperçu du document",
                        type="button",
                        cls="vue-btn actif",
                        role="tab",
                        **{"data-vue-cible": "vue-revue-apercu", "aria-selected": "true"},
                    ),
                    Button(
                        f"Liste à cocher ({nb_total})",
                        type="button",
                        cls="vue-btn",
                        role="tab",
                        **{"data-vue-cible": "vue-revue-liste", "aria-selected": "false"},
                    ),
                    cls="onglets-vue",
                    role="tablist",
                ),
                Span(
                    f"{nb_total} / {nb_total} donnée(s) masquée(s)",
                    id="compteur-entites-actives",
                    cls="compteur-pill",
                ),
                cls="barre-outils-tableau",
            ),
            Div(
                P(
                    "Cliquez sur une pastille colorée pour la conserver en clair (ou la "
                    "remasquer). Surlignez n'importe quel autre mot à la souris pour "
                    "l'ajouter aux termes masqués.",
                    cls="aide",
                ),
                Div(
                    Span("Texte sélectionné : ", cls="selection-libelle"),
                    Strong("", id="texte-selection-apercu"),
                    Button(
                        "+ Masquer ce terme",
                        type="button",
                        cls="btn btn-primaire btn-xs",
                        **{"data-ajouter-selection": "1"},
                    ),
                    id="barre-selection-manuel",
                    cls="barre-selection cache",
                    role="status",
                ),
                Div(
                    NotStr(apercu_html),
                    id="feuille-apercu-source",
                    cls="feuille-apercu feuille-apercu-scroll",
                ),
                id="vue-revue-apercu",
                cls="panneau-vue actif",
                role="tabpanel",
            ),
            Div(
                tableau_liste,
                id="vue-revue-liste",
                cls="panneau-vue",
                role="tabpanel",
            ),
            cls="section-entites",
            **{"data-groupe-vue": "revue"},
        )

    return Div(
        Div(
            Div(
                H2(f"Étape 2 - Revue humaine ({document.nom_fichier})"),
                Div(
                    Span(document.format_source.upper(), cls="meta-pill"),
                    cls="ligne-meta",
                ),
                cls="entete-carte",
            ),
            Form(
                Input(type="hidden", name="document_json_b64", value=document_b64),
                Input(
                    type="hidden",
                    name="activer_filtre_renforce",
                    value="1" if activer_filtre_renforce else "0",
                ),
                Input(type="hidden", name="toutes_entites_json", value=toutes_entites_json),
                _bloc_colonnes_tableur(document) if document.colonnes_tableur else "",
                bloc_revue,
                Div(
                    Div(
                        Label(
                            "Termes supplémentaires à masquer (un par ligne)",
                            fr="termes_manuels",
                            cls="label-section",
                        ),
                        Div(id="liste-puces-manuels", cls="liste-puces-manuels cache"),
                        Textarea(
                            id="termes_manuels",
                            name="termes_manuels",
                            cls="editeur-manuels",
                            placeholder="Ex.\nNomProjetConfidentiel\nCommune Sensible",
                        ),
                        P(
                            "Ajoutez-les ici ou en surlignant un mot directement dans "
                            "l'aperçu ci-dessus.",
                            cls="aide",
                        ),
                        cls="champ",
                    ),
                    panneau_cle_et_rgpd(),
                    cls="grille-finalisation",
                ),
                Div(
                    Button(
                        "← Changer de document",
                        type="button",
                        cls="btn btn-contour",
                        **{"data-aller-etape": "1"},
                    ),
                    Button(
                        icone_bouclier(),
                        "Masquer les données sensibles",
                        type="submit",
                        cls="btn btn-primaire btn-lg",
                    ),
                    cls="barre-actions-carte",
                ),
                action="/pseudonymiser",
                method="post",
                id="form-pseudonymiser",
                **{"data-ajax-target": "#zone-resultat-pseudo"},
            ),
            cls="carte",
        ),
        **{"data-etape-rendue": "2"},
    )


__all__ = [
    "alerte_erreur",
    "alerte_pdf_scanne",
    "fragment_resultat_pseudonymisation",
    "fragment_resultat_restauration",
    "fragment_revue_humaine",
    "page_accueil",
]
