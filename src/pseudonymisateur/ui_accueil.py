"""Page d'accueil FastHTML locale (100 % hors internet, zéro ressource externe)."""

from __future__ import annotations

from fasthtml.common import (
    H2,
    Body,
    Button,
    Details,
    Div,
    Footer,
    Form,
    Head,
    Header,
    Html,
    Img,
    Input,
    Label,
    Link,
    Main,
    Meta,
    Nav,
    P,
    Script,
    Section,
    Span,
    Strong,
    Summary,
    Textarea,
    Title,
)

from pseudonymisateur import __version__, config
from pseudonymisateur.ocr_compilateur import ocr_disponible
from pseudonymisateur.ui_champs import (
    alerte_erreur,
    alerte_pdf_scanne,
    champ_mot_de_passe,
    zone_dropzone,
)
from pseudonymisateur.ui_icones import (
    icone_bouclier,
    icone_cle,
    icone_loupe,
    icone_quitter,
    icone_scan,
)
from pseudonymisateur.ui_ocr import panneau_ocr


def _frise_parcours() -> Nav:
    """Affiche la frise pas-à-pas cliquable en 4 étapes (Wizard)."""
    etapes = (
        ("1", "Document", "Fichier ou texte"),
        ("2", "Vérification", "Contrôle des données"),
        ("3", "Envoi vers l'IA", "Aperçu, copie & clé"),
        ("4", "Restauration", "Réponse IA décodée"),
    )
    items = []
    for idx, (num, titre, sous_titre) in enumerate(etapes):
        est_premiere = idx == 0
        attrs: dict[str, object] = {
            "type": "button",
            "cls": "etape-item active" if est_premiere else "etape-item",
            "data-etape": num,
        }
        if est_premiere:
            attrs["aria-current"] = "step"
        else:
            attrs["disabled"] = True
        items.append(
            Button(
                Span(num, cls="etape-cercle"),
                Div(
                    Span(titre, cls="etape-titre"),
                    Span(sous_titre, cls="etape-sous-titre"),
                    cls="etape-texte",
                ),
                **attrs,
            )
        )
    return Nav(
        *items,
        cls="frise-etapes",
        id="frise-etapes",
        **{"aria-label": "Étapes du parcours"},
    )


def _panneau_pseudonymiseur() -> Section:
    """Construit l'espace principal en mode Assistant pas-à-pas (1 écran actif à la fois)."""
    return Section(
        _frise_parcours(),
        Div(id="zone-alerte-parcours", **{"aria-live": "polite"}),
        Div(
            Div(
                Div(
                    H2("Étape 1 - Importer un document ou coller un texte"),
                    P(
                        "Choisissez un fichier bureautique ou collez directement votre contenu. "
                        "Rien ne quitte le réseau interne.",
                        cls="sous-titre-carte",
                    ),
                    cls="entete-carte",
                ),
                Form(
                    Div(
                        Div(
                            Label("Document bureautique", fr="fichier", cls="label-section"),
                            zone_dropzone(
                                id_champ="fichier",
                                nom_champ="fichier",
                                accept=",".join(sorted(config.EXTENSIONS_AUTORISEES)),
                                titre="Glissez-déposez un document ici",
                                sous_titre="ou cliquez pour parcourir vos fichiers",
                                afficher_formats=True,
                            ),
                            cls="colonne-source",
                        ),
                        Div(Span("ou"), cls="separateur-ou"),
                        Div(
                            Label(
                                "Texte, courrier ou email collé",
                                fr="texte_brut",
                                cls="label-section",
                            ),
                            Textarea(
                                id="texte_brut",
                                name="texte_brut",
                                cls="editeur-source",
                                placeholder=(
                                    "Collez ici un email, un extrait de compte-rendu "
                                    "ou un courrier à pseudonymiser..."
                                ),
                            ),
                            cls="colonne-source",
                        ),
                        cls="grille-source",
                    ),
                    Div(
                        Details(
                            Summary("Options avancées"),
                            Label(
                                Input(type="checkbox", name="activer_filtre_renforce", value="1"),
                                Span(
                                    Strong("Filtre renforcé"),
                                    " — masquer aussi les codes techniques et grands nombres",
                                ),
                                cls="case-option",
                            ),
                            Label(
                                Input(type="checkbox", name="activer_ocr_auto", value="1"),
                                Span(
                                    Strong("Lecture automatique des scans"),
                                    " — extraire directement le texte d'un PDF scanné "
                                    "sans confirmation",
                                ),
                                cls="case-option",
                            ),
                            cls="options-avancees",
                        ),
                        Button(
                            icone_loupe(),
                            "Analyser le document",
                            type="submit",
                            cls="btn btn-primaire btn-lg",
                        ),
                        cls="barre-actions-carte",
                    ),
                    action="/analyser",
                    method="post",
                    enctype="multipart/form-data",
                    id="form-analyser",
                    **{"data-ajax-target": "#zone-revue"},
                ),
                cls="carte",
            ),
            id="ecran-etape-1",
            cls="ecran-etape actif",
            **{"data-ecran-etape": "1"},
        ),
        Div(id="zone-revue", cls="ecran-etape", **{"data-ecran-etape": "2"}),
        Div(id="zone-resultat-pseudo"),
        id="panneau-pseudo",
        cls="panneau actif",
    )


def _panneau_restauration() -> Section:
    """Construit l'onglet 2 (restauration autonome depuis un fichier .mapping.enc)."""
    return Section(
        Div(
            Div(
                H2("Restaurer une réponse d'IA externe"),
                P(
                    "Collez la réponse obtenue depuis votre IA externe, déposez votre "
                    "fichier clé de restauration et saisissez votre mot de passe pour retrouver "
                    "vos données d'origine mises en forme.",
                    cls="sous-titre-carte",
                ),
                cls="entete-carte",
            ),
            Form(
                Div(
                    Div(
                        Label(
                            "Réponse de l'IA (avec balises)",
                            fr="texte_reponse_ia_solo",
                            cls="label-section",
                        ),
                        Textarea(
                            id="texte_reponse_ia_solo",
                            name="texte_reponse_ia",
                            cls="editeur-source",
                            required=True,
                            placeholder="Collez ici la réponse produite par l'IA...",
                        ),
                        cls="colonne-source",
                    ),
                    Div(
                        Div(
                            Label(
                                "Fichier clé (.mapping.enc)",
                                fr="fichier_mapping",
                                cls="label-section",
                            ),
                            zone_dropzone(
                                id_champ="fichier_mapping",
                                nom_champ="fichier_mapping",
                                accept=".enc",
                                titre="Déposez votre fichier .mapping.enc",
                                sous_titre="ou cliquez pour le sélectionner",
                                requis=True,
                                compact=True,
                            ),
                            cls="champ",
                        ),
                        champ_mot_de_passe(
                            id_champ="mdp_restauration",
                            libelle="Mot de passe de déchiffrement",
                            placeholder="Mot de passe défini lors de la pseudonymisation",
                        ),
                        Button(
                            icone_cle(),
                            "Restaurer les données originales",
                            type="submit",
                            cls="btn btn-primaire btn-lg btn-bloc",
                        ),
                        cls="panneau-securite",
                    ),
                    cls="grille-restauration",
                ),
                action="/restaurer",
                method="post",
                enctype="multipart/form-data",
                id="form-restauration-solo",
                **{"data-ajax-target": "#zone-resultat-restauration"},
            ),
            cls="carte",
        ),
        Div(id="zone-resultat-restauration"),
        id="panneau-restauration",
        cls="panneau",
    )


def page_accueil(mode_desktop: bool = False) -> Html:
    """Rend la page principale complète (100 % hors internet, 3 espaces)."""
    ocr_actif = ocr_disponible()
    bouton_quitter = (
        Form(
            Button(
                icone_quitter(),
                "Quitter",
                type="submit",
                cls="btn-quitter-desktop",
                title="Arrêter l'application locale et effacer la mémoire",
            ),
            action="/quitter",
            method="post",
            cls="form-quitter-desktop",
            **{"data-confirmer-quitter": "1"},
        )
        if mode_desktop
        else ""
    )
    return Html(
        Head(
            Meta(charset="utf-8"),
            Meta(name="viewport", content="width=device-width, initial-scale=1"),
            Title("Pseudonymisateur Local"),
            Link(rel="stylesheet", href="/static/style.css"),
            Script(src="/static/app.js", defer=True),
        ),
        Body(
            Header(
                Div(
                    Div(
                        Img(
                            src="/static/logo.png",
                            alt="Pseudonymisateur Local",
                            cls="logo-app",
                        ),
                        Span("", cls="topbar-separateur", **{"aria-hidden": "true"}),
                        Div(
                            Span("Pseudonymisateur Local", cls="topbar-titre"),
                            Span(
                                "Sas de sécurité 100 % local avant une IA externe",
                                cls="topbar-sous",
                            ),
                            cls="topbar-identite",
                        ),
                        cls="topbar-marque",
                    ),
                    Nav(
                        Button(
                            icone_bouclier(),
                            "Pseudonymiser",
                            type="button",
                            cls="onglet-btn actif",
                            **{"data-onglet": "panneau-pseudo"},
                        ),
                        Button(
                            icone_cle(),
                            "Restaurer",
                            type="button",
                            cls="onglet-btn",
                            **{"data-onglet": "panneau-restauration"},
                        ),
                        Button(
                            icone_scan(),
                            "PDF scannés",
                            type="button",
                            cls="onglet-btn",
                            **{"data-onglet": "panneau-ocr"},
                        ),
                        cls="nav-pilules",
                        **{"aria-label": "Navigation principale"},
                    ),
                    bouton_quitter,
                    cls="topbar-interne",
                ),
                cls="topbar",
            ),
            Main(
                _panneau_pseudonymiseur(),
                _panneau_restauration(),
                panneau_ocr(ocr_actif=ocr_actif),
                Footer(
                    P(
                        f"Pseudonymisateur Local v{__version__} · Traitement 100 % local · "
                        "Aucun mot de passe enregistré · Fonctionnement 100 % hors internet"
                    ),
                    cls="pied-page",
                ),
                cls="conteneur",
            ),
        ),
        lang="fr",
    )


__all__ = [
    "alerte_erreur",
    "alerte_pdf_scanne",
    "champ_mot_de_passe",
    "page_accueil",
    "zone_dropzone",
]
