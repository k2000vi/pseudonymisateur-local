"""Composants réutilisables FastHTML (alertes, zones de dépôt, champ mot de passe)."""

from __future__ import annotations

from fasthtml.common import (
    H3,
    Button,
    Datalist,
    Div,
    Input,
    Label,
    Option,
    P,
    Select,
    Span,
    Strong,
)

from pseudonymisateur import config
from pseudonymisateur.ui_icones import (
    icone_cle,
    icone_depot,
    icone_fichier,
    icone_info,
    icone_oeil,
    icone_scan,
)

FINALITES_PREDEFINIES: tuple[str, ...] = (
    "Synthèse ou résumé de document",
    "Aide à la rédaction ou reformulation de courrier",
    "Analyse ou structuration d'un tableau de données",
    "Traduction de document",
)

SERVICES_SUGGERES: tuple[str, ...] = (
    "Direction générale",
    "Service juridique / DPO",
    "Direction informatique (DSI)",
    "Ressources humaines",
    "Service finances et achats",
    "Secrétariat général",
    "Service communication",
    "Collectivité / Secrétariat de mairie",
)


def alerte_erreur(message: str) -> Div:
    """Construit un bandeau d'erreur explicite en français."""
    return Div(
        icone_info(),
        Div(Strong("Erreur : "), message),
        cls="alerte alerte-erreur",
        role="alert",
    )


def alerte_pdf_scanne(nom_fichier: str, ocr_actif: bool = True) -> Div:
    """Informe l'utilisateur qu'un PDF scanné a été détecté et propose l'OCR automatique."""
    if ocr_actif:
        corps = Div(
            P(
                Strong("PDF scanné (image) détecté : "),
                f"le fichier « {nom_fichier} » contient trop peu de texte natif extractible.",
            ),
            Div(
                Button(
                    icone_scan(),
                    "Lire ce PDF scanné automatiquement puis analyser",
                    type="button",
                    cls="btn btn-primaire btn-sm",
                    **{"data-lancer-ocr-scan": "1"},
                ),
                Span(
                    "Traitement 100 % hors internet sur ce serveur · "
                    "bascule automatique vers l'étape 2.",
                    cls="aide-inline",
                ),
                cls="alerte-actions-inline",
            ),
        )
    else:
        corps = Div(
            Strong("PDF scanné (image) détecté : "),
            f"le fichier « {nom_fichier} » contient trop peu de texte natif extractible, "
            "mais le module de lecture des documents scannés n'est pas installé "
            "sur cette instance.",
        )

    return Div(
        icone_scan(),
        corps,
        cls="alerte alerte-avertissement",
        role="status",
    )


def champ_mot_de_passe(
    id_champ: str,
    libelle: str,
    placeholder: str = "",
    autocomplete: str = "off",
    longueur_min: int | None = None,
    aide: str = "",
) -> Div:
    """Construit un champ mot de passe avec bouton Afficher/Masquer accessible."""
    attrs: dict[str, object] = {
        "id": id_champ,
        "name": "mot_de_passe",
        "type": "password",
        "required": True,
        "autocomplete": autocomplete,
    }
    if placeholder:
        attrs["placeholder"] = placeholder
    if longueur_min is not None:
        attrs["minlength"] = str(longueur_min)

    return Div(
        Label(libelle, fr=id_champ, cls="label-section"),
        Div(
            Input(**attrs),
            Button(
                icone_oeil(),
                type="button",
                cls="btn-oeil",
                title="Afficher / masquer le mot de passe",
                **{
                    "data-toggle-mdp": id_champ,
                    "aria-label": "Afficher ou masquer le mot de passe",
                    "aria-pressed": "false",
                },
            ),
            cls="champ-mdp",
        ),
        P(aide, cls="aide") if aide else "",
        cls="champ",
    )


def _puces_formats() -> Div:
    """Affiche les formats acceptés sous forme de mini-puces lisibles."""
    formats = sorted(ext.lstrip(".").upper() for ext in config.EXTENSIONS_AUTORISEES)
    return Div(
        *[Span(fmt, cls="puce-format") for fmt in formats],
        Span(f"Max {config.TAILLE_MAX_UPLOAD_MO} Mo", cls="puce-format puce-limite"),
        cls="liste-formats",
    )


def zone_dropzone(
    id_champ: str,
    nom_champ: str,
    accept: str,
    titre: str,
    sous_titre: str,
    requis: bool = False,
    afficher_formats: bool = False,
    compact: bool = False,
    multiple: bool = False,
) -> Div:
    """Construit une zone de dépôt interactive (clic + glisser-déposer + aperçu fichier)."""
    classe_zone = "dropzone dropzone-compact" if compact else "dropzone"
    attrs_input: dict[str, object] = {
        "id": id_champ,
        "name": nom_champ,
        "type": "file",
        "accept": accept,
        "cls": "dropzone-input",
    }
    if requis:
        attrs_input["required"] = True
    if multiple:
        attrs_input["multiple"] = True

    attrs_zone: dict[str, object] = {"data-dropzone": id_champ}
    if multiple:
        attrs_zone["data-dropzone-multiple"] = "1"

    return Div(
        Input(**attrs_input),
        Div(
            Div(icone_depot(), cls="dropzone-icone"),
            Strong(titre, cls="dropzone-titre"),
            Span(sous_titre, cls="dropzone-sous-titre"),
            _puces_formats() if afficher_formats else "",
            cls="dropzone-corps",
        ),
        Div(
            icone_fichier(),
            Div(
                Span("", cls="fichier-nom", **{"data-fichier-nom": id_champ}),
                Span("", cls="fichier-taille", **{"data-fichier-taille": id_champ}),
                cls="fichier-meta",
            ),
            Button(
                "×",
                type="button",
                cls="btn-vider-fichier",
                title="Retirer la sélection",
                **{"data-vider-fichier": id_champ, "aria-label": "Retirer la sélection"},
            ),
            cls="fichier-selectionne cache",
            **{"data-fichier-carte": id_champ},
        ),
        cls=classe_zone,
        **attrs_zone,
    )


def panneau_cle_et_rgpd() -> Div:
    """Construit le panneau zéro-friction : mode aller-retour rapide / clé + fiche RGPD."""
    options_finalite = [
        Option(libelle, value=libelle, selected=(idx == 0))
        for idx, libelle in enumerate(FINALITES_PREDEFINIES)
    ]
    options_finalite.append(Option("Autre finalité (préciser)...", value="__autre__"))

    return Div(
        H3("Clé de restauration & Attestation RGPD"),
        Div(
            Label(
                Input(
                    type="radio",
                    name="mode_cle",
                    value="rapide",
                    checked=True,
                    **{"data-mode-cle-radio": "rapide"},
                ),
                Div(
                    Strong("Aller-retour immédiat"),
                    Span(
                        "Sans mot de passe à retenir (clé chiffrée éphémère en mémoire "
                        "de cet onglet, détruite à la fermeture).",
                        cls="mode-cle-desc",
                    ),
                ),
                cls="carte-radio active",
                **{"data-carte-mode-cle": "rapide"},
            ),
            Label(
                Input(
                    type="radio",
                    name="mode_cle",
                    value="fichier",
                    **{"data-mode-cle-radio": "fichier"},
                ),
                Div(
                    Strong("Sauvegarder la clé (.mapping.enc)"),
                    Span(
                        "Protégée par votre mot de passe pour restaurer plus tard "
                        "ou dans un autre onglet.",
                        cls="mode-cle-desc",
                    ),
                ),
                cls="carte-radio",
                **{"data-carte-mode-cle": "fichier"},
            ),
            cls="choix-mode-cle",
        ),
        Div(
            Div(
                Label(
                    f"Mot de passe de chiffrement (min {config.LONGUEUR_MIN_MOT_DE_PASSE} car.)",
                    fr="mot_de_passe",
                    cls="label-section",
                ),
                Button(
                    icone_cle(),
                    "Générer",
                    type="button",
                    cls="btn btn-contour btn-xs",
                    title="Générer une phrase secrète robuste en local",
                    **{"data-generer-mdp": "mot_de_passe"},
                ),
                cls="ligne-label-action",
            ),
            Div(
                Input(
                    id="mot_de_passe",
                    name="mot_de_passe",
                    type="password",
                    minlength=str(config.LONGUEUR_MIN_MOT_DE_PASSE),
                    autocomplete="new-password",
                    placeholder="Phrase secrète robuste (jamais stockée)",
                ),
                Button(
                    icone_oeil(),
                    type="button",
                    cls="btn-oeil",
                    title="Afficher / masquer le mot de passe",
                    **{
                        "data-toggle-mdp": "mot_de_passe",
                        "aria-label": "Afficher ou masquer le mot de passe",
                        "aria-pressed": "false",
                    },
                ),
                cls="champ-mdp",
            ),
            P("Conservez-le précieusement avec le fichier .mapping.enc.", cls="aide"),
            id="bloc-mdp-fichier",
            cls="champ cache",
        ),
        Div(
            Label("Service / Responsable (attestation RGPD)", fr="responsable"),
            Input(
                id="responsable",
                name="responsable",
                type="text",
                required=True,
                list="suggestions-services",
                placeholder="Choisissez ou saisissez votre service / organisation",
            ),
            Datalist(
                *[Option(value=s) for s in SERVICES_SUGGERES],
                id="suggestions-services",
            ),
            Label(
                Input(
                    id="memoriser_service",
                    type="checkbox",
                    **{"data-memoriser-service": "responsable"},
                ),
                Span("Mémoriser mon service sur ce navigateur (aucune donnée sensible)"),
                cls="case-option case-discret",
            ),
            cls="champ",
        ),
        Div(
            Label("Finalité du traitement (attestation RGPD)", fr="finalite_choix"),
            Select(
                *options_finalite,
                id="finalite_choix",
                cls="select-champ",
                **{"data-finalite-select": "finalite"},
            ),
            Input(
                id="finalite",
                name="finalite",
                type="text",
                required=True,
                value=FINALITES_PREDEFINIES[0],
                placeholder="Précisez la finalité du traitement...",
                cls="champ-finalite-libre cache",
                **{"aria-label": "Précisez la finalité du traitement"},
            ),
            cls="champ",
        ),
        cls="panneau-securite",
    )
