"""Cœur métier de pseudonymisation : attribution des placeholders, remplacement et chiffrement."""

from __future__ import annotations

import logging
import re
import unicodedata
from datetime import UTC, datetime

from pseudonymisateur.chiffrement import (
    chiffrer_mapping,
    chiffrer_mapping_avec_cle,
    chiffrer_texte_reference,
)
from pseudonymisateur.constantes import PLACEHOLDER_FORMAT
from pseudonymisateur.detecteur import (
    detecter_entites,
    normaliser_cle_entite,
    pretraiter_texte_casse,
    resoudre_chevauchements,
)
from pseudonymisateur.extracteurs.tableur import formater_tableur_en_markdown
from pseudonymisateur.modeles import (
    DocumentExtrait,
    EntiteSensible,
    MappingPseudonymisation,
    ResultatPseudonymisation,
)

logger = logging.getLogger(__name__)

_LONGUEUR_MAX_NOM_COLONNE: int = 24


def _normaliser_nom_colonne(nom_colonne: str) -> str:
    """Transforme un nom de colonne tableur en identifiant ASCII borné pour placeholder."""
    ascii_nom = unicodedata.normalize("NFKD", nom_colonne).encode("ascii", "ignore").decode()
    nettoye = re.sub(r"[^A-Za-z0-9]+", "_", ascii_nom).strip("_").upper()
    court = nettoye[:_LONGUEUR_MAX_NOM_COLONNE].rstrip("_")
    return f"COL_{court or 'CHAMP'}"


def _obtenir_ou_creer_placeholder(
    type_entite: str,
    valeur: str,
    compteurs: dict[str, int],
    cle_vers_placeholder: dict[tuple[str, str], str],
    mapping_entites: dict[str, str],
    entites_uniques: dict[str, tuple[str, str]],
) -> str:
    """Retourne le placeholder existant pour (type, valeur normalisée) ou en crée un."""
    cle = (type_entite, normaliser_cle_entite(valeur))
    if cle not in cle_vers_placeholder:
        idx = compteurs.get(type_entite, 0) + 1
        compteurs[type_entite] = idx
        placeholder = PLACEHOLDER_FORMAT.format(type_entite=type_entite, index=idx)
        cle_vers_placeholder[cle] = placeholder
        mapping_entites[placeholder] = valeur
        entites_uniques[valeur] = (type_entite, placeholder)
    return cle_vers_placeholder[cle]


def _attribuer_placeholders_et_remplacer(
    texte: str,
    entites: list[EntiteSensible],
) -> tuple[str, dict[str, str], dict[str, tuple[str, str]], list[str]]:
    """Attribue des placeholders dédupliqués et remplace toutes les occurrences dans le texte."""
    compteurs_par_type: dict[str, int] = {}
    cle_vers_placeholder: dict[tuple[str, str], str] = {}
    mapping_entites: dict[str, str] = {}
    entites_uniques: dict[str, tuple[str, str]] = {}

    for entite in entites:
        entite.placeholder = _obtenir_ou_creer_placeholder(
            entite.type_entite,
            entite.valeur_originale,
            compteurs_par_type,
            cle_vers_placeholder,
            mapping_entites,
            entites_uniques,
        )

    # Remplacement par position décroissante pour ne jamais décaler les index.
    texte_modifie = texte
    for entite in sorted(entites, key=lambda e: e.position_debut, reverse=True):
        texte_modifie = (
            texte_modifie[: entite.position_debut]
            + entite.placeholder
            + texte_modifie[entite.position_fin :]
        )

    return texte_modifie, mapping_entites, entites_uniques, sorted(compteurs_par_type)


def pseudonymiser_texte(
    texte: str,
    mot_de_passe: str,
    empreinte_document: str,
    nom_document: str,
    activer_filtre_renforce: bool = False,
    termes_manuels: list[str] | None = None,
    valeurs_exclues: set[str] | None = None,
) -> ResultatPseudonymisation:
    """Pseudonymise un texte brut ou extrait et chiffre le mapping avec le mot de passe.

    Args:
        texte: Texte source à pseudonymiser.
        mot_de_passe: Mot de passe utilisateur (jamais stocké ni loggé).
        empreinte_document: Empreinte SHA-256 du document source.
        nom_document: Nom assaini du document source.
        activer_filtre_renforce: Active le second passage sur codes et grands nombres.
        termes_manuels: Termes ajoutés manuellement par l'utilisateur.
        valeurs_exclues: Faux positifs décochés lors de la revue humaine.

    Returns:
        Un `ResultatPseudonymisation` prêt pour l'UI et le rapport RGPD.
    """
    texte_prepare = pretraiter_texte_casse(texte)
    entites = detecter_entites(
        texte_prepare,
        activer_filtre_renforce=activer_filtre_renforce,
        termes_manuels=termes_manuels,
        valeurs_exclues=valeurs_exclues,
    )
    texte_pseudo, mapping_entites, entites_uniques, categories = (
        _attribuer_placeholders_et_remplacer(texte_prepare, entites)
    )

    mapping = MappingPseudonymisation(
        date_creation=datetime.now(UTC),
        empreinte_document=empreinte_document,
        nom_document=nom_document,
        entites=mapping_entites,
    )
    blob_chiffre, cle_fernet = chiffrer_mapping_avec_cle(mapping, mot_de_passe)
    texte_ref_chiffre = chiffrer_texte_reference(texte_prepare, cle_fernet)

    logger.info(
        "Pseudonymisation texte terminée : %d placeholder(s), %d catégorie(s).",
        len(mapping_entites),
        len(categories),
    )
    return ResultatPseudonymisation(
        texte_pseudonymise=texte_pseudo,
        mapping_chiffre=blob_chiffre,
        nombre_placeholders=len(mapping_entites),
        categories_detectees=categories,
        entites_uniques=entites_uniques,
        empreinte_document=empreinte_document,
        nom_document=nom_document,
        texte_reference_chiffre=texte_ref_chiffre,
    )


def pseudonymiser_tableur(
    document: DocumentExtrait,
    colonnes_a_masquer: list[str],
    mot_de_passe: str,
    activer_detection_auto: bool = True,
    activer_filtre_renforce: bool = False,
    termes_manuels: list[str] | None = None,
    valeurs_exclues: set[str] | None = None,
) -> ResultatPseudonymisation:
    """Pseudonymise un tableur (.xlsx, .ods, .csv) par colonnes cochées et détection auto.

    Les cellules identiques d'une même colonne cochée reçoivent le même placeholder afin
    de préserver les regroupements et statistiques lors de l'analyse par l'IA.
    """
    if document.colonnes_tableur is None or document.lignes_tableur is None:
        raise ValueError("Ce document ne contient pas de données de tableur exploitables.")

    colonnes_cochees = set(colonnes_a_masquer)
    colonnes_inconnues = colonnes_cochees - set(document.colonnes_tableur)
    if colonnes_inconnues:
        raise ValueError(
            f"Colonne(s) inconnue(s) demandée(s) : {', '.join(sorted(colonnes_inconnues))}."
        )

    compteurs: dict[str, int] = {}
    cle_vers_placeholder: dict[tuple[str, str], str] = {}
    mapping_entites: dict[str, str] = {}
    entites_uniques: dict[str, tuple[str, str]] = {}

    lignes_pseudo: list[dict[str, str]] = []
    for ligne in document.lignes_tableur:
        nouvelle_ligne: dict[str, str] = {}
        for col in document.colonnes_tableur:
            valeur = ligne.get(col, "")
            if not valeur:
                nouvelle_ligne[col] = ""
                continue

            if col in colonnes_cochees:
                type_col = _normaliser_nom_colonne(col)
                nouvelle_ligne[col] = _obtenir_ou_creer_placeholder(
                    type_col,
                    valeur,
                    compteurs,
                    cle_vers_placeholder,
                    mapping_entites,
                    entites_uniques,
                )
            elif activer_detection_auto:
                valeur_preparee = pretraiter_texte_casse(valeur)
                entites = detecter_entites(
                    valeur_preparee,
                    activer_filtre_renforce=activer_filtre_renforce,
                    termes_manuels=termes_manuels,
                    valeurs_exclues=valeurs_exclues,
                )
                if not entites:
                    nouvelle_ligne[col] = valeur_preparee
                else:
                    cellule_mod = valeur_preparee
                    for entite in sorted(entites, key=lambda e: e.position_debut, reverse=True):
                        ph = _obtenir_ou_creer_placeholder(
                            entite.type_entite,
                            entite.valeur_originale,
                            compteurs,
                            cle_vers_placeholder,
                            mapping_entites,
                            entites_uniques,
                        )
                        cellule_mod = (
                            cellule_mod[: entite.position_debut]
                            + ph
                            + cellule_mod[entite.position_fin :]
                        )
                    nouvelle_ligne[col] = cellule_mod
            else:
                nouvelle_ligne[col] = valeur
        lignes_pseudo.append(nouvelle_ligne)

    texte_md = formater_tableur_en_markdown(document.colonnes_tableur, lignes_pseudo)
    mapping = MappingPseudonymisation(
        date_creation=datetime.now(UTC),
        empreinte_document=document.empreinte_sha256,
        nom_document=document.nom_fichier,
        entites=mapping_entites,
    )
    blob_chiffre = chiffrer_mapping(mapping, mot_de_passe)
    categories = sorted(compteurs)

    logger.info(
        "Pseudonymisation tableur terminée : %d colonne(s) cochée(s), %d placeholder(s).",
        len(colonnes_cochees),
        len(mapping_entites),
    )
    return ResultatPseudonymisation(
        texte_pseudonymise=texte_md,
        mapping_chiffre=blob_chiffre,
        nombre_placeholders=len(mapping_entites),
        categories_detectees=categories,
        entites_uniques=entites_uniques,
        empreinte_document=document.empreinte_sha256,
        nom_document=document.nom_fichier,
    )


__all__ = [
    "detecter_entites",
    "pretraiter_texte_casse",
    "pseudonymiser_tableur",
    "pseudonymiser_texte",
    "resoudre_chevauchements",
]
