"""Restitution locale des données originales dans une réponse d'IA cloud."""

from __future__ import annotations

import logging
import re

from pseudonymisateur.chiffrement import (
    dechiffrer_mapping_avec_cle,
    dechiffrer_texte_reference,
)
from pseudonymisateur.comparateur import ResultatComparaison, comparer_textes
from pseudonymisateur.modeles import ResultatRestauration

logger = logging.getLogger(__name__)

# Tolère les légères altérations fréquentes des LLM (espaces, casse, échappements Markdown).
_PATTERN_PLACEHOLDER_TOLERANT = re.compile(
    r"\\?\[[ \t]*\\?\[[ \t]*([A-Za-z0-9_]+)[ \t]*\\?\][ \t]*\\?\]"
)
# Seules les balises ressemblant au format TYPE_NNN déclenchent une alerte d'inconnue.
_PATTERN_FORME_BALISE_PSEUDO = re.compile(r"^[A-Z][A-Z0-9_]*_\d{2,}$")
_PATTERN_SUFFIXE_INDEX = re.compile(r"_\d+$")


def _extraire_type_entite(identifiant: str) -> str:
    """Extrait le type d'entité depuis un identifiant de balise (ex. `NOM_COMPLET_001`)."""
    return _PATTERN_SUFFIXE_INDEX.sub("", identifiant) or identifiant


def _resumer_liste_logs(elements: list[str], limite: int = 10) -> str:
    """Formate une liste de balises pour les logs sans saturer stdout sur gros documents."""
    if len(elements) <= limite:
        return ", ".join(elements)
    return f"{', '.join(elements[:limite])} (+ {len(elements) - limite} autre(s))"


def restaurer_texte_avec_comparaison(
    texte_avec_placeholders: str,
    donnees_chiffrees: bytes,
    mot_de_passe: str,
    texte_reference_chiffre: bytes = b"",
) -> tuple[ResultatRestauration, ResultatComparaison | None]:
    """Restaure les valeurs originales et compare optionnellement au document d'origine.

    Effectue le remplacement en une seule passe regex (zéro réinterprétation) et
    réutilise la clé Fernet déjà dérivée (un seul PBKDF2HMAC) pour déchiffrer
    l'éventuel texte de référence chiffré.
    """
    mapping, cle_fernet = dechiffrer_mapping_avec_cle(donnees_chiffrees, mot_de_passe)
    entites = mapping.entites

    placeholders_utilises: set[str] = set()
    placeholders_inconnus_vus: set[str] = set()
    placeholders_inconnus_ordre: list[str] = []
    morceaux: list[str] = []
    plages_restaurees: list[tuple[int, int, str]] = []
    position_source = 0
    longueur_sortie = 0

    for match in _PATTERN_PLACEHOLDER_TOLERANT.finditer(texte_avec_placeholders):
        avant = texte_avec_placeholders[position_source : match.start()]
        if avant:
            morceaux.append(avant)
            longueur_sortie += len(avant)

        identifiant = match.group(1).upper()
        cle_canonique = f"[[{identifiant}]]"
        if cle_canonique in entites:
            placeholders_utilises.add(cle_canonique)
            valeur = entites[cle_canonique]
            debut = longueur_sortie
            morceaux.append(valeur)
            longueur_sortie += len(valeur)
            plages_restaurees.append((debut, longueur_sortie, _extraire_type_entite(identifiant)))
        else:
            if (
                _PATTERN_FORME_BALISE_PSEUDO.match(identifiant)
                and cle_canonique not in placeholders_inconnus_vus
            ):
                placeholders_inconnus_vus.add(cle_canonique)
                placeholders_inconnus_ordre.append(cle_canonique)
            brut = match.group(0)
            morceaux.append(brut)
            longueur_sortie += len(brut)
        position_source = match.end()

    reste = texte_avec_placeholders[position_source:]
    if reste:
        morceaux.append(reste)
    texte_restaure = "".join(morceaux)

    non_utilises = sorted(ph for ph in entites if ph not in placeholders_utilises)
    if non_utilises:
        # On journalise uniquement les noms de placeholders, jamais les valeurs originales.
        logger.warning(
            "%d placeholder(s) du mapping absent(s) de la réponse IA : %s",
            len(non_utilises),
            _resumer_liste_logs(non_utilises),
        )
    if placeholders_inconnus_ordre:
        logger.warning(
            "%d balise(s) inconnue(s) détectée(s) dans la réponse IA : %s",
            len(placeholders_inconnus_ordre),
            _resumer_liste_logs(placeholders_inconnus_ordre),
        )

    logger.info(
        "Restauration terminée : %d/%d placeholder(s) restitué(s).",
        len(placeholders_utilises),
        len(entites),
    )
    resultat = ResultatRestauration(
        texte_restaure=texte_restaure,
        placeholders_total=len(entites),
        placeholders_restaures=len(placeholders_utilises),
        placeholders_non_utilises=non_utilises,
        placeholders_inconnus=placeholders_inconnus_ordre,
        plages_restaurees=plages_restaurees,
    )

    comparaison: ResultatComparaison | None = None
    if texte_reference_chiffre:
        texte_reference = dechiffrer_texte_reference(texte_reference_chiffre, cle_fernet)
        if texte_reference is not None:
            comparaison = comparer_textes(texte_reference, texte_restaure)

    return resultat, comparaison


def restaurer_texte(
    texte_avec_placeholders: str,
    donnees_chiffrees: bytes,
    mot_de_passe: str,
) -> ResultatRestauration:
    """Restaure les valeurs originales dans la réponse d'une IA à partir du mapping chiffré."""
    resultat, _ = restaurer_texte_avec_comparaison(
        texte_avec_placeholders,
        donnees_chiffrees,
        mot_de_passe,
    )
    return resultat
