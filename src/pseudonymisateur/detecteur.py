"""Détection d'entités sensibles FR, validations checksum et résolution des chevauchements."""

from __future__ import annotations

import re

from pseudonymisateur.constantes import (
    EXCLUSIONS_NOM_COMPLET,
    MOTS_DEBUT_EXCLUS_NOM,
    PATTERNS_ENTITES,
    PRIORITE_TYPES_ENTITES,
)
from pseudonymisateur.modeles import EntiteSensible

_RANG_PRIORITE: dict[str, int] = {
    type_entite: index for index, type_entite in enumerate(PRIORITE_TYPES_ENTITES)
}

_CIVILITES: frozenset[str] = frozenset(
    {"m.", "mme", "mlle", "monsieur", "madame", "mademoiselle", "maître", "maitre", "me", "dr"}
)
_PARTICULES_NOM: frozenset[str] = frozenset({"de", "du", "des", "le", "la", "les", "van", "von"})

_PATTERN_EMAIL_CASSE = re.compile(
    r"([A-Za-z0-9._%+\-]+)(?:[ \t]*\r?\n[ \t]*@[ \t]*\r?\n?[ \t]*|[ \t]*@[ \t]*\r?\n[ \t]*)"
    r"([A-Za-z0-9.\-]+\.[A-Za-z]{2,12})"
)
_PATTERN_TEL_CASSE = re.compile(
    r"((?:\+33|0033|0[1-9])(?:[ .\-]?\d{2}){1,3})[ \t]*\r?\n[ \t]*(\d{2}(?:[ .\-]?\d{2}){0,3})"
)
_PATTERN_FILTRE_CHIFFRES = re.compile(r"\b\d{6,}\b")
_PATTERN_FILTRE_CODE = re.compile(r"\b[A-Z]{2,5}\d{3,}[A-Z0-9\-]*\b")
_PATTERN_IBAN_FR_STRUCTURE = re.compile(r"^FR\d{12}[A-Z0-9]{11}\d{2}$")
_PATTERN_CONTEXTE_IBAN = re.compile(r"\b(?:iban|rib)\b[\s:.\-]*$", re.IGNORECASE)
_CODES_PAYS_IBAN_SEPA: frozenset[str] = frozenset(
    {
        "AD", "AT", "BE", "BG", "CH", "CY", "CZ", "DE", "DK", "EE", "ES", "FI",
        "FR", "GB", "GI", "GR", "HR", "HU", "IE", "IS", "IT", "LI", "LT", "LU",
        "LV", "MC", "MT", "NL", "NO", "PL", "PT", "RO", "SE", "SI", "SK", "SM",
        "VA",
    }
)


def pretraiter_texte_casse(texte: str) -> str:
    """Recolle les emails et téléphones coupés par un retour à la ligne parasite (PDF)."""
    texte = _PATTERN_EMAIL_CASSE.sub(r"\1@\2", texte)
    return _PATTERN_TEL_CASSE.sub(r"\1 \2", texte)


def normaliser_cle_entite(valeur: str) -> str:
    """Normalise une valeur pour dédupliquer les occurrences équivalentes."""
    return " ".join(valeur.split()).casefold()


def _est_nom_exclu(valeur: str) -> bool:
    """Vérifie si une capture NOM_COMPLET correspond à une expression administrative exclue."""
    normalise = " ".join(valeur.split()).casefold()
    sans_elision = re.sub(r"^(?:l'|d'|qu')", "", normalise)
    if normalise in EXCLUSIONS_NOM_COMPLET or sans_elision in EXCLUSIONS_NOM_COMPLET:
        return True
    premier_mot = sans_elision.split()[0] if sans_elision else ""
    return premier_mot not in _CIVILITES and premier_mot in MOTS_DEBUT_EXCLUS_NOM


def _valider_luhn(numero: str) -> bool:
    """Vérifie la somme de contrôle de Luhn pour un numéro de carte bancaire."""
    chiffres = [int(c) for c in numero if c.isdigit()]
    if len(chiffres) != 16:
        return False
    total = 0
    for index, chiffre in enumerate(reversed(chiffres)):
        if index % 2 == 1:
            chiffre *= 2
            if chiffre > 9:
                chiffre -= 9
        total += chiffre
    return total % 10 == 0


def _valider_iban_mod97(iban: str) -> bool:
    """Vérifie la clé de contrôle modulo 97 d'un IBAN (ISO 13616)."""
    nettoye = re.sub(r"[\s\-]", "", iban).upper()
    if len(nettoye) < 15 or len(nettoye) > 34:
        return False
    rearrange = nettoye[4:] + nettoye[:4]
    converti = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearrange)
    return int(converti) % 97 == 1


def _est_iban_probable(texte: str, debut: int, valeur: str) -> bool:
    """Valide un candidat IBAN par MOD-97 ou par structure FR / contexte SEPA (tolérance OCR).

    Par principe de précaution RGPD, un IBAN français structurellement complet (27 car.)
    ou un IBAN de pays SEPA précédé immédiatement de `IBAN`/`RIB` est retenu même si
    une erreur OCR ou une faute de frappe sur un chiffre invalide la clé MOD-97.
    """
    if _valider_iban_mod97(valeur):
        return True
    nettoye = re.sub(r"[\s\-]", "", valeur).upper()
    if nettoye[:2] not in _CODES_PAYS_IBAN_SEPA:
        return False
    if _PATTERN_IBAN_FR_STRUCTURE.fullmatch(nettoye):
        return True
    contexte_avant = texte[max(0, debut - 20) : debut]
    return bool(_PATTERN_CONTEXTE_IBAN.search(contexte_avant))


def resoudre_chevauchements(entites: list[EntiteSensible]) -> list[EntiteSensible]:
    """Filtre les entités qui se chevauchent selon `PRIORITE_TYPES_ENTITES` et la longueur.

    Garantit en sortie une liste d'entités strictement disjointes, triées par position croissante.
    """
    if not entites:
        return []

    ordonnees = sorted(
        entites,
        key=lambda e: (
            _RANG_PRIORITE.get(e.type_entite, len(PRIORITE_TYPES_ENTITES)),
            -(e.position_fin - e.position_debut),
            e.position_debut,
        ),
    )

    retenues: list[EntiteSensible] = []
    for candidate in ordonnees:
        if any(
            not (
                candidate.position_fin <= r.position_debut
                or candidate.position_debut >= r.position_fin
            )
            for r in retenues
        ):
            continue
        retenues.append(candidate)

    return sorted(retenues, key=lambda e: e.position_debut)


def _extraire_noms_famille_pour_propagation(entites_resolues: list[EntiteSensible]) -> list[str]:
    """Extrait les noms de famille issus de NOM_COMPLET déjà validés (après chevauchements).

    Gère `Prénom Nom`, `NOM Prénom` ainsi que les noms composés à particule
    (ex. `Marie-Claire LE GALL` -> `LE GALL`, `Jean-Luc de La Fontaine` -> `de La Fontaine`).
    """
    noms_famille: list[str] = []
    vus: set[str] = set()

    for entite in entites_resolues:
        if entite.type_entite != "NOM_COMPLET":
            continue
        mots = [
            m.strip(".,;:")
            for m in entite.valeur_originale.split()
            if m.casefold() not in _CIVILITES
        ]
        if not mots:
            continue

        candidats: list[str] = []
        if len(mots) == 1:
            candidats.append(mots[0])
        elif mots[0].isupper() and not mots[-1].isupper():
            # Format administratif "DUPONT Camille" -> le nom de famille est en 1re position.
            candidats.append(mots[0])
        else:
            debut_nom = len(mots) - 1
            while debut_nom > 1 and mots[debut_nom - 1].casefold() in _PARTICULES_NOM:
                debut_nom -= 1
            if debut_nom < len(mots) - 1:
                candidats.append(" ".join(mots[debut_nom:]))
            candidats.append(mots[-1])

        for candidat in candidats:
            cle = candidat.casefold()
            if (
                len(candidat) >= 3
                and cle not in EXCLUSIONS_NOM_COMPLET
                and cle not in MOTS_DEBUT_EXCLUS_NOM
                and cle not in vus
            ):
                vus.add(cle)
                noms_famille.append(candidat)

    return noms_famille


def _variantes_casse_nom(nom: str) -> list[str]:
    """Génère les variantes capitalisées/majuscules d'un nom sans forme tout-minuscules."""
    mots = nom.split()
    forme_mixte = " ".join(
        m.lower() if m.casefold() in _PARTICULES_NOM else m.capitalize() for m in mots
    )
    variantes = {nom, nom.upper(), nom.title(), forme_mixte}
    return sorted((v for v in variantes if any(c.isupper() for c in v)), key=len, reverse=True)


def _propager_noms_famille(
    texte: str,
    entites_resolues: list[EntiteSensible],
    exclusions_normalisees: set[str],
) -> list[EntiteSensible]:
    """Repère les secondes mentions de noms de famille (y compris avec changement de casse)."""
    propagees: list[EntiteSensible] = []
    for nom in _extraire_noms_famille_pour_propagation(entites_resolues):
        if normaliser_cle_entite(nom) in exclusions_normalisees:
            continue
        variantes = _variantes_casse_nom(nom)
        if not variantes:
            continue
        motif_variantes = "|".join(re.escape(v) for v in variantes)
        pattern_prop = re.compile(
            rf"\b(?:(?:M\.|Mme|Mlle|Monsieur|Madame|Mademoiselle|Dr|Me)[ \t]+)?"
            rf"(?:{motif_variantes})\b"
        )
        for match in pattern_prop.finditer(texte):
            valeur = match.group(0)
            cle = normaliser_cle_entite(valeur)
            # N'applique pas MOTS_DEBUT_EXCLUS_NOM ici pour préserver les particules (ex. LE GALL).
            if cle in exclusions_normalisees or cle in EXCLUSIONS_NOM_COMPLET:
                continue
            propagees.append(
                EntiteSensible(
                    type_entite="NOM_COMPLET",
                    valeur_originale=valeur,
                    position_debut=match.start(),
                    position_fin=match.end(),
                    source="auto",
                )
            )
    return propagees


def _detecter_noms_complets(
    texte: str,
    exclusions_normalisees: set[str],
) -> list[EntiteSensible]:
    """Détecte NOM_COMPLET avec reprise au mot suivant lorsqu'un faux positif est rejeté."""
    pattern = PATTERNS_ENTITES["NOM_COMPLET"]
    resultats: list[EntiteSensible] = []
    pos = 0
    longueur = len(texte)

    while pos < longueur:
        match = pattern.search(texte, pos)
        if match is None:
            break
        valeur = match.group(0)
        if _est_nom_exclu(valeur):
            prochain_esp = re.search(r"[ \t]+", valeur)
            pos = match.start() + prochain_esp.end() if prochain_esp else match.end()
            continue

        if normaliser_cle_entite(valeur) not in exclusions_normalisees:
            resultats.append(
                EntiteSensible(
                    type_entite="NOM_COMPLET",
                    valeur_originale=valeur,
                    position_debut=match.start(),
                    position_fin=match.end(),
                    source="auto",
                )
            )
        pos = match.end()

    return resultats


def detecter_entites(
    texte: str,
    activer_filtre_renforce: bool = False,
    termes_manuels: list[str] | None = None,
    valeurs_exclues: set[str] | None = None,
) -> list[EntiteSensible]:
    """Détecte les entités sensibles dans un texte et résout les chevauchements.

    Args:
        texte: Texte prétraité à analyser.
        activer_filtre_renforce: Active une passe supplémentaire sur codes et grands nombres.
        termes_manuels: Termes supplémentaires saisis par l'utilisateur.
        valeurs_exclues: Valeurs décochées lors de la revue humaine (faux positifs).

    Returns:
        Liste d'entités sensibles disjointes, triées par position croissante.
    """
    if not texte:
        return []

    exclusions_normalisees = {normaliser_cle_entite(v) for v in (valeurs_exclues or set())}
    candidates: list[EntiteSensible] = []

    # 1. Termes manuels saisis par l'utilisateur (priorité maximale)
    for terme in termes_manuels or []:
        terme_propre = terme.strip()
        if not terme_propre or normaliser_cle_entite(terme_propre) in exclusions_normalisees:
            continue
        pattern_manuel = re.compile(rf"(?<!\w){re.escape(terme_propre)}(?!\w)", re.IGNORECASE)
        for match in pattern_manuel.finditer(texte):
            candidates.append(
                EntiteSensible(
                    type_entite="TERME_MANUEL",
                    valeur_originale=match.group(0),
                    position_debut=match.start(),
                    position_fin=match.end(),
                    source="manuel",
                )
            )

    # 2. Patterns regex FR (reprise au mot suivant pour NOM_COMPLET)
    for type_entite, pattern in PATTERNS_ENTITES.items():
        if type_entite == "NOM_COMPLET":
            candidates.extend(_detecter_noms_complets(texte, exclusions_normalisees))
            continue
        for match in pattern.finditer(texte):
            valeur = match.group(0)
            if type_entite == "IBAN" and not _est_iban_probable(texte, match.start(), valeur):
                continue
            if type_entite == "NUMERO_CARTE" and not _valider_luhn(valeur):
                continue
            if normaliser_cle_entite(valeur) in exclusions_normalisees:
                continue
            candidates.append(
                EntiteSensible(
                    type_entite=type_entite,
                    valeur_originale=valeur,
                    position_debut=match.start(),
                    position_fin=match.end(),
                    source="auto",
                )
            )

    # 3. Filtre renforcé optionnel (priorité la plus basse)
    if activer_filtre_renforce:
        for pattern_filtre in (_PATTERN_FILTRE_CODE, _PATTERN_FILTRE_CHIFFRES):
            for match in pattern_filtre.finditer(texte):
                valeur = match.group(0)
                if normaliser_cle_entite(valeur) in exclusions_normalisees:
                    continue
                candidates.append(
                    EntiteSensible(
                        type_entite="FILTRE_RENFORCE",
                        valeur_originale=valeur,
                        position_debut=match.start(),
                        position_fin=match.end(),
                        source="auto",
                    )
                )

    # 4. Résolution des chevauchements AVANT propagation pour ne pas propager de faux noms
    #    absorbés par ADRESSE_POSTALE ou EMAIL.
    base_resolue = resoudre_chevauchements(candidates)
    propagees = _propager_noms_famille(texte, base_resolue, exclusions_normalisees)
    if not propagees:
        return base_resolue
    return resoudre_chevauchements([*base_resolue, *propagees])
