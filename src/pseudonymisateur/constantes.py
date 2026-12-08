"""Constantes métier, patterns regex français, priorités et mentions RGPD."""

from __future__ import annotations

import re

PLACEHOLDER_FORMAT: str = "[[{type_entite}_{index:03d}]]"

# Ordre strict de priorité pour résoudre les chevauchements entre détections.
# Un type placé plus haut l'emporte sur un type plus générique (ex. EMAIL > NOM_COMPLET).
PRIORITE_TYPES_ENTITES: tuple[str, ...] = (
    "TERME_MANUEL",
    "CLE_API",
    "EMAIL",
    "URL_PRIVEE",
    "NIR",
    "IBAN",
    "NUMERO_CARTE",
    "TELEPHONE",
    "ADRESSE_POSTALE",
    "SIREN_SIRET",
    "MONTANT",
    "REFERENCE_INTERNE",
    "DATE",
    "NOM_COMPLET",
    "FILTRE_RENFORCE",
)

LIBELLES_TYPES_ENTITES: dict[str, str] = {
    "TERME_MANUEL": "Terme ajouté manuellement",
    "CLE_API": "Clé API ou secret technique",
    "EMAIL": "Adresse électronique",
    "URL_PRIVEE": "URL ou adresse réseau interne",
    "NIR": "Numéro de Sécurité sociale (NIR)",
    "IBAN": "Coordonnée bancaire (IBAN)",
    "NUMERO_CARTE": "Numéro de carte bancaire",
    "TELEPHONE": "Numéro de téléphone",
    "ADRESSE_POSTALE": "Adresse postale",
    "SIREN_SIRET": "Identifiant SIREN / SIRET",
    "MONTANT": "Montant financier",
    "REFERENCE_INTERNE": "Référence interne ou numéro de dossier",
    "DATE": "Date",
    "NOM_COMPLET": "Nom propre ou civilité",
    "FILTRE_RENFORCE": "Code ou nombre long (filtre renforcé)",
}

_MOIS_FR = (
    r"janvier|f[ée]vrier|mars|avril|mai|juin|juillet|ao[ûu]t|"
    r"septembre|octobre|novembre|d[ée]cembre"
)

_VOIES_FR = (
    r"rue|avenue|av\.|boulevard|bd|bvd|place|pl\.|impasse|imp\.|"
    r"chemin|ch\.|route|rte|all[ée]e|cours|quai|square|passage|"
    r"lieu-dit|lieudit|hameau|lotissement|r[ée]sidence|esplanade|voie"
)

_MAJ = r"A-ZÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸ"
_MIN = r"a-zàâäçéèêëîïôöùûüÿ"

# Sous-motifs sans quantifieurs optionnels imbriqués et strictement sur espaces horizontaux [ \t]
# pour éviter les captures involontaires à cheval sur plusieurs lignes.
_MOT_CAP = rf"(?:(?:[dDlL]'|O')?[{_MAJ}][{_MIN}]+(?:-[{_MAJ}][{_MIN}]+)*)"
_MOT_MAJ = rf"(?:(?:[DL]'|O')?[{_MAJ}]{{2,}}(?:-[{_MAJ}]{{2,}})*)"
_PARTICULE_SEP = r"(?:de|DE|du|DU|des|DES|le|LE|la|LA|les|LES|van|VAN|von|VON)"
_ELEMENT_NOM = rf"(?:{_PARTICULE_SEP}[ \t]+){{0,2}}(?:{_MOT_CAP}|{_MOT_MAJ})"

_MOT_COMMUNE = rf"[{_MAJ}](?:[{_MAJ}{_MIN}'’]|-[{_MAJ}{_MIN}])+"
_LIAISON_COMMUNE = r"(?:sur|sous|en|de|du|des|le|la|les|au|aux|l[eè]s)"
_COMMUNE_FR = rf"{_MOT_COMMUNE}(?:[ \t]+(?:{_LIAISON_COMMUNE}[ \t]+)?{_MOT_COMMUNE}){{0,3}}"

# Autorise au plus un séparateur (ou un seul saut de ligne issu d'un PDF) entre paires de chiffres.
_SEP_TEL = r"(?:[ .\-]|[ \t]*\r?\n[ \t]*)?"

# Patterns regex compilés pour les documents administratifs et professionnels français.
PATTERNS_ENTITES: dict[str, re.Pattern[str]] = {
    "CLE_API": re.compile(
        r"(?<![A-Za-z0-9_\-])(?:"
        r"sk-(?:proj-|live-|test-)?[A-Za-z0-9_\-]{16,}|"
        r"gh[pousr]_[A-Za-z0-9]{20,}|"
        r"Bearer[ \t]+[A-Za-z0-9\-._~+/]+=*|"
        r"(?:api[_-]?key|secret|token)[ \t]*[:=][ \t]*(['\"])?[A-Za-z0-9_\-]{16,}(?(1)\1)"
        r")(?![A-Za-z0-9_\-=])",
        re.IGNORECASE,
    ),
    "EMAIL": re.compile(
        r"\b[A-Za-z0-9._%+\-]+(?:[ \t]*\r?\n[ \t]*)?@(?:[ \t]*\r?\n[ \t]*)?"
        r"[A-Za-z0-9.\-]+(?:[ \t]*\r?\n[ \t]*)?\.[A-Za-z]{2,12}\b"
    ),
    "URL_PRIVEE": re.compile(
        r"\bhttps?://(?:"
        r"(?:localhost|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|"
        r"192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2})"
        r"(?::\d+)?(?:/(?:[^\s<>\"'()]*[^\s<>\"'().,;:])?)?|"
        r"[A-Za-z0-9.\-]+\.(?:local|lan|internal|intranet|corp|home|priv)"
        r"(?::\d+)?(?:/(?:[^\s<>\"'()]*[^\s<>\"'().,;:])?)?"
        r")",
        re.IGNORECASE,
    ),
    "NIR": re.compile(
        r"\b[12][ \t]?\d{2}[ \t]?(?:0[1-9]|1[0-2]|20|3\d|4[0-2]|[5-9]\d)[ \t]?"
        r"(?:\d{2}|2[AB])[ \t]?\d{3}[ \t]?\d{3}(?:[ \t]?\d{2})?\b"
    ),
    "IBAN": re.compile(
        r"\b[A-Z]{2}\d{2}(?:[ \t\-]?[A-Z0-9]{4}){3,7}(?:[ \t\-]?[A-Z0-9]{1,4})?\b"
    ),
    "NUMERO_CARTE": re.compile(r"\b(?:\d{4}[ \t\-]){3}\d{4}\b"),
    "TELEPHONE": re.compile(
        rf"(?<![A-Za-z0-9])(?:"
        rf"(?:\+33|0033)[ .\-]?(?:\(0\)[ .\-]?)?[1-9](?:{_SEP_TEL}\d{{2}}){{4}}|"
        rf"0[1-9](?:{_SEP_TEL}\d{{2}}){{4}}|"
        rf"\+(?!33)[1-9]\d{{0,2}}(?:[ .\-]?\d{{2,4}}){{2,4}}"
        rf")(?![A-Za-z0-9])"
    ),
    # Sensibilité à la casse gardée sur la commune pour ne pas avaler la suite de la phrase.
    "ADRESSE_POSTALE": re.compile(
        rf"\b\d{{1,4}}(?:[ \t]?(?i:bis|ter|quater))?[ \t,]+"
        rf"(?i:{_VOIES_FR})[ \t]+"
        rf"[^\r\n,;]{{2,60}}?"
        rf"(?:[ \t,]+|[ \t]*\r?\n[ \t]*)\d{{5}}[ \t]+{_COMMUNE_FR}\b"
    ),
    "SIREN_SIRET": re.compile(
        r"\b(?:SIRET[ \t]*[:№#]?[ \t]*\d{3}[ \t.]?\d{3}[ \t.]?\d{3}[ \t.]?\d{5}|"
        r"SIREN[ \t]*[:№#]?[ \t]*\d{3}[ \t.]?\d{3}[ \t.]?\d{3})\b",
        re.IGNORECASE,
    ),
    "MONTANT": re.compile(
        r"(?<!\w)(?:\d{1,3}(?:[ \t\u00a0\u202f.]\d{3})+|\d+)(?:[,.]\d{1,2})?[ \t]*"
        r"(?:k€|M€|€|(?:EUR|euros?)\b)",
        re.IGNORECASE,
    ),
    "REFERENCE_INTERNE": re.compile(
        r"\b(?:REF|DOS|MAR|DELIB|ID|CONV|FACT|NUM)[\-_/#][ \t]*[A-Z0-9][A-Z0-9\-_/]{2,24}\b",
        re.IGNORECASE,
    ),
    "DATE": re.compile(
        rf"\b(?:"
        rf"(?:0?[1-9]|[12]\d|3[01])[/\-.](?:0?[1-9]|1[0-2])[/\-.](?:19|20)\d{{2}}|"
        rf"(?:19|20)\d{{2}}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])|"
        rf"(?:1er|0?[1-9]|[12]\d|3[01])[ \t]+(?:{_MOIS_FR})[ \t]+(?:19|20)\d{{2}}"
        rf")\b",
        re.IGNORECASE,
    ),
    "NOM_COMPLET": re.compile(
        rf"(?:"
        # 1. Civilité + prénom/nom (y compris tout en majuscules)
        rf"\b(?:M\.|Mme|Mlle|Monsieur|Madame|Mademoiselle|Ma[îi]tre|Me|Dr)[ \t]+"
        rf"{_ELEMENT_NOM}(?:[ \t]+{_ELEMENT_NOM}){{0,2}}\b|"
        # 2. Prénom + Nom (standard, particule ou NOM en majuscules)
        rf"\b{_MOT_CAP}[ \t]+{_ELEMENT_NOM}\b|"
        # 3. NOM + Prénom (format administratif très fréquent)
        rf"\b{_MOT_MAJ}[ \t]+{_MOT_CAP}\b"
        rf")"
    ),
}

# Expressions administratives françaises courantes à exclure de NOM_COMPLET
# pour limiter les faux positifs dans les courriers, arrêtés et marchés publics.
EXCLUSIONS_NOM_COMPLET: frozenset[str] = frozenset(
    {
        "article premier",
        "code général",
        "code civil",
        "code pénal",
        "conseil départemental",
        "conseil municipal",
        "conseil communautaire",
        "conseil régional",
        "direction générale",
        "direction des",
        "service public",
        "république française",
        "union européenne",
        "journal officiel",
        "marché public",
        "marchés publics",
        "ordre du",
        "pièce jointe",
        "pièces jointes",
        "objet du",
        "fait à",
        "madame la",
        "monsieur le",
        "monsieur la",
        "madame le",
        "monsieur le maire",
        "madame la maire",
        "monsieur le président",
        "madame la présidente",
        "monsieur le directeur",
        "madame la directrice",
        "monsieur le préfet",
        "madame la préfète",
        "sécurité sociale",
        "trésor public",
        "commission européenne",
        "agence technique",
        "île de france",
        "zone urbaine",
        "plan local",
        "schéma directeur",
    }
)

# Premier mot exclu d'une paire Prénom + Nom (hors détection avec civilité explicite)
MOTS_DEBUT_EXCLUS_NOM: frozenset[str] = frozenset(
    {
        "le",
        "la",
        "les",
        "un",
        "une",
        "des",
        "du",
        "au",
        "aux",
        "ce",
        "cet",
        "cette",
        "ces",
        "dans",
        "pour",
        "avec",
        "sans",
        "par",
        "sur",
        "sous",
        "entre",
        "vers",
        "chez",
        "mais",
        "donc",
        "or",
        "ni",
        "car",
        "suite",
        "selon",
        "depuis",
        "pendant",
        "après",
        "apres",
        "avant",
        "contre",
        "devant",
        "derrière",
        "derriere",
        "lors",
        "afin",
        "alors",
        "ainsi",
        "aussi",
        "comme",
        "encore",
        "enfin",
        "ensuite",
        "cependant",
        "toutefois",
        "néanmoins",
        "neanmoins",
        "voici",
        "voilà",
        "voila",
        "bonjour",
        "bonsoir",
        "merci",
        "veuillez",
        "cordialement",
        "salutations",
        "article",
        "chapitre",
        "section",
        "annexe",
        "objet",
        "fait",
        "vu",
        "considérant",
        "attendu",
        "décide",
        "arrêté",
        "décret",
        "loi",
        "code",
        "commune",
        "mairie",
        "ville",
        "département",
        "départemental",
        "departemental",
        "municipal",
        "région",
        "régional",
        "regional",
        "communautaire",
        "général",
        "general",
        "générale",
        "generale",
        "public",
        "publique",
        "premier",
        "première",
        "français",
        "française",
        "européen",
        "européenne",
        "préfecture",
        "direction",
        "service",
        "pôle",
        "pole",
        "bureau",
        "tableau",
        "total",
        "montant",
        "date",
        "page",
        "document",
        "fichier",
        "dossier",
        "courrier",
        "lettre",
        "message",
        "mail",
        "email",
        "demande",
        "réponse",
        "reponse",
        "devis",
        "facture",
        "avis",
        "signature",
        "projet",
        "contrat",
        "convention",
        "marché",
        "rapport",
        "note",
        "compte",
        "procès",
        "liste",
        "registre",
        "numéro",
        "référence",
        "adresse",
        "contact",
        "tél",
        "tel",
        "fax",
        "client",
        "usager",
        "agent",
        "maire",
        "président",
        "president",
        "directeur",
        "secrétaire",
        "secretaire",
        "responsable",
        "titulaire",
        "fournisseur",
        "prestataire",
        "entreprise",
        "société",
        "societe",
        "association",
        "collectivité",
        "collectivite",
        "communauté",
        "communaute",
        "syndicat",
        "parc",
        "place",
        "rue",
        "avenue",
        "boulevard",
        "route",
        "chemin",
        "impasse",
    }
)

MESURES_TECHNIQUES_DEFAUT: tuple[str, ...] = (
    "Pseudonymisation locale/interne sans transfert de données originales vers un tiers",
    "Chiffrement symétrique Fernet (AES-128-CBC + HMAC-SHA256) avec dérivation "
    "PBKDF2HMAC (SHA-256, 480 000 itérations, sel aléatoire 16 octets)",
    "Mot de passe jamais persisté ni journalisé",
    "Validation manuelle des entités par l'utilisateur avant export",
    "Suppression immédiate des fichiers temporaires après traitement",
)

REFERENCES_REGLEMENTAIRES_RGPD: tuple[str, ...] = (
    "Art. 4(5) RGPD — Définition de la pseudonymisation",
    "Art. 5(1)(c) RGPD — Principe de minimisation des données",
    "Art. 25 RGPD — Protection des données dès la conception (privacy by design)",
    "Art. 32 RGPD — Sécurité du traitement",
)

AVERTISSEMENT_CONFORMITE_RGPD: str = (
    "Cette fiche documente une opération de pseudonymisation (Art. 4(5) RGPD) "
    "et constitue une aide à la traçabilité (accountability), non une garantie "
    "juridique d'anonymisation irréversible. Une relecture humaine reste "
    "obligatoire avant tout envoi vers une IA externe, en particulier pour vérifier "
    "l'absence de quasi-identifiants (fonction unique, contexte communal précis, "
    "combinaison d'indices permettant une ré-identification indirecte)."
)
