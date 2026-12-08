"""Configuration centralisée du pseudonymisateur local.

Tous les paramètres peuvent être ajustés par variables d'environnement sans
jamais stocker de secret ni de mot de passe.
"""

from __future__ import annotations

import os


def _lire_entier_env(
    nom_variable: str,
    valeur_defaut: int,
    minimum: int = 1,
    maximum: int | None = None,
) -> int:
    """Lit un entier borné depuis une variable d'environnement.

    Args:
        nom_variable: Nom de la variable d'environnement à consulter.
        valeur_defaut: Valeur utilisée si la variable est absente ou vide.
        minimum: Borne inférieure autorisée (incluse).
        maximum: Borne supérieure optionnelle (incluse).

    Returns:
        La valeur entière validée.

    Raises:
        ValueError: Si la variable est définie mais invalide ou hors bornes.
    """
    valeur_brute = os.getenv(nom_variable)
    if valeur_brute is None or not valeur_brute.strip():
        return valeur_defaut

    try:
        valeur = int(valeur_brute.strip())
    except ValueError as erreur:
        raise ValueError(
            f"La variable d'environnement {nom_variable} doit être un entier "
            f"(reçu : {valeur_brute!r})."
        ) from erreur

    if valeur < minimum:
        raise ValueError(
            f"La variable d'environnement {nom_variable} doit être >= {minimum} (reçu : {valeur})."
        )
    if maximum is not None and valeur > maximum:
        raise ValueError(
            f"La variable d'environnement {nom_variable} doit être <= {maximum} (reçu : {valeur})."
        )
    return valeur


def _lire_chaine_env(nom_variable: str, valeur_defaut: str) -> str:
    """Lit une chaîne non vide depuis une variable d'environnement."""
    valeur_brute = os.getenv(nom_variable)
    if valeur_brute is None or not valeur_brute.strip():
        return valeur_defaut
    return valeur_brute.strip()


# Limites de sécurité pour les fichiers uploadés (OWASP File Upload Cheat Sheet)
TAILLE_MAX_UPLOAD_MO: int = _lire_entier_env("PSEUDO_TAILLE_MAX_UPLOAD_MO", 25, minimum=1)
TAILLE_MAX_UPLOAD_OCTETS: int = TAILLE_MAX_UPLOAD_MO * 1024 * 1024
TAILLE_MAX_DECOMPRESSEE_ZIP_OCTETS: int = (
    _lire_entier_env("PSEUDO_TAILLE_MAX_ZIP_MO", 100, minimum=1) * 1024 * 1024
)
RATIO_MAX_COMPRESSION_ZIP: int = _lire_entier_env("PSEUDO_RATIO_MAX_ZIP", 100, minimum=1)
LONGUEUR_MAX_NOM_FICHIER: int = 120

EXTENSIONS_AUTORISEES: frozenset[str] = frozenset(
    {".pdf", ".docx", ".odt", ".xlsx", ".ods", ".csv"}
)

# Paramètres d'extraction et d'OCR
SEUIL_CARACTERES_PDF_TEXTE: int = _lire_entier_env("PSEUDO_SEUIL_PDF_TEXTE", 50, minimum=1)
TTL_JOB_OCR_SECONDES: int = _lire_entier_env("PSEUDO_TTL_JOB_OCR", 900, minimum=60)
OCR_DPI_DEFAUT: int = _lire_entier_env("PSEUDO_OCR_DPI", 200, minimum=72, maximum=400)
OCR_MAX_PAGES_PAR_PDF: int = _lire_entier_env(
    "PSEUDO_OCR_MAX_PAGES", 150, minimum=1, maximum=1000
)
OCR_MAX_PDFS_PAR_JOB: int = _lire_entier_env("PSEUDO_OCR_MAX_PDFS", 20, minimum=1, maximum=100)
OCR_MAX_TAILLE_LOT_MO: int = _lire_entier_env("PSEUDO_OCR_MAX_LOT_MO", 100, minimum=1, maximum=500)
OCR_MAX_TAILLE_LOT_OCTETS: int = OCR_MAX_TAILLE_LOT_MO * 1024 * 1024
OCR_MAX_JOBS_EN_MEMOIRE: int = _lire_entier_env(
    "PSEUDO_OCR_MAX_JOBS", 20, minimum=1, maximum=200
)
OCR_MAX_WORKERS: int = _lire_entier_env("PSEUDO_OCR_WORKERS", 2, minimum=1, maximum=4)

# Paramètres cryptographiques (Fernet + PBKDF2HMAC SHA-256)
LONGUEUR_MIN_MOT_DE_PASSE: int = 8
ITERATIONS_PBKDF2: int = 480_000
TAILLE_SEL_OCTETS: int = 16

# Paramètres réseau du serveur FastHTML / Uvicorn et mode Desktop
HOTE_DEFAUT: str = _lire_chaine_env("PSEUDO_HOST", "127.0.0.1")
PORT_DEFAUT: int = _lire_entier_env("PSEUDO_PORT", 8000, minimum=0, maximum=65535)
MODE_DESKTOP_DEFAUT: bool = os.getenv("PSEUDO_MODE_DESKTOP", "").strip().lower() in {
    "1",
    "true",
    "oui",
}
