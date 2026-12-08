"""Chiffrement et déchiffrement symétriques du mapping de pseudonymisation.

Utilise Fernet (AES-128-CBC + HMAC-SHA256) avec dérivation de clé PBKDF2HMAC
(SHA-256, 480 000 itérations, sel aléatoire de 16 octets stocké en préfixe du blob).
Le mot de passe et les valeurs originales ne sont jamais persistés ni journalisés.
"""

from __future__ import annotations

import base64
import logging
import os
import zlib

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from pydantic import ValidationError

from pseudonymisateur import config
from pseudonymisateur.modeles import MappingPseudonymisation

logger = logging.getLogger(__name__)

_TAILLE_MAX_TEXTE_REFERENCE_OCTETS: int = 2 * 1024 * 1024


def _valider_mot_de_passe(mot_de_passe: str, exiger_longueur_minimale: bool) -> None:
    """Valide la présence et, au chiffrement, la longueur minimale du mot de passe."""
    if not isinstance(mot_de_passe, str) or not mot_de_passe.strip():
        raise ValueError("Le mot de passe ne peut pas être vide ou composé uniquement d'espaces.")
    if exiger_longueur_minimale and len(mot_de_passe) < config.LONGUEUR_MIN_MOT_DE_PASSE:
        raise ValueError(
            f"Le mot de passe doit contenir au moins {config.LONGUEUR_MIN_MOT_DE_PASSE} caractères."
        )


def deriver_cle_depuis_mot_de_passe(mot_de_passe: str, sel: bytes) -> bytes:
    """Dérive une clé Fernet (32 octets base64 URL-safe) via PBKDF2HMAC-SHA256.

    Args:
        mot_de_passe: Mot de passe utilisateur en clair (jamais stocké ni journalisé).
        sel: Sel aléatoire d'exactement 16 octets.

    Returns:
        Clé encodée base64 URL-safe prête pour `cryptography.fernet.Fernet`.

    Raises:
        ValueError: Si le mot de passe est vide ou si la taille du sel est incorrecte.
    """
    _valider_mot_de_passe(mot_de_passe, exiger_longueur_minimale=False)
    if not isinstance(sel, bytes) or len(sel) != config.TAILLE_SEL_OCTETS:
        raise ValueError(
            f"Le sel cryptographique doit contenir exactement {config.TAILLE_SEL_OCTETS} octets."
        )

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=sel,
        iterations=config.ITERATIONS_PBKDF2,
    )
    cle_brute = kdf.derive(mot_de_passe.encode("utf-8"))
    return base64.urlsafe_b64encode(cle_brute)


def chiffrer_mapping_avec_cle(
    mapping: MappingPseudonymisation,
    mot_de_passe: str,
) -> tuple[bytes, bytes]:
    """Chiffre un `MappingPseudonymisation` et retourne `(blob_chiffre, cle_fernet)`.

    Permet de réutiliser la clé Fernet déjà dérivée (un seul PBKDF2HMAC par requête)
    pour chiffrer des données annexes sans modifier le format du `.mapping.enc`.
    """
    _valider_mot_de_passe(mot_de_passe, exiger_longueur_minimale=True)

    sel = os.urandom(config.TAILLE_SEL_OCTETS)
    cle = deriver_cle_depuis_mot_de_passe(mot_de_passe, sel)
    charge_json = mapping.model_dump_json().encode("utf-8")
    jeton_fernet = Fernet(cle).encrypt(charge_json)

    logger.info("Mapping chiffré avec succès (%d entités).", len(mapping.entites))
    return sel + jeton_fernet, cle


def chiffrer_mapping(mapping: MappingPseudonymisation, mot_de_passe: str) -> bytes:
    """Chiffre un `MappingPseudonymisation` en un blob unique préfixé par son sel.

    Format retourné : `<sel 16 octets><jeton Fernet>`.
    """
    blob, _ = chiffrer_mapping_avec_cle(mapping, mot_de_passe)
    return blob


def dechiffrer_mapping_avec_cle(
    donnees_chiffrees: bytes,
    mot_de_passe: str,
) -> tuple[MappingPseudonymisation, bytes]:
    """Déchiffre un blob `.mapping.enc` et retourne `(mapping, cle_fernet)`."""
    _valider_mot_de_passe(mot_de_passe, exiger_longueur_minimale=False)

    if (
        not isinstance(donnees_chiffrees, bytes)
        or len(donnees_chiffrees) <= config.TAILLE_SEL_OCTETS
    ):
        raise ValueError(
            "Impossible de déchiffrer le mapping : mot de passe incorrect ou fichier altéré."
        )
    if len(donnees_chiffrees) > config.TAILLE_MAX_UPLOAD_OCTETS:
        raise ValueError("Le fichier de mapping dépasse la taille maximale autorisée.")

    sel = donnees_chiffrees[: config.TAILLE_SEL_OCTETS]
    jeton_fernet = donnees_chiffrees[config.TAILLE_SEL_OCTETS :]
    cle = deriver_cle_depuis_mot_de_passe(mot_de_passe, sel)

    try:
        donnees_json = Fernet(cle).decrypt(jeton_fernet)
        mapping = MappingPseudonymisation.model_validate_json(donnees_json)
    except (InvalidToken, ValidationError, UnicodeDecodeError, ValueError) as erreur:
        logger.warning(
            "Échec du déchiffrement d'un mapping (mot de passe invalide ou blob altéré)."
        )
        raise ValueError(
            "Impossible de déchiffrer le mapping : mot de passe incorrect ou fichier altéré."
        ) from erreur

    logger.info("Mapping déchiffré avec succès (%d entités).", len(mapping.entites))
    return mapping, cle


def dechiffrer_mapping(donnees_chiffrees: bytes, mot_de_passe: str) -> MappingPseudonymisation:
    """Déchiffre un blob `.mapping.enc` et valide le schéma `MappingPseudonymisation`."""
    mapping, _ = dechiffrer_mapping_avec_cle(donnees_chiffrees, mot_de_passe)
    return mapping


def chiffrer_texte_reference(texte_original: str, cle_fernet: bytes) -> bytes:
    """Compresse (zlib) et chiffre le texte de référence avec une clé Fernet existante.

    Retourne `b""` si le texte est vide ou dépasse le plafond anti-DoS (2 Mo UTF-8).
    """
    if not texte_original or not texte_original.strip():
        return b""
    octets = texte_original.encode("utf-8")
    if len(octets) > _TAILLE_MAX_TEXTE_REFERENCE_OCTETS:
        return b""
    compresse = zlib.compress(octets, level=6)
    return Fernet(cle_fernet).encrypt(compresse)


def dechiffrer_texte_reference(
    jeton_chiffre: bytes,
    cle_fernet: bytes,
    taille_max: int = _TAILLE_MAX_TEXTE_REFERENCE_OCTETS,
) -> str | None:
    """Déchiffre et décompresse (anti-bombe zlib) le texte de référence, ou renvoie `None`."""
    if not jeton_chiffre:
        return None
    try:
        compresse = Fernet(cle_fernet).decrypt(jeton_chiffre)
        decompresseur = zlib.decompressobj()
        octets = decompresseur.decompress(compresse, taille_max)
        if decompresseur.unconsumed_tail:
            logger.warning("Texte de référence ignoré : charge décompressée trop volumineuse.")
            return None
        return octets.decode("utf-8")
    except (InvalidToken, zlib.error, UnicodeDecodeError, ValueError):
        logger.warning("Texte de référence ignoré : jeton invalide ou issu d'une autre session.")
        return None
