"""Tests unitaires du chiffrement et déchiffrement Fernet / PBKDF2HMAC."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

import pytest

from pseudonymisateur import config
from pseudonymisateur.chiffrement import (
    chiffrer_mapping,
    dechiffrer_mapping,
    deriver_cle_depuis_mot_de_passe,
)
from pseudonymisateur.modeles import MappingPseudonymisation

EMPREINTE_FACTICE = "b" * 64
MOT_DE_PASSE_TEST = "MotDePasse!Robuste2026"


def _creer_mapping_synthetique() -> MappingPseudonymisation:
    """Construit un mapping 100 % synthétique pour les tests."""
    return MappingPseudonymisation(
        date_creation=datetime(2026, 3, 15, 10, 0, tzinfo=UTC),
        empreinte_document=EMPREINTE_FACTICE,
        nom_document="courrier-synthetique.pdf",
        entites={
            "[[NOM_COMPLET_001]]": "Camille Exemple",
            "[[EMAIL_001]]": "contact.test@exemple.invalid",
        },
    )


def test_chiffrer_et_dechiffrer_nominal_sans_fuite_en_clair(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vérifie l'aller-retour complet, le format sel+Fernet et l'absence de fuite dans les logs."""
    mapping = _creer_mapping_synthetique()

    with caplog.at_level(logging.DEBUG, logger="pseudonymisateur.chiffrement"):
        blob = chiffrer_mapping(mapping, MOT_DE_PASSE_TEST)
        restaure = dechiffrer_mapping(blob, MOT_DE_PASSE_TEST)

    assert restaure == mapping
    assert len(blob) > config.TAILLE_SEL_OCTETS
    # Aucune donnée sensible ni mot de passe ne doit apparaître en clair dans le blob ou les logs.
    assert b"Camille Exemple" not in blob
    assert b"contact.test@exemple.invalid" not in blob
    assert MOT_DE_PASSE_TEST.encode("utf-8") not in blob

    journaux = caplog.text
    assert MOT_DE_PASSE_TEST not in journaux
    assert "Camille Exemple" not in journaux
    assert "contact.test@exemple.invalid" not in journaux


def test_chiffrer_mapping_vide_et_non_determinisme() -> None:
    """Vérifie qu'un mapping vide est supporté et que deux chiffrements diffèrent."""
    mapping_vide = MappingPseudonymisation(
        date_creation=datetime(2026, 3, 15, 10, 0, tzinfo=UTC),
        empreinte_document=EMPREINTE_FACTICE,
        nom_document="vide.txt",
        entites={},
    )
    blob_1 = chiffrer_mapping(mapping_vide, MOT_DE_PASSE_TEST)
    blob_2 = chiffrer_mapping(mapping_vide, MOT_DE_PASSE_TEST)

    assert blob_1 != blob_2
    assert blob_1[: config.TAILLE_SEL_OCTETS] != blob_2[: config.TAILLE_SEL_OCTETS]
    assert dechiffrer_mapping(blob_1, MOT_DE_PASSE_TEST) == mapping_vide


def test_dechiffrer_echoue_sur_mauvais_mot_de_passe_ou_blob_altere(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vérifie le rejet explicite en cas de mauvais mot de passe ou de corruption."""
    blob = chiffrer_mapping(_creer_mapping_synthetique(), MOT_DE_PASSE_TEST)
    mauvais_mdp = "MauvaisMotDePasse2026"

    with (
        caplog.at_level(logging.DEBUG, logger="pseudonymisateur.chiffrement"),
        pytest.raises(ValueError, match="mot de passe incorrect ou fichier altéré"),
    ):
        dechiffrer_mapping(blob, mauvais_mdp)

    assert mauvais_mdp not in caplog.text
    assert MOT_DE_PASSE_TEST not in caplog.text

    # Corruption d'un octet du jeton Fernet
    blob_corrompu = bytearray(blob)
    blob_corrompu[-1] ^= 0xFF
    with pytest.raises(ValueError, match="mot de passe incorrect ou fichier altéré"):
        dechiffrer_mapping(bytes(blob_corrompu), MOT_DE_PASSE_TEST)

    # Blob trop court (pas de jeton après le sel)
    with pytest.raises(ValueError, match="mot de passe incorrect ou fichier altéré"):
        dechiffrer_mapping(b"0" * config.TAILLE_SEL_OCTETS, MOT_DE_PASSE_TEST)


def test_validations_mot_de_passe_sel_et_taille_blob(monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie les contrôles de mot de passe, sel et taille maximale du blob."""
    mapping = _creer_mapping_synthetique()

    with pytest.raises(ValueError, match="ne peut pas être vide"):
        chiffrer_mapping(mapping, "")

    with pytest.raises(ValueError, match="uniquement d'espaces"):
        chiffrer_mapping(mapping, "        ")

    with pytest.raises(ValueError, match="au moins 8 caractères"):
        chiffrer_mapping(mapping, "court")

    with pytest.raises(ValueError, match="ne peut pas être vide"):
        dechiffrer_mapping(b"x" * 64, "")

    with pytest.raises(ValueError, match="exactement 16 octets"):
        deriver_cle_depuis_mot_de_passe(MOT_DE_PASSE_TEST, b"sel_trop_court")

    monkeypatch.setattr(config, "TAILLE_MAX_UPLOAD_OCTETS", 32)
    with pytest.raises(ValueError, match="taille maximale"):
        dechiffrer_mapping(b"x" * 64, MOT_DE_PASSE_TEST)
