"""Tests unitaires du module de restauration locale des réponses IA."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

import pytest

from pseudonymisateur.chiffrement import chiffrer_mapping
from pseudonymisateur.modeles import MappingPseudonymisation
from pseudonymisateur.pseudonymiseur import pseudonymiser_texte
from pseudonymisateur.restaurateur import restaurer_texte

EMPREINTE = "d" * 64
MDP = "MotDePasse!Restaure2026"


def test_aller_retour_complet_pseudonymisation_et_restauration() -> None:
    """Vérifie la restitution fidèle après un aller-retour complet simulé avec une IA."""
    texte_original = (
        "Courrier de Mme Camille Valmont (contact.test@exemple.invalid, 06 00 00 00 00) "
        "pour un devis de 1500 €."
    )
    pseudo = pseudonymiser_texte(texte_original, MDP, EMPREINTE, "devis.pdf")

    # L'IA reformule la réponse en réutilisant les balises du texte pseudonymisé
    reponse_ia = f"Synthèse validée :\n{pseudo.texte_pseudonymise}"
    restauration = restaurer_texte(reponse_ia, pseudo.mapping_chiffre, MDP)

    assert "Mme Camille Valmont" in restauration.texte_restaure
    assert "contact.test@exemple.invalid" in restauration.texte_restaure
    assert "06 00 00 00 00" in restauration.texte_restaure
    assert "1500 €" in restauration.texte_restaure
    assert restauration.placeholders_restaures == restauration.placeholders_total
    assert restauration.placeholders_non_utilises == []
    assert restauration.placeholders_inconnus == []


def test_restaurateur_tolere_retouches_llm_et_evite_reinterpretation() -> None:
    """Vérifie la tolérance aux espaces/échappements LLM et l'unicité de passe."""
    mapping = MappingPseudonymisation(
        date_creation=datetime(2026, 3, 15, 12, 0, tzinfo=UTC),
        empreinte_document=EMPREINTE,
        nom_document="test.txt",
        entites={
            "[[EMAIL_001]]": "contact.test@exemple.invalid",
            # Valeur originale contenant volontairement le motif d'un autre placeholder
            "[[NOM_COMPLET_001]]": "Valeur [[EMAIL_001]] brute",
        },
    )
    blob = chiffrer_mapping(mapping, MDP)

    reponse_ia = (
        r"Contact : [[ email_001 ]], échappé : \[\[EMAIL_001\]\], "
        "brut : [ [NOM_COMPLET_001] ], ref [[1]] et [[NOTE]]."
    )
    res = restaurer_texte(reponse_ia, blob, MDP)

    assert res.texte_restaure == (
        "Contact : contact.test@exemple.invalid, "
        "échappé : contact.test@exemple.invalid, "
        "brut : Valeur [[EMAIL_001]] brute, ref [[1]] et [[NOTE]]."
    )
    assert res.placeholders_restaures == 2
    assert res.placeholders_non_utilises == []
    # Les notations banales [[1]] et [[NOTE]] ne déclenchent pas de fausse alerte.
    assert res.placeholders_inconnus == []


def test_restaurateur_signale_non_utilises_et_inconnus_sans_fuite_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vérifie les alertes sur placeholders absents/hallucinés sans logger les vraies valeurs."""
    mapping = MappingPseudonymisation(
        date_creation=datetime(2026, 3, 15, 12, 0, tzinfo=UTC),
        empreinte_document=EMPREINTE,
        nom_document="test.txt",
        entites={
            "[[EMAIL_001]]": "confidentiel@exemple.invalid",
            "[[TELEPHONE_001]]": "06 00 00 00 00",
        },
    )
    blob = chiffrer_mapping(mapping, MDP)

    with caplog.at_level(logging.WARNING, logger="pseudonymisateur.restaurateur"):
        res = restaurer_texte("Voir [[EMAIL_001]] et [[EMAIL_999]].", blob, MDP)

    assert res.placeholders_total == 2
    assert res.placeholders_restaures == 1
    assert res.placeholders_non_utilises == ["[[TELEPHONE_001]]"]
    assert res.placeholders_inconnus == ["[[EMAIL_999]]"]
    assert "[[EMAIL_999]]" in res.texte_restaure

    assert "[[TELEPHONE_001]]" in caplog.text
    assert "confidentiel@exemple.invalid" not in caplog.text
    assert "06 00 00 00 00" not in caplog.text


def test_restaurateur_echoue_sur_mauvais_mot_de_passe() -> None:
    """Vérifie le rejet explicite en cas de mot de passe incorrect."""
    pseudo = pseudonymiser_texte("Email : test@exemple.invalid", MDP, EMPREINTE, "a.txt")
    with pytest.raises(ValueError, match="mot de passe incorrect"):
        restaurer_texte(pseudo.texte_pseudonymise, pseudo.mapping_chiffre, "MauvaisMdp2026")
