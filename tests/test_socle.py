"""Tests unitaires du socle : configuration, modèles Pydantic et constantes FR.

Toutes les valeurs de test sont strictement synthétiques (aucune donnée réelle).
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from pseudonymisateur import config
from pseudonymisateur.constantes import (
    EXCLUSIONS_NOM_COMPLET,
    LIBELLES_TYPES_ENTITES,
    PATTERNS_ENTITES,
    PLACEHOLDER_FORMAT,
    PRIORITE_TYPES_ENTITES,
)
from pseudonymisateur.modeles import (
    DocumentExtrait,
    EntiteSensible,
    MappingPseudonymisation,
    RapportRGPD,
    ResultatRestauration,
)

EMPREINTE_FACTICE = "a" * 64


def test_entite_sensible_rejette_positions_et_valeurs_invalides() -> None:
    """Vérifie le rejet des positions incohérentes et des valeurs blanches."""
    with pytest.raises(ValidationError):
        EntiteSensible(
            type_entite="EMAIL",
            valeur_originale="test@exemple.invalid",
            position_debut=10,
            position_fin=10,
        )

    with pytest.raises(ValidationError):
        EntiteSensible(
            type_entite="EMAIL",
            valeur_originale="   ",
            position_debut=0,
            position_fin=3,
        )


def test_modeles_rejettent_empreinte_non_hex_et_espaces_seuls() -> None:
    """Vérifie la validation stricte des empreintes SHA-256 et champs texte."""
    with pytest.raises(ValidationError):
        DocumentExtrait(
            nom_fichier="courrier-test.pdf",
            format_source="pdf",
            empreinte_sha256="z" * 64,
        )

    with pytest.raises(ValidationError):
        DocumentExtrait(
            nom_fichier="   ",
            format_source="pdf",
            empreinte_sha256=EMPREINTE_FACTICE,
        )

    with pytest.raises(ValidationError):
        DocumentExtrait(
            nom_fichier="scan.pdf",
            format_source="pdf",
            empreinte_sha256=EMPREINTE_FACTICE,
            est_scan=True,
        )

    with pytest.raises(ValidationError):
        DocumentExtrait(
            nom_fichier="tableau.csv",
            format_source="csv",
            empreinte_sha256=EMPREINTE_FACTICE,
            lignes_tableur=[{"Col1": "Valeur"}],
        )

    with pytest.raises(ValidationError):
        ResultatRestauration(
            texte_restaure="ok",
            placeholders_total=1,
            placeholders_restaures=2,
        )

    with pytest.raises(ValidationError):
        RapportRGPD(
            reference="RGPD-20261203-12345678",
            date_traitement=datetime.now(UTC),
            responsable_traitement="   ",
            document_source="test.pdf",
            empreinte_document=EMPREINTE_FACTICE,
            finalite="Synthèse",
            base_legale="Intérêt public",
            nombre_placeholders=0,
            avertissement_conformite="Avertissement",
        )


def test_modeles_nominaux_valides() -> None:
    """Vérifie la création nominale des principaux modèles Pydantic."""
    entite = EntiteSensible(
        type_entite="EMAIL",
        valeur_originale="test@exemple.invalid",
        placeholder=PLACEHOLDER_FORMAT.format(type_entite="EMAIL", index=1),
        position_debut=0,
        position_fin=20,
    )
    assert entite.placeholder == "[[EMAIL_001]]"

    doc = DocumentExtrait(
        nom_fichier="courrier-test.pdf",
        format_source="pdf",
        empreinte_sha256=EMPREINTE_FACTICE,
        texte="Bonjour Camille Exemple",
    )
    assert not doc.est_scan

    mapping = MappingPseudonymisation(
        date_creation=datetime.now(UTC),
        empreinte_document=EMPREINTE_FACTICE,
        nom_document=doc.nom_fichier,
        entites={"[[EMAIL_001]]": "test@exemple.invalid"},
    )
    assert mapping.version == "1.0"

    restauration = ResultatRestauration(
        texte_restaure="Bonjour test@exemple.invalid",
        placeholders_total=1,
        placeholders_restaures=1,
    )
    assert restauration.placeholders_inconnus == []

    rapport = RapportRGPD(
        reference="RGPD-20261203-12345678",
        date_traitement=datetime.now(UTC),
        responsable_traitement="Service Test",
        document_source=doc.nom_fichier,
        empreinte_document=EMPREINTE_FACTICE,
        finalite="Synthèse de document interne",
        categories_donnees=["EMAIL"],
        mesures_techniques=["Chiffrement local"],
        base_legale="Mission d'intérêt public",
        nombre_placeholders=1,
        avertissement_conformite="Relecture humaine obligatoire.",
    )
    assert rapport.nombre_placeholders == 1


def test_coherence_constantes_types_entites() -> None:
    """Vérifie que chaque pattern a une priorité et un libellé français."""
    for type_entite in PATTERNS_ENTITES:
        assert type_entite in PRIORITE_TYPES_ENTITES
        assert type_entite in LIBELLES_TYPES_ENTITES
    assert PRIORITE_TYPES_ENTITES[0] == "TERME_MANUEL"
    assert "conseil départemental" in EXCLUSIONS_NOM_COMPLET
    assert "monsieur le maire" in EXCLUSIONS_NOM_COMPLET


@pytest.mark.parametrize(
    ("cle", "texte_source", "capture_attendue"),
    [
        ("CLE_API", "Clé : sk-proj-AbCdEf1234567890abcd.", "sk-proj-AbCdEf1234567890abcd"),
        ("CLE_API", "Auth: Bearer eyJhbGciOiJIUzI1NiJ9==", "Bearer eyJhbGciOiJIUzI1NiJ9=="),
        (
            "CLE_API",
            'config api_key="AbCdEf1234567890abcd" ok',
            'api_key="AbCdEf1234567890abcd"',
        ),
        ("EMAIL", "contact.test@exemple.invalid", "contact.test@exemple.invalid"),
        ("EMAIL", "contact.test@\nexemple.invalid", "contact.test@\nexemple.invalid"),
        ("TELEPHONE", "Tel : 06 00 00 00 00.", "06 00 00 00 00"),
        ("TELEPHONE", "Tel : +33 (0)6 00 00 00 00.", "+33 (0)6 00 00 00 00"),
        ("TELEPHONE", "Tel : +33 5 53 00 00 00", "+33 5 53 00 00 00"),
        ("TELEPHONE", "Tel : 06 00 00\n00 00", "06 00 00\n00 00"),
        ("NIR", "NIR 1 90 05 24 123 456 78 fin", "1 90 05 24 123 456 78"),
        ("IBAN", "FR76 3000 6000 0112 3456 7890 189", "FR76 3000 6000 0112 3456 7890 189"),
        ("NUMERO_CARTE", "4000-0000-0000-0002", "4000-0000-0000-0002"),
        ("SIREN_SIRET", "SIRET : 123 456 789 00012", "SIRET : 123 456 789 00012"),
        ("MONTANT", "Montant : 12 500,50 € TTC", "12 500,50 €"),
        ("MONTANT", "Budget de 1500 € validé", "1500 €"),
        ("MONTANT", "Montant 10000 EUR HT", "10000 EUR"),
        ("MONTANT", "Enveloppe 45 k€ prévue", "45 k€"),
        ("MONTANT", "Somme de 1 200 EUR.", "1 200 EUR"),
        ("REFERENCE_INTERNE", "Dossier DELIB-2026-042 approuvé", "DELIB-2026-042"),
        ("DATE", "Le 1er mars 2026.", "1er mars 2026"),
        ("DATE", "Date : 2026-03-15", "2026-03-15"),
        (
            "URL_PRIVEE",
            "Voir http://192.168.1.10:8080/interne.",
            "http://192.168.1.10:8080/interne",
        ),
        ("URL_PRIVEE", "Portail http://intranet.local/ actif", "http://intranet.local/"),
        (
            "ADRESSE_POSTALE",
            "12 rue des Lilas 75001 Ville-Exemple pour le dossier",
            "12 rue des Lilas 75001 Ville-Exemple",
        ),
        (
            "ADRESSE_POSTALE",
            "12 rue des Lilas 75001 Ville-Exemple\nObjet : Demande",
            "12 rue des Lilas 75001 Ville-Exemple",
        ),
        (
            "ADRESSE_POSTALE",
            "5 avenue Victor Hugo, 35400 Saint-Valéry-sur-Mer.",
            "5 avenue Victor Hugo, 35400 Saint-Valéry-sur-Mer",
        ),
        (
            "ADRESSE_POSTALE",
            "8 place du Marché\n24750 Boulazac Isle Manoire",
            "8 place du Marché\n24750 Boulazac Isle Manoire",
        ),
        ("NOM_COMPLET", "Mme Camille Exemple", "Mme Camille Exemple"),
        ("NOM_COMPLET", "Camille DUPONT", "Camille DUPONT"),
        ("NOM_COMPLET", "DUPONT Camille", "DUPONT Camille"),
        ("NOM_COMPLET", "Jean d'Ormesson", "Jean d'Ormesson"),
        ("NOM_COMPLET", "Marie-Claire LE GALL", "Marie-Claire LE GALL"),
        ("NOM_COMPLET", "M. Jean-Luc de La Fontaine", "M. Jean-Luc de La Fontaine"),
    ],
)
def test_patterns_entites_capturent_exactement_attendu(
    cle: str,
    texte_source: str,
    capture_attendue: str,
) -> None:
    """Vérifie la capture exacte (sans débordement) des patterns FR."""
    correspondance = PATTERNS_ENTITES[cle].search(texte_source)
    assert correspondance is not None, f"Le pattern {cle} n'a rien détecté dans {texte_source!r}"
    assert correspondance.group(0) == capture_attendue


@pytest.mark.parametrize(
    ("cle", "texte_negatif"),
    [
        ("TELEPHONE", "REF0612345678"),
        ("TELEPHONE", "06\n\n00\n\n00\n\n00\n\n00"),
        ("MONTANT", "Article 12\n€"),
        ("NOM_COMPLET", "Bonjour\nCamille"),
        ("DATE", "Article 15\nmars 2026"),
    ],
)
def test_patterns_entites_ne_debordent_pas_sur_cas_negatifs(
    cle: str,
    texte_negatif: str,
) -> None:
    """Vérifie l'absence de faux positifs multi-lignes ou collés à un identifiant."""
    assert PATTERNS_ENTITES[cle].search(texte_negatif) is None


def test_config_lecture_variables_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie la validation stricte des helpers de configuration."""
    monkeypatch.setenv("PSEUDO_TEST_INT", "42")
    assert config._lire_entier_env("PSEUDO_TEST_INT", 10, minimum=1, maximum=100) == 42

    monkeypatch.setenv("PSEUDO_TEST_INT", "abc")
    with pytest.raises(ValueError, match="entier"):
        config._lire_entier_env("PSEUDO_TEST_INT", 10)

    monkeypatch.setenv("PSEUDO_TEST_INT", "0")
    with pytest.raises(ValueError, match=">= 1"):
        config._lire_entier_env("PSEUDO_TEST_INT", 10, minimum=1)

    monkeypatch.setenv("PSEUDO_TEST_INT", "70000")
    with pytest.raises(ValueError, match="<= 65535"):
        config._lire_entier_env("PSEUDO_TEST_INT", 8000, minimum=0, maximum=65535)

    monkeypatch.setenv("PSEUDO_TEST_STR", "   ")
    assert config._lire_chaine_env("PSEUDO_TEST_STR", "127.0.0.1") == "127.0.0.1"


def test_config_parametres_securite_coherents() -> None:
    """Vérifie les valeurs par défaut de sécurité."""
    assert config.TAILLE_MAX_UPLOAD_OCTETS == 25 * 1024 * 1024
    assert config.ITERATIONS_PBKDF2 >= 480_000
    assert config.TAILLE_SEL_OCTETS == 16
    assert 0 <= config.PORT_DEFAUT <= 65535
    assert {".pdf", ".docx", ".odt", ".xlsx", ".ods", ".csv"} == config.EXTENSIONS_AUTORISEES


def test_patterns_resistance_redos() -> None:
    """Vérifie qu'aucune regex ne présente de backtracking catastrophique (ReDoS)."""
    import time

    entrees_pathologiques = [
        "a" * 20_000 + "@",
        "12 rue " + "a " * 10_000 + "75001",
        "06 " * 5_000 + "x",
        "FR76 " + "AAAA " * 3_000 + "!",
        "Jean " * 5_000 + "1",
        "sk-" + "A" * 20_000 + "!",
        "http://192.168.1.1/" + "a" * 20_000 + ".",
    ]
    for nom, pattern in PATTERNS_ENTITES.items():
        for texte in entrees_pathologiques:
            debut = time.perf_counter()
            pattern.findall(texte)
            duree_ms = (time.perf_counter() - debut) * 1000
            assert duree_ms < 250, f"Risque ReDoS sur {nom} ({duree_ms:.1f} ms)"
