"""Tests unitaires du moteur de pseudonymisation (texte et tableur).

Toutes les données utilisées sont 100 % synthétiques.
"""

from __future__ import annotations

import pytest

from pseudonymisateur.chiffrement import dechiffrer_mapping
from pseudonymisateur.modeles import DocumentExtrait, EntiteSensible
from pseudonymisateur.pseudonymiseur import (
    detecter_entites,
    pretraiter_texte_casse,
    pseudonymiser_tableur,
    pseudonymiser_texte,
    resoudre_chevauchements,
)

EMPREINTE = "c" * 64
MDP = "MotDePasse!Test2026"


def test_pretraiter_texte_casse_emails_et_telephones() -> None:
    """Vérifie le recollage des emails/téléphones cassés sur saut de ligne PDF."""
    texte = "Contact : contact.test@\nexemple.invalid\nTél : 06 00 00\n00 00\n\nParagraphe suivant."
    resultat = pretraiter_texte_casse(texte)
    assert "contact.test@exemple.invalid" in resultat
    assert "06 00 00 00 00" in resultat
    assert "\n\nParagraphe suivant." in resultat


def test_resoudre_chevauchements_respecte_priorite_et_longueur() -> None:
    """Vérifie que EMAIL l'emporte sur NOM_COMPLET et que la sortie est disjointe."""
    entites = [
        EntiteSensible(
            type_entite="NOM_COMPLET",
            valeur_originale="Camille Exemple",
            position_debut=0,
            position_fin=15,
        ),
        EntiteSensible(
            type_entite="EMAIL",
            valeur_originale="camille.exemple@exemple.invalid",
            position_debut=0,
            position_fin=31,
        ),
        EntiteSensible(
            type_entite="ADRESSE_POSTALE",
            valeur_originale="12 rue Victor Hugo 75001 Ville-Exemple",
            position_debut=40,
            position_fin=74,
        ),
        EntiteSensible(
            type_entite="NOM_COMPLET",
            valeur_originale="Victor Hugo",
            position_debut=47,
            position_fin=58,
        ),
    ]
    resolues = resoudre_chevauchements(entites)
    assert [(e.type_entite, e.position_debut, e.position_fin) for e in resolues] == [
        ("EMAIL", 0, 31),
        ("ADRESSE_POSTALE", 40, 74),
    ]


def test_validations_iban_mod97_tolerance_ocr_et_carte_luhn() -> None:
    """Vérifie IBAN (MOD-97 + tolérance OCR FR/contexte), rejet faux codes et Luhn CB."""
    texte = (
        "Compte A : FR76 3000 6000 0112 3456 7890 189\n"
        "Compte OCR altéré : FR76 3000 6000 0112 3456 7890 123\n"
        "IBAN étranger altéré : IBAN : DE89 3704 0044 0532 0130 01\n"
        "Code technique non IBAN : ZZ99 1234 5678 9012 3456\n"
        "CB valide : 4000-0000-0000-0002\n"
        "CB invalide : 4000-0000-0000-0001\n"
    )
    entites = detecter_entites(texte)
    valeurs = {(e.type_entite, e.valeur_originale) for e in entites}
    assert ("IBAN", "FR76 3000 6000 0112 3456 7890 189") in valeurs
    assert ("IBAN", "FR76 3000 6000 0112 3456 7890 123") in valeurs
    assert ("IBAN", "DE89 3704 0044 0532 0130 01") in valeurs
    assert ("IBAN", "ZZ99 1234 5678 9012 3456") not in valeurs
    assert ("NUMERO_CARTE", "4000-0000-0000-0002") in valeurs
    assert ("NUMERO_CARTE", "4000-0000-0000-0001") not in valeurs


def test_exclusions_administratives_et_propagation_nom_famille() -> None:
    """Vérifie exclusions FR, propagation NOM Prénom / casse mixte et non-propagation d'adresse."""
    texte = (
        "Le Conseil Départemental et la Direction Générale rappellent l'Article Premier.\n"
        "Adresse : 12 rue Victor Hugo 75001 Ville-Exemple. Le parc Hugo reste ouvert.\n"
        "Monsieur le Maire reçoit Mme Camille Valmont et DUPONT Alex.\n"
        "Plus loin, VALMONT valide le devis de 1500 € et M. Dupont signe le courrier."
    )
    resultat = pseudonymiser_texte(texte, MDP, EMPREINTE, "courrier.pdf")

    # Les expressions administratives restent lisibles pour l'IA cloud.
    assert "Conseil Départemental" in resultat.texte_pseudonymise
    assert "Direction Générale" in resultat.texte_pseudonymise
    assert "Article Premier" in resultat.texte_pseudonymise
    assert "Monsieur le Maire" in resultat.texte_pseudonymise

    # "Hugo" issu de la rue ne doit PAS avoir été propagé vers "parc Hugo".
    assert "parc Hugo" in resultat.texte_pseudonymise

    # Aucune 2e mention de nom de famille (y compris avec changement de casse) ne doit fuiter.
    assert "Valmont" not in resultat.texte_pseudonymise
    assert "VALMONT" not in resultat.texte_pseudonymise
    assert "DUPONT" not in resultat.texte_pseudonymise
    assert "Dupont" not in resultat.texte_pseudonymise
    assert "1500 €" not in resultat.texte_pseudonymise


def test_detection_nom_apres_mot_introductif_et_particules() -> None:
    """Vérifie la reprise au mot suivant (non-régression finditer) et les particules."""
    texte = (
        "Pour Camille Valmont.\n"
        "Rapport de Camille Valmont.\n"
        "Courrier de Marie-Claire LE GALL et M. Jean-Luc de La Fontaine.\n"
        "Plus loin, LE GALL confirme tandis que le Conseil Départemental vote."
    )
    res = pseudonymiser_texte(texte, MDP, EMPREINTE, "intro.pdf")

    assert "Camille Valmont" not in res.texte_pseudonymise
    assert "Marie-Claire" not in res.texte_pseudonymise
    assert "LE GALL" not in res.texte_pseudonymise
    assert "Plus loin, LE " not in res.texte_pseudonymise
    assert "Fontaine" not in res.texte_pseudonymise
    assert "Conseil Départemental" in res.texte_pseudonymise


def test_deduplication_termes_manuels_exclusions_et_filtre_renforce() -> None:
    """Vérifie la déduplication, la revue humaine (ajouts/exclusions) et le filtre renforcé."""
    texte = (
        "Projet HorizonAlpha suivi par Camille DUPONT et Camille Dupont.\n"
        "Téléphone : 06 00 00 00 00. Code interne : ZX984512 et matricule 98765432."
    )
    res = pseudonymiser_texte(
        texte,
        MDP,
        EMPREINTE,
        "note.docx",
        activer_filtre_renforce=True,
        termes_manuels=["HorizonAlpha"],
        valeurs_exclues={"06 00 00 00 00"},
    )

    assert "HorizonAlpha" not in res.texte_pseudonymise
    assert "[[TERME_MANUEL_001]]" in res.texte_pseudonymise
    # Valeur exclue en revue humaine -> conservée en clair
    assert "06 00 00 00 00" in res.texte_pseudonymise
    # Même placeholder pour "Camille DUPONT" et "Camille Dupont"
    assert res.texte_pseudonymise.count("[[NOM_COMPLET_001]]") == 2
    # Codes détectés dans la catégorie dédiée FILTRE_RENFORCE
    assert "ZX984512" not in res.texte_pseudonymise
    assert "98765432" not in res.texte_pseudonymise
    assert "FILTRE_RENFORCE" in res.categories_detectees

    mapping = dechiffrer_mapping(res.mapping_chiffre, MDP)
    assert mapping.entites["[[TERME_MANUEL_001]]"] == "HorizonAlpha"


def test_pseudonymiser_texte_sans_entite() -> None:
    """Vérifie le cas sans aucune donnée sensible détectée."""
    texte = "Bonjour, ceci est une note technique générique sans donnée personnelle."
    res = pseudonymiser_texte(texte, MDP, EMPREINTE, "generique.txt")
    assert res.texte_pseudonymise == texte
    assert res.nombre_placeholders == 0
    assert res.categories_detectees == []


def test_pseudonymiser_tableur_par_colonnes_et_erreurs() -> None:
    """Vérifie le masquage par colonnes avec déduplication + détection auto sur commentaires."""
    doc = DocumentExtrait(
        nom_fichier="suivi.xlsx",
        format_source="xlsx",
        empreinte_sha256=EMPREINTE,
        texte="| Agent | Commune | Commentaire |",
        colonnes_tableur=["Agent", "Commune", "Commentaire"],
        lignes_tableur=[
            {
                "Agent": "Camille Valmont",
                "Commune": "Commune Alpha",
                "Commentaire": "Joindre test@exemple.invalid",
            },
            {
                "Agent": "Camille Valmont",
                "Commune": "Commune Beta",
                "Commentaire": "RAS",
            },
        ],
    )

    res = pseudonymiser_tableur(
        doc,
        colonnes_a_masquer=["Agent"],
        mot_de_passe=MDP,
        activer_detection_auto=True,
    )
    assert "Camille Valmont" not in res.texte_pseudonymise
    assert "test@exemple.invalid" not in res.texte_pseudonymise
    assert "Commune Alpha" in res.texte_pseudonymise
    # Même placeholder sur les deux lignes pour préserver les regroupements statistiques
    assert res.texte_pseudonymise.count("[[COL_AGENT_001]]") == 2
    assert "[[EMAIL_001]]" in res.texte_pseudonymise
    assert "COL_AGENT" in res.categories_detectees
    assert "EMAIL" in res.categories_detectees

    # Même valeur présente dans une colonne cochée ET dans une colonne libre -> zéro perte catégorie
    doc_doublon = DocumentExtrait(
        nom_fichier="doublon.csv",
        format_source="csv",
        empreinte_sha256=EMPREINTE,
        texte="| Agent | Note |",
        colonnes_tableur=["Agent", "Note"],
        lignes_tableur=[{"Agent": "Camille Valmont", "Note": "Vu avec Camille Valmont"}],
    )
    res_doublon = pseudonymiser_tableur(doc_doublon, ["Agent"], MDP, activer_detection_auto=True)
    assert "COL_AGENT" in res_doublon.categories_detectees
    assert "NOM_COMPLET" in res_doublon.categories_detectees

    with pytest.raises(ValueError, match="Colonne\\(s\\) inconnue"):
        pseudonymiser_tableur(doc, colonnes_a_masquer=["Inexistante"], mot_de_passe=MDP)

    doc_texte = DocumentExtrait(
        nom_fichier="note.txt",
        format_source="texte",
        empreinte_sha256=EMPREINTE,
        texte="Simple texte",
    )
    with pytest.raises(ValueError, match="données de tableur"):
        pseudonymiser_tableur(doc_texte, colonnes_a_masquer=["Col1"], mot_de_passe=MDP)
