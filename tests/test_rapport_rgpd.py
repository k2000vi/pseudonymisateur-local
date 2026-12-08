"""Tests unitaires du générateur de fiche de traçabilité RGPD."""

from __future__ import annotations

from pseudonymisateur.pseudonymiseur import pseudonymiser_texte
from pseudonymisateur.rapport_rgpd import (
    construire_rapport_rgpd,
    generer_rapport_html,
    generer_rapport_markdown,
)

EMPREINTE = "e" * 64
MDP = "MotDePasse!Rgpd2026"


def test_rapport_rgpd_contient_mentions_et_aucune_donnee_originale() -> None:
    """Vérifie la complétude réglementaire et l'absence absolue de valeurs personnelles."""
    texte_sensible = (
        "Dossier de Mme Camille Valmont (camille.valmont@exemple.invalid, "
        "06 00 00 00 00, budget 2500 €)."
    )
    resultat = pseudonymiser_texte(texte_sensible, MDP, EMPREINTE, "dossier_test.pdf")
    rapport = construire_rapport_rgpd(
        resultat=resultat,
        responsable_traitement="Service Data",
        finalite="Synthèse documentaire avant rédaction",
    )

    md = generer_rapport_markdown(rapport)
    page_html = generer_rapport_html(rapport)

    for sortie in (md, page_html):
        assert rapport.reference in sortie
        assert "Service Data" in sortie
        assert "Synthèse documentaire avant rédaction" in sortie
        assert EMPREINTE in sortie
        assert "Art. 4(5) RGPD" in sortie
        assert "Art. 25 RGPD" in sortie
        assert "Art. 32 RGPD" in sortie
        assert "quasi-identifiants" in sortie
        # Aucune donnée personnelle originale ne doit figurer dans le rapport.
        assert "Camille Valmont" not in sortie
        assert "camille.valmont@exemple.invalid" not in sortie
        assert "06 00 00 00 00" not in sortie
        assert "2500 €" not in sortie


def test_rapport_rgpd_html_echappe_contre_xss_et_sans_cdn() -> None:
    """Vérifie la protection XSS et l'absence d'appel CDN externe dans le HTML généré."""
    resultat = pseudonymiser_texte("Texte neutre sans entité.", MDP, EMPREINTE, "neutre.txt")
    rapport = construire_rapport_rgpd(
        resultat=resultat,
        responsable_traitement='<script>alert("xss")</script>',
        finalite='Test <b>gras</b> & "guillemets"',
    )
    page_html = generer_rapport_html(rapport)

    assert "<script>" not in page_html
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in page_html
    assert "http://" not in page_html
    assert "https://" not in page_html
    assert "Aucune catégorie sensible détectée" in page_html
