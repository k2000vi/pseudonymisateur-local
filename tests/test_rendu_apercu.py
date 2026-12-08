"""Tests unitaires du moteur d'aperçu visuel HTML (Word / Excel, sécurité XSS)."""

from __future__ import annotations

from pseudonymisateur.detecteur import detecter_entites
from pseudonymisateur.rendu_apercu import (
    formater_libelle_pastille,
    rendre_apercu_pseudonymise_html,
    rendre_apercu_restaure_html,
    rendre_apercu_source_surligne_html,
)


def test_formater_libelle_pastille_humain_et_colonnes() -> None:
    """Vérifie la traduction des types techniques en libellés lisibles."""
    assert formater_libelle_pastille("NOM_COMPLET", 1) == ("Personne 1", "cat-personne")
    assert formater_libelle_pastille("EMAIL", 2) == ("Email 2", "cat-contact")
    assert formater_libelle_pastille("COL_AGENT", 3) == ("Agent 3", "cat-colonne")
    assert formater_libelle_pastille("TERME_MANUEL") == ("Terme masqué", "cat-manuel")


def test_apercu_pseudonymise_tableur_rend_table_excel_sans_pipes_bruts() -> None:
    """Vérifie qu'un tableur Markdown devient un vrai tableau HTML avec pastilles."""
    md_tableur = (
        "| Agent | Email | Note |\n"
        "| --- | --- | --- |\n"
        "| [[COL_AGENT_001]] | [[EMAIL_001]] | Valeur \\| normale |\n"
    )
    sortie = rendre_apercu_pseudonymise_html(md_tableur, est_tableur=True)

    assert '<table class="table-apercu table-excel">' in sortie
    assert "<th>Agent</th>" in sortie
    assert "Agent 1" in sortie
    assert "Email 1" in sortie
    assert "Valeur | normale" in sortie
    assert "| --- |" not in sortie
    assert "style=" not in sortie


def test_apercu_pseudonymise_tableur_tronque_proprement_les_gros_tableaux() -> None:
    """Vérifie la troncature visuelle au-delà de la limite sans erreur."""
    lignes = ["| Col |", "| --- |"] + [f"| Ligne {i} |" for i in range(1, 25)]
    sortie = rendre_apercu_pseudonymise_html(
        "\n".join(lignes),
        est_tableur=True,
        max_lignes_tableur=5,
    )
    assert "Ligne 5" in sortie
    assert "Ligne 6" not in sortie
    assert "5 premières lignes sur 24" in sortie


def test_apercu_restaure_convertit_markdown_ia_et_bloque_xss() -> None:
    """Vérifie la mise en forme riche (titres, gras, listes, tableaux) et l'échappement XSS."""
    reponse_ia = (
        "## Synthèse <script>alert(1)</script>\n\n"
        "##### Détail complémentaire\n\n"
        "Voici **le bilan** pour *Camille Valmont* avec `code_interne` :\n\n"
        "- Point 1\n"
        "- Point 2\n\n"
        "| Service | Budget |\n"
        "| --- | --- |\n"
        "| Pôle Data | 1500 € |\n"
    )
    sortie = rendre_apercu_restaure_html(reponse_ia)

    assert "<script>" not in sortie
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in sortie
    assert "<h3>Synthèse &lt;script&gt;alert(1)&lt;/script&gt;</h3>" in sortie
    assert "<h6>Détail complémentaire</h6>" in sortie
    assert "<strong>le bilan</strong>" in sortie
    assert "<em>Camille Valmont</em>" in sortie
    assert "<code>code_interne</code>" in sortie
    assert "<ul><li>Point 1</li><li>Point 2</li></ul>" in sortie
    assert "<th>Service</th>" in sortie
    assert "<td>1500 €</td>" in sortie
    assert "style=" not in sortie


def test_apercu_source_surligne_entites_et_neutralise_xss_et_jetons() -> None:
    """Vérifie le surlignage contextuel en Étape 2, y compris avec caractères piégés."""
    texte = (
        "Courrier de Mme Camille Valmont (camille.valmont@exemple.invalid) "
        "contenant <img src=x onerror=alert(1)> et \x01ENT0\x02."
    )
    entites = detecter_entites(texte)
    sortie = rendre_apercu_source_surligne_html(texte, entites)

    assert "<img" not in sortie
    assert "&lt;img src=x onerror=alert(1)&gt;" in sortie
    assert "surligne-entite cat-personne" in sortie
    assert "surligne-entite cat-contact" in sortie
    assert "camille.valmont@exemple.invalid" in sortie
    assert "style=" not in sortie
