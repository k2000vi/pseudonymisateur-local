"""Tests unitaires des exporteurs bureautiques neufs (.xlsx et .docx).

Vérifie la structure générée, la purge totale des métadonnées RGPD et la
protection OWASP anti-Formula Injection dans les fichiers Excel.
"""

from __future__ import annotations

import io
import zipfile

import openpyxl
from docx import Document

from pseudonymisateur.exporteurs import (
    generer_docx_depuis_markdown,
    generer_xlsx_depuis_markdown,
)


def test_generer_xlsx_structure_metadonnees_purgees_et_anti_formule() -> None:
    """Vérifie contenu, purge des métadonnées et absence de balise <f> Excel."""
    md = (
        "| Agent | Téléphone | Formule | Note |\n"
        "| --- | --- | --- | --- |\n"
        "| [[COL_AGENT_001]] | +33 6 00 00 00 00 | =SUM(A1:A2) | A \\| B\x00 |\n"
        "| [[COL_AGENT_002]] | @mention | -150 | Normal |\n"
    )
    donnees = generer_xlsx_depuis_markdown(md, nom_feuille="Suivi:Agents/2026")
    assert donnees.startswith(b"PK\x03\x04")

    # 1. Relecture avec openpyxl
    wb = openpyxl.load_workbook(io.BytesIO(donnees), data_only=False)
    assert wb.properties.creator in {"", None}
    assert wb.properties.lastModifiedBy in {"", None}
    assert wb.properties.title in {"", None}

    ws = wb.active
    assert ws is not None
    assert ws.title == "Suivi_Agents_2026"
    assert ws.freeze_panes == "A2"
    assert ws["A1"].value == "Agent"
    assert ws["A2"].value == "[[COL_AGENT_001]]"
    assert ws["B2"].value == "+33 6 00 00 00 00"
    assert ws["C2"].value == "=SUM(A1:A2)"
    assert ws["C2"].data_type == "s"
    assert ws["C2"].quotePrefix is True
    assert ws["B3"].quotePrefix is True
    assert ws["C3"].quotePrefix is True
    assert ws["D2"].value == "A | B"

    # 2. Preuve XML brute : aucune formule <f> ni auteur "openpyxl" dans le ZIP
    with zipfile.ZipFile(io.BytesIO(donnees)) as archive:
        sheet_xml = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
        assert "<f>" not in sheet_xml and "<f " not in sheet_xml
        core_xml = archive.read("docProps/core.xml").decode("utf-8")
        assert "openpyxl" not in core_xml.lower()


def test_generer_xlsx_multi_tableaux_cree_plusieurs_feuilles() -> None:
    """Vérifie la gestion de plusieurs tableaux Markdown dans un classeur Excel."""
    md = (
        "| Col1 |\n| --- |\n| Val1 |\n\n"
        "| Col2 |\n| --- |\n| Val2 |\n"
    )
    donnees = generer_xlsx_depuis_markdown(md, nom_feuille="Multi")
    wb = openpyxl.load_workbook(io.BytesIO(donnees))
    assert len(wb.sheetnames) == 2
    assert wb[wb.sheetnames[0]]["A2"].value == "Val1"
    assert wb[wb.sheetnames[1]]["A2"].value == "Val2"


def test_generer_xlsx_assainit_noms_feuilles_reserves_et_espaces_formules() -> None:
    """Vérifie le rejet des apostrophes en bordure, du nom réservé History et `  =1+1`."""
    md = "| Col |\n| --- |\n|   =1+1 |\n"
    wb_hist = openpyxl.load_workbook(
        io.BytesIO(generer_xlsx_depuis_markdown(md, nom_feuille="History"))
    )
    assert wb_hist.active is not None
    assert wb_hist.active.title == "Donnees"

    wb_quote = openpyxl.load_workbook(
        io.BytesIO(generer_xlsx_depuis_markdown(md, nom_feuille="'Rapport'"))
    )
    assert wb_quote.active is not None
    assert wb_quote.active.title == "Rapport"
    assert wb_quote.active["A2"].data_type == "s"
    assert wb_quote.active["A2"].quotePrefix is True


def test_generer_docx_structure_complete_et_metadonnees_purgees() -> None:
    """Vérifie titres, gras/italique/code, listes, tableaux Word et purge RGPD."""
    md = (
        "# **Rapport** interne\n\n"
        "Bonjour **[[NOM_COMPLET_001]]**, voici *l'analyse*, ***urgent*** et `REF-2026`\x00 :\n\n"
        "- Élément A\n"
        "1. Étape une\n\n"
        "> **Citation** utile\n\n"
        "| **Poste** | Montant |\n"
        "| --- | --- |\n"
        "| Travaux | [[MONTANT_001]] |\n"
    )
    donnees = generer_docx_depuis_markdown(md, mode_pseudonymise=True)
    assert donnees.startswith(b"PK\x03\x04")

    doc = Document(io.BytesIO(donnees))
    props = doc.core_properties
    assert props.author == ""
    assert props.last_modified_by == ""
    assert props.comments == ""
    assert props.title == ""

    textes = [p.text for p in doc.paragraphs if p.text.strip()]
    assert "Rapport interne" in textes
    assert any("[[NOM_COMPLET_001]]" in t and "urgent" in t and "REF-2026" in t for t in textes)
    assert "Élément A" in textes
    assert "Étape une" in textes
    assert "Citation utile" in textes
    # Aucune syntaxe Markdown brute (** ou *) ne doit subsister dans le document Word.
    assert all("*" not in t for t in textes)

    assert len(doc.tables) == 1
    tbl = doc.tables[0]
    assert tbl.rows[0].cells[0].text == "Poste"
    assert tbl.rows[0].cells[1].text == "Montant"
    assert tbl.rows[1].cells[0].text == "Travaux"
    assert tbl.rows[1].cells[1].text == "[[MONTANT_001]]"

    # Preuve XML : aucune trace de "python-docx" dans docProps/core.xml
    with zipfile.ZipFile(io.BytesIO(donnees)) as archive:
        core_xml = archive.read("docProps/core.xml").decode("utf-8")
        assert "python-docx" not in core_xml.lower()
