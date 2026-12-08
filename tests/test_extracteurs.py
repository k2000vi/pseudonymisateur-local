"""Tests unitaires des extracteurs multi-formats (PDF, DOCX, ODT, XLSX, ODS, CSV, texte).

Tous les documents sont générés synthétiquement en mémoire/tmp_path sans donnée réelle.
"""

from __future__ import annotations

import csv
import zipfile
from pathlib import Path

import docx
import openpyxl
import pytest
from odf.opendocument import OpenDocumentSpreadsheet, OpenDocumentText
from odf.table import Table as OdfTable
from odf.table import TableCell as OdfTableCell
from odf.table import TableRow as OdfTableRow
from odf.text import H as OdfH
from odf.text import P as OdfP

from pseudonymisateur.extracteurs import (
    construire_document_depuis_texte,
    extraire_document,
)
from pseudonymisateur.extracteurs.tableur import normaliser_entetes


def _generer_pdf_minimal(texte: str | None) -> bytes:
    """Génère un PDF 1.4 minimal valide contenant optionnellement un flux texte."""
    flux = (
        f"BT /F1 12 Tf 50 750 Td ({texte}) Tj ET".encode("latin-1")
        if texte is not None
        else b""
    )
    objets = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>\nendobj\n"
        ),
        b"4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"5 0 obj\n<< /Length {len(flux)} >>\nstream\n".encode("ascii")
            + flux
            + b"\nendstream\nendobj\n"
        ),
    ]

    sortie = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objets:
        offsets.append(len(sortie))
        sortie.extend(obj)

    pos_xref = len(sortie)
    sortie.extend(f"xref\n0 {len(objets) + 1}\n".encode("ascii"))
    sortie.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        sortie.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    sortie.extend(
        f"trailer\n<< /Size {len(objets) + 1} /Root 1 0 R >>\n"
        f"startxref\n{pos_xref}\n%%EOF\n".encode("ascii")
    )
    return bytes(sortie)


def test_extraire_pdf_texte_scan_et_corrompu(tmp_path: Path) -> None:
    """Vérifie PDF texte sans bruit HTML, détection PDF scanné et rejet PDF tronqué."""
    chemin_pdf_texte = tmp_path / "courrier.pdf"
    contenu_long = (
        "Courrier interne de test synthetique pour Mme Camille Exemple "
        "concernant le dossier DELIB-2026-042 de la commune test."
    )
    chemin_pdf_texte.write_bytes(_generer_pdf_minimal(contenu_long))

    doc = extraire_document(chemin_pdf_texte)
    assert doc.format_source == "pdf"
    assert not doc.est_scan
    assert "Camille Exemple" in doc.texte
    assert "DELIB-2026-042" in doc.texte
    assert "<!--" not in doc.texte
    assert len(doc.empreinte_sha256) == 64

    chemin_pdf_scan = tmp_path / "scan.pdf"
    chemin_pdf_scan.write_bytes(_generer_pdf_minimal(None))

    doc_scan = extraire_document(chemin_pdf_scan)
    assert doc_scan.format_source == "pdf_scan"
    assert doc_scan.est_scan
    assert doc_scan.texte == ""

    chemin_pdf_tronque = tmp_path / "tronque.pdf"
    chemin_pdf_tronque.write_bytes(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog")
    with pytest.raises(ValueError, match="Impossible de lire le fichier PDF"):
        extraire_document(chemin_pdf_tronque)


def test_extraire_pdf_protege_par_mot_de_passe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie le message explicite quand pdfplumber remonte un PDFPasswordIncorrect encapsulé."""
    import pdfplumber
    from pdfminer.pdfdocument import PDFPasswordIncorrect
    from pdfplumber.utils.exceptions import PdfminerException

    chemin_pdf = tmp_path / "protege.pdf"
    chemin_pdf.write_bytes(_generer_pdf_minimal("Texte factice"))

    def _simuler_pdf_protege(*_args: object, **_kwargs: object) -> object:
        raise PdfminerException(PDFPasswordIncorrect())

    monkeypatch.setattr(pdfplumber, "open", _simuler_pdf_protege)
    with pytest.raises(ValueError, match="protégé par un mot de passe"):
        extraire_document(chemin_pdf)


def test_extraire_docx_preserve_ordre_et_entetes_pieds(tmp_path: Path) -> None:
    """Vérifie l'extraction .docx (en-tête, corps ordonné, tableau Markdown, pied de page)."""
    chemin_docx = tmp_path / "note.docx"
    document = docx.Document()
    document.sections[0].header.paragraphs[0].text = "En-tête contact : 05 53 00 00 00"
    document.sections[0].footer.paragraphs[0].text = "Pied de page : ref DELIB-2026-009"
    document.add_paragraph("Introduction pour Camille Exemple.")
    tableau = document.add_table(rows=2, cols=2)
    tableau.cell(0, 0).text = "Agent"
    tableau.cell(0, 1).text = "Email"
    tableau.cell(1, 0).text = "Camille Exemple"
    tableau.cell(1, 1).text = "test@exemple.invalid"
    document.add_paragraph("Conclusion du rapport.")
    document.save(chemin_docx)

    doc = extraire_document(chemin_docx)
    assert doc.format_source == "docx"
    pos_entete = doc.texte.index("05 53 00 00 00")
    pos_intro = doc.texte.index("Introduction")
    pos_table = doc.texte.index("| Agent | Email |")
    pos_fin = doc.texte.index("Conclusion")
    pos_pied = doc.texte.index("DELIB-2026-009")
    assert pos_entete < pos_intro < pos_table < pos_fin < pos_pied
    assert "test@exemple.invalid" in doc.texte


def test_normaliser_entetes_sans_collision() -> None:
    """Vérifie qu'aucune collision de clés n'est possible sur des en-têtes piégeux."""
    assert normaliser_entetes(["Nom", "Nom_2", "Nom"]) == ["Nom", "Nom_2", "Nom_3"]
    assert normaliser_entetes(["Colonne_2", ""]) == ["Colonne_2", "Colonne_2_2"]
    assert normaliser_entetes(["A", "A", "A"]) == ["A", "A_2", "A_3"]


def test_extraire_xlsx_mono_et_multi_feuilles(tmp_path: Path) -> None:
    """Vérifie l'extraction d'un classeur Excel mono-onglet et multi-onglets."""
    chemin_mono = tmp_path / "suivi.xlsx"
    wb = openpyxl.Workbook()
    ws = wb.active
    assert ws is not None
    ws.title = "Agents"
    ws.append(["Nom", "Nom_2", "Nom", ""])
    ws.append(["Camille Exemple", "Service Test", "Autre", "75001"])
    wb.save(chemin_mono)

    doc_mono = extraire_document(chemin_mono)
    assert doc_mono.format_source == "xlsx"
    assert doc_mono.colonnes_tableur == ["Nom", "Nom_2", "Nom_3", "Colonne_4"]
    assert doc_mono.lignes_tableur == [
        {
            "Nom": "Camille Exemple",
            "Nom_2": "Service Test",
            "Nom_3": "Autre",
            "Colonne_4": "75001",
        }
    ]
    assert "| Nom | Nom_2 | Nom_3 | Colonne_4 |" in doc_mono.texte

    # Classeur multi-onglets
    chemin_multi = tmp_path / "multi.xlsx"
    wb2 = openpyxl.Workbook()
    ws1 = wb2.active
    assert ws1 is not None
    ws1.title = "Budget"
    ws1.append(["Commune", "Montant"])
    ws1.append(["Commune A", "1500 €"])
    ws2 = wb2.create_sheet("Contacts")
    ws2.append(["Commune", "Email"])
    ws2.append(["Commune A", "mairie@exemple.invalid"])
    wb2.save(chemin_multi)

    doc_multi = extraire_document(chemin_multi)
    assert doc_multi.colonnes_tableur == ["Feuille", "Commune", "Montant", "Email"]
    assert doc_multi.lignes_tableur is not None
    assert len(doc_multi.lignes_tableur) == 2
    assert "## Budget" in doc_multi.texte
    assert "## Contacts" in doc_multi.texte


def test_extraire_csv_utf8_cp1252_et_limites(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie l'extraction CSV (UTF-8, CP1252) et la gestion propre de csv.Error."""
    chemin_utf8 = tmp_path / "liste.csv"
    chemin_utf8.write_bytes(
        "Nom;Email;Montant\nCamille Exemple;test@exemple.invalid;1200 €\n".encode("utf-8-sig")
    )
    doc = extraire_document(chemin_utf8)
    assert doc.format_source == "csv"
    assert doc.colonnes_tableur == ["Nom", "Email", "Montant"]
    assert doc.lignes_tableur == [
        {"Nom": "Camille Exemple", "Email": "test@exemple.invalid", "Montant": "1200 €"}
    ]

    chemin_cp1252 = tmp_path / "accents.csv"
    chemin_cp1252.write_bytes("Élu,Commune\nMaire Test,Bélisle\n".encode("cp1252"))
    doc_cp = extraire_document(chemin_cp1252)
    assert doc_cp.colonnes_tableur == ["Élu", "Commune"]
    assert doc_cp.lignes_tableur == [{"Élu": "Maire Test", "Commune": "Bélisle"}]

    # Champ dépassant csv.field_size_limit -> converti en ValueError explicite
    ancien_seuil = csv.field_size_limit()
    try:
        csv.field_size_limit(32)
        chemin_champ_long = tmp_path / "champ_long.csv"
        chemin_champ_long.write_text("Col1;Col2\n" + ("x" * 100) + ";ok\n", encoding="utf-8")
        with pytest.raises(ValueError, match="CSV malformé"):
            extraire_document(chemin_champ_long)
    finally:
        csv.field_size_limit(ancien_seuil)


def test_extraire_odt_ods_et_blocage_xxe(tmp_path: Path) -> None:
    """Vérifie .odt, .ods (répétitions vides) et le rejet d'un .odt malveillant XXE/DTD."""
    chemin_odt = tmp_path / "delib.odt"
    odt = OpenDocumentText()
    odt.text.addElement(OdfH(outlinelevel=1, text="Délibération synthétique"))
    odt.text.addElement(OdfP(text="Rapport présenté par Camille Exemple."))
    tab_odt = OdfTable(name="Synthese")
    for ligne_vals in [["Poste", "Montant"], ["Voirie", "45 k€"]]:
        row = OdfTableRow()
        for val in ligne_vals:
            cell = OdfTableCell()
            cell.addElement(OdfP(text=val))
            row.addElement(cell)
        tab_odt.addElement(row)
    odt.text.addElement(tab_odt)
    odt.save(str(chemin_odt))

    doc_odt = extraire_document(chemin_odt)
    assert doc_odt.format_source == "odt"
    assert "Délibération synthétique" in doc_odt.texte
    assert "| Poste | Montant |" in doc_odt.texte
    assert "45 k€" in doc_odt.texte

    # ODT avec entité XML DTD (XXE) -> bloqué par defusedxml et converti en ValueError explicite
    chemin_xxe = tmp_path / "xxe.odt"
    manifest = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<manifest:manifest xmlns:manifest="urn:oasis:names:tc:opendocument:xmlns:manifest:1.0">'
        b'<manifest:file-entry manifest:full-path="/" '
        b'manifest:media-type="application/vnd.oasis.opendocument.text"/>'
        b'<manifest:file-entry manifest:full-path="content.xml" manifest:media-type="text/xml"/>'
        b"</manifest:manifest>"
    )
    xml_xxe = (
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<!DOCTYPE foo [ <!ENTITY lol "EXPLOSION"> ]>'
        b'<office:document-content '
        b'xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" '
        b'xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">'
        b"<office:body><office:text><text:p>&lol;</text:p></office:text></office:body>"
        b"</office:document-content>"
    )
    with zipfile.ZipFile(chemin_xxe, "w") as archive:
        archive.writestr("mimetype", b"application/vnd.oasis.opendocument.text")
        archive.writestr("META-INF/manifest.xml", manifest)
        archive.writestr("content.xml", xml_xxe)

    with pytest.raises(ValueError, match="Impossible de lire le document LibreOffice Writer"):
        extraire_document(chemin_xxe)

    # Classeur ODS avec 1024 cellules vides répétées + 100 000 lignes vides
    chemin_ods = tmp_path / "suivi.ods"
    ods = OpenDocumentSpreadsheet()
    feuille = OdfTable(name="Suivi")
    for ligne_vals in [["Nom", "Telephone"], ["Camille Exemple", "06 00 00 00 00"]]:
        row = OdfTableRow()
        for val in ligne_vals:
            cell = OdfTableCell()
            cell.addElement(OdfP(text=val))
            row.addElement(cell)
        row.addElement(OdfTableCell(numbercolumnsrepeated="1024"))
        feuille.addElement(row)
    ligne_vide_geante = OdfTableRow(numberrowsrepeated="100000")
    ligne_vide_geante.addElement(OdfTableCell(numbercolumnsrepeated="1024"))
    feuille.addElement(ligne_vide_geante)
    ods.spreadsheet.addElement(feuille)
    ods.save(str(chemin_ods))

    doc_ods = extraire_document(chemin_ods)
    assert doc_ods.format_source == "ods"
    assert doc_ods.colonnes_tableur == ["Nom", "Telephone"]
    assert doc_ods.lignes_tableur == [
        {"Nom": "Camille Exemple", "Telephone": "06 00 00 00 00"}
    ]


def test_construire_document_depuis_texte_et_erreurs_routeur(tmp_path: Path) -> None:
    """Vérifie le mode texte collé et les rejets de sécurité du routeur."""
    doc = construire_document_depuis_texte("Bonjour,\r\n\r\n\r\nTest email.\r\n")
    assert doc.format_source == "texte"
    assert doc.texte == "Bonjour,\n\nTest email."
    assert len(doc.empreinte_sha256) == 64

    with pytest.raises(ValueError, match="ne peut pas être vide"):
        construire_document_depuis_texte("   \n  ")

    with pytest.raises(ValueError, match="introuvable"):
        extraire_document(tmp_path / "inexistant.pdf")

    faux_pdf = tmp_path / "usurpe.pdf"
    faux_pdf.write_bytes(b"pas un pdf")
    with pytest.raises(ValueError, match="%PDF-"):
        extraire_document(faux_pdf)
