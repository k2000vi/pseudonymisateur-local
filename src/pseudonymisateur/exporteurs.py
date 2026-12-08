"""Exporteurs bureautiques neufs (.xlsx et .docx) purgés de toute métadonnée RGPD.

Générer un fichier OOXML neuf (au lieu de patcher le fichier source) garantit
l'absence d'auteur caché, d'historique des modifications, de commentaires ou de
propriétés documentaires résiduelles susceptibles de contenir des données personnelles.
"""

from __future__ import annotations

import io
import re
from datetime import datetime

import openpyxl
from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

from pseudonymisateur.rendu_apercu import decouper_ligne_tableau_md, est_debut_tableau

_DATE_NEUTRE = datetime(2000, 1, 1, 0, 0, 0)
_CARACTERES_XML_INTERDITS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_PREFIXES_FORMULE_EXCEL = ("=", "+", "-", "@", "\t", "\r")
_NB_MAX_LIGNES_EXPORT_XLSX: int = 50_000
_PATTERN_PLACEHOLDER = re.compile(r"\[\[[A-Z0-9_]+_\d{1,5}\]\]")
_PATTERN_TITRE_MD = re.compile(r"^(#{1,6})\s+(.+)$")
_PATTERN_LISTE_PUCE = re.compile(r"^\s*[-*•]\s+(.+)$")
_PATTERN_LISTE_NUM = re.compile(r"^\s*\d+[.)]\s+(.+)$")
_PATTERN_INLINE_WORD = re.compile(
    r"(`[^`\n]+?`|\*\*\*[^*\n]+?\*\*\*|\*\*[^*\n]+?\*\*|"
    r"(?<!\*)\*[^*\n]+?\*(?!\*)|\[\[[A-Z0-9_]+_\d{1,5}\]\])"
)

_COULEUR_NUIT_RGB = RGBColor(0x0F, 0x05, 0x6B)
_COULEUR_BLEU_RGB = RGBColor(0x14, 0x39, 0x7C)
_COULEUR_TEXTE_RGB = RGBColor(0x1B, 0x24, 0x35)
_COULEUR_GRIS_RGB = RGBColor(0x4F, 0x4F, 0x4F)


def _nettoyer_xml(texte: str) -> str:
    """Supprime les caractères de contrôle incompatibles avec XML 1.0."""
    return _CARACTERES_XML_INTERDITS.sub("", texte)


def _purger_metadonnees_xlsx(classeur: openpyxl.Workbook) -> None:
    """Efface toutes les propriétés documentaires du classeur Excel généré."""
    props = classeur.properties
    props.creator = ""
    props.lastModifiedBy = ""
    props.title = ""
    props.subject = ""
    props.description = ""
    props.keywords = ""
    props.category = ""
    props.company = ""
    props.created = _DATE_NEUTRE
    props.modified = _DATE_NEUTRE


def _purger_metadonnees_docx(document: Document) -> None:
    """Efface toutes les propriétés documentaires du fichier Word généré."""
    props = document.core_properties
    props.author = ""
    props.last_modified_by = ""
    props.title = ""
    props.subject = ""
    props.comments = ""
    props.keywords = ""
    props.category = ""
    props.content_status = ""
    props.identifier = ""
    props.version = ""
    props.created = _DATE_NEUTRE
    props.modified = _DATE_NEUTRE


def _assainir_nom_feuille_excel(nom: str, index: int = 0) -> str:
    """Assainit un nom d'onglet Excel (sans `[]:*?/\\`, sans `'` en bordure, hors `History`)."""
    nettoye = re.sub(r"[\[\]:*?/\\]", "_", _nettoyer_xml(nom)).strip(" '")
    if not nettoye or nettoye.lower() == "history":
        nettoye = "Donnees"
    if index == 0:
        return nettoye[:31].rstrip("'") or "Donnees"
    prefixe = nettoye[:25].rstrip("'") or "Donnees"
    return f"{prefixe}_{index + 1}"


def _ecrire_cellule_excel_sure(cellule: object, valeur_brute: str) -> None:
    """Écrit une valeur texte dans une cellule Excel sans risque d'injection de formule."""
    valeur = _nettoyer_xml(valeur_brute)
    # Force le type chaîne littérale : aucune balise XML <f> n'est jamais écrite.
    cellule.value = valeur  # type: ignore[attr-defined]
    cellule.data_type = "s"  # type: ignore[attr-defined]
    if valeur.lstrip(" ").startswith(_PREFIXES_FORMULE_EXCEL):
        cellule.quotePrefix = True  # type: ignore[attr-defined]


def _extraire_tableaux_markdown(texte_md: str) -> list[tuple[list[str], list[list[str]]]]:
    """Extrait tous les tableaux Markdown présents dans un texte structuré."""
    lignes = texte_md.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    tableaux: list[tuple[list[str], list[list[str]]]] = []
    i = 0
    total = len(lignes)
    while i < total:
        if est_debut_tableau(lignes, i):
            entetes = decouper_ligne_tableau_md(lignes[i])
            i += 2
            corps: list[list[str]] = []
            while i < total and "|" in lignes[i] and lignes[i].strip():
                corps.append(decouper_ligne_tableau_md(lignes[i]))
                i += 1
            tableaux.append((entetes, corps))
        else:
            i += 1
    return tableaux


def generer_xlsx_depuis_markdown(texte_md: str, nom_feuille: str = "Donnees") -> bytes:
    """Génère un classeur Excel `.xlsx` neuf, mis en forme et purgé de métadonnées.

    Args:
        texte_md: Contenu Markdown contenant un ou plusieurs tableaux `| ... |`.
        nom_feuille: Titre de la première feuille (tronqué à 31 car. selon la norme Excel).

    Returns:
        Les octets binaires d'un fichier `.xlsx` valide prêt au téléchargement.
    """
    classeur = openpyxl.Workbook()
    _purger_metadonnees_xlsx(classeur)

    tableaux = _extraire_tableaux_markdown(texte_md)
    if not tableaux:
        lignes_brutes = [
            [ligne]
            for ligne in texte_md.replace("\r\n", "\n").split("\n")
            if ligne.strip()
        ]
        tableaux = [(["Contenu"], lignes_brutes)]

    fill_entete = PatternFill(start_color="EDF8F9", end_color="EDF8F9", fill_type="solid")
    fill_masque = PatternFill(start_color="E9F4FB", end_color="E9F4FB", fill_type="solid")
    font_entete = Font(name="Calibri", size=11, bold=True, color="0F056B")
    font_corps = Font(name="Calibri", size=11, color="1B2435")
    font_masque = Font(name="Calibri", size=11, bold=True, color="123E68")
    bordure_entete = Border(
        bottom=Side(style="medium", color="37B0C6"),
        right=Side(style="thin", color="DCE5F0"),
    )
    bordure_corps = Border(
        bottom=Side(style="thin", color="E4ECF4"),
        right=Side(style="thin", color="E4ECF4"),
    )
    alignement = Alignment(vertical="top", wrap_text=True)

    total_lignes = sum(len(corps) for _, corps in tableaux)
    if total_lignes > _NB_MAX_LIGNES_EXPORT_XLSX:
        raise ValueError(
            f"Le tableau dépasse la limite d'export Excel ({_NB_MAX_LIGNES_EXPORT_XLSX} lignes)."
        )

    for idx_tbl, (entetes, lignes_corps) in enumerate(tableaux):
        titre_onglet = _assainir_nom_feuille_excel(nom_feuille, index=idx_tbl)
        if idx_tbl == 0:
            feuille = classeur.active
            assert feuille is not None
            feuille.title = titre_onglet
        else:
            feuille = classeur.create_sheet(title=titre_onglet)

        feuille.freeze_panes = "A2"
        nb_cols = len(entetes)
        largeurs = [max(len(col) + 4, 12) for col in entetes]

        for col_idx, nom_col in enumerate(entetes, 1):
            cell = feuille.cell(row=1, column=col_idx)
            _ecrire_cellule_excel_sure(cell, nom_col)
            cell.font = font_entete
            cell.fill = fill_entete
            cell.border = bordure_entete
            cell.alignment = alignement

        for row_idx, cellules in enumerate(lignes_corps, 2):
            norm = cellules[:nb_cols] + [""] * max(0, nb_cols - len(cellules))
            for col_idx, val in enumerate(norm, 1):
                cell = feuille.cell(row=row_idx, column=col_idx)
                _ecrire_cellule_excel_sure(cell, val)
                est_masque = bool(_PATTERN_PLACEHOLDER.search(val))
                cell.font = font_masque if est_masque else font_corps
                if est_masque:
                    cell.fill = fill_masque
                cell.border = bordure_corps
                cell.alignment = alignement
                largeurs[col_idx - 1] = min(max(largeurs[col_idx - 1], len(val) + 3), 52)

        for col_idx, largeur in enumerate(largeurs, 1):
            feuille.column_dimensions[get_column_letter(col_idx)].width = largeur

    tampon = io.BytesIO()
    classeur.save(tampon)
    return tampon.getvalue()


def _appliquer_fond_cellule_word(cellule: object, couleur_hex: str) -> None:
    """Applique une couleur d'arrière-plan XML (`w:shd`) sur une cellule de tableau Word."""
    tc_pr = cellule._tc.get_or_add_tcPr()  # type: ignore[attr-defined]
    shading = OxmlElement("w:shd")
    shading.set(qn("w:fill"), couleur_hex)
    tc_pr.append(shading)


def _ajouter_runs_formates(
    paragraphe: object,
    texte: str,
    mode_pseudonymise: bool = False,
    couleur_defaut: RGBColor = _COULEUR_TEXTE_RGB,
    gras_defaut: bool = False,
    italique_defaut: bool = False,
) -> None:
    """Ajoute des segments formatés (**gras**, *italique*, `code`, `[[...]]`) au paragraphe."""
    propre = _nettoyer_xml(texte)

    def _run_base(contenu: str) -> object:
        run = paragraphe.add_run(contenu)  # type: ignore[attr-defined]
        run.font.color.rgb = couleur_defaut
        if gras_defaut:
            run.bold = True
        if italique_defaut:
            run.italic = True
        return run

    pos = 0
    for match in _PATTERN_INLINE_WORD.finditer(propre):
        if match.start() > pos:
            _run_base(propre[pos : match.start()])
        jeton = match.group(0)
        if jeton.startswith("[[") and jeton.endswith("]]"):
            run = _run_base(jeton)
            if mode_pseudonymise:
                run.bold = True  # type: ignore[attr-defined]
                run.font.color.rgb = _COULEUR_BLEU_RGB  # type: ignore[attr-defined]
        elif jeton.startswith("`") and jeton.endswith("`"):
            run = _run_base(jeton[1:-1])
            run.font.name = "Consolas"  # type: ignore[attr-defined]
            run.font.size = Pt(9.5)  # type: ignore[attr-defined]
            run.font.color.rgb = _COULEUR_NUIT_RGB  # type: ignore[attr-defined]
        elif jeton.startswith("***") and jeton.endswith("***"):
            run = _run_base(jeton[3:-3])
            run.bold = True  # type: ignore[attr-defined]
            run.italic = True  # type: ignore[attr-defined]
        elif jeton.startswith("**") and jeton.endswith("**"):
            run = _run_base(jeton[2:-2])
            run.bold = True  # type: ignore[attr-defined]
        elif jeton.startswith("*") and jeton.endswith("*"):
            run = _run_base(jeton[1:-1])
            run.italic = True  # type: ignore[attr-defined]
        pos = match.end()

    if pos < len(propre):
        _run_base(propre[pos:])


def _ajouter_tableau_word(
    document: Document,
    entetes: list[str],
    lignes_corps: list[list[str]],
    mode_pseudonymise: bool,
) -> None:
    """Insère un tableau Word structuré et mis en forme."""
    nb_cols = max(len(entetes), 1)
    tableau = document.add_table(rows=1, cols=nb_cols)
    tableau.style = "Table Grid"

    for col_idx, nom_col in enumerate(entetes):
        cell = tableau.rows[0].cells[col_idx]
        _appliquer_fond_cellule_word(cell, "EDF8F9")
        _ajouter_runs_formates(
            cell.paragraphs[0],
            nom_col,
            mode_pseudonymise=mode_pseudonymise,
            couleur_defaut=_COULEUR_NUIT_RGB,
            gras_defaut=True,
        )

    for cellules in lignes_corps:
        norm = cellules[:nb_cols] + [""] * max(0, nb_cols - len(cellules))
        ligne_word = tableau.add_row()
        for col_idx, val in enumerate(norm):
            cell = ligne_word.cells[col_idx]
            if mode_pseudonymise and _PATTERN_PLACEHOLDER.search(val):
                _appliquer_fond_cellule_word(cell, "E9F4FB")
            _ajouter_runs_formates(cell.paragraphs[0], val, mode_pseudonymise=mode_pseudonymise)


def generer_docx_depuis_markdown(
    texte_md: str,
    mode_pseudonymise: bool = False,
) -> bytes:
    """Génère un document Word `.docx` neuf, mis en forme et purgé de métadonnées.

    Args:
        texte_md: Contenu texte ou Markdown (pseudonymisé ou restauré).
        mode_pseudonymise: Si vrai, met visuellement en évidence les repères `[[...]]`.

    Returns:
        Les octets binaires d'un fichier `.docx` valide prêt au téléchargement.
    """
    document = Document()
    _purger_metadonnees_docx(document)

    style_normal = document.styles["Normal"]
    style_normal.font.name = "Calibri"
    style_normal.font.size = Pt(11)
    style_normal.font.color.rgb = _COULEUR_TEXTE_RGB

    lignes = texte_md.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    i = 0
    total = len(lignes)

    while i < total:
        ligne = lignes[i]
        stripped = ligne.strip()
        if not stripped:
            i += 1
            continue

        if est_debut_tableau(lignes, i):
            entetes = decouper_ligne_tableau_md(lignes[i])
            i += 2
            lignes_corps: list[list[str]] = []
            while i < total and "|" in lignes[i] and lignes[i].strip():
                lignes_corps.append(decouper_ligne_tableau_md(lignes[i]))
                i += 1
            _ajouter_tableau_word(document, entetes, lignes_corps, mode_pseudonymise)
            document.add_paragraph("")
            continue

        if stripped in {"---", "***", "___"}:
            i += 1
            continue

        match_titre = _PATTERN_TITRE_MD.match(stripped)
        if match_titre:
            niveau = min(len(match_titre.group(1)), 4)
            titre = document.add_heading(level=niveau)
            _ajouter_runs_formates(
                titre,
                match_titre.group(2).strip(),
                mode_pseudonymise=mode_pseudonymise,
                couleur_defaut=_COULEUR_NUIT_RGB,
                gras_defaut=True,
            )
            i += 1
            continue

        if stripped.startswith(">"):
            cit_lignes: list[str] = []
            while i < total and lignes[i].strip().startswith(">"):
                cit_lignes.append(lignes[i].strip().lstrip(">").strip())
                i += 1
            para_cit = document.add_paragraph()
            para_cit.paragraph_format.left_indent = Pt(18)
            _ajouter_runs_formates(
                para_cit,
                " ".join(cit_lignes),
                mode_pseudonymise=mode_pseudonymise,
                couleur_defaut=_COULEUR_GRIS_RGB,
                italique_defaut=True,
            )
            continue

        match_puce = _PATTERN_LISTE_PUCE.match(ligne)
        if match_puce:
            para = document.add_paragraph(style="List Bullet")
            _ajouter_runs_formates(
                para,
                match_puce.group(1).strip(),
                mode_pseudonymise=mode_pseudonymise,
            )
            i += 1
            continue

        match_num = _PATTERN_LISTE_NUM.match(ligne)
        if match_num:
            para = document.add_paragraph(style="List Number")
            _ajouter_runs_formates(
                para,
                match_num.group(1).strip(),
                mode_pseudonymise=mode_pseudonymise,
            )
            i += 1
            continue

        lignes_para: list[str] = []
        while i < total:
            cour = lignes[i]
            cour_s = cour.strip()
            if (
                not cour_s
                or est_debut_tableau(lignes, i)
                or cour_s in {"---", "***", "___"}
                or _PATTERN_TITRE_MD.match(cour_s)
                or cour_s.startswith(">")
                or _PATTERN_LISTE_PUCE.match(cour)
                or _PATTERN_LISTE_NUM.match(cour)
            ):
                break
            lignes_para.append(cour)
            i += 1
        para = document.add_paragraph()
        for idx_l, l_texte in enumerate(lignes_para):
            if idx_l > 0:
                para.add_run().add_break()
            _ajouter_runs_formates(para, l_texte, mode_pseudonymise=mode_pseudonymise)

    tampon = io.BytesIO()
    document.save(tampon)
    return tampon.getvalue()
