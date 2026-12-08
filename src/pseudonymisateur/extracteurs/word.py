"""Extraction de texte, en-têtes/pieds de page et tableaux depuis Word (.docx)."""

from __future__ import annotations

import logging
from pathlib import Path
from zipfile import BadZipFile

from docx import Document
from docx.opc.exceptions import PackageNotFoundError
from docx.oxml.table import CT_Tbl
from docx.oxml.text.paragraph import CT_P
from docx.table import Table
from docx.text.paragraph import Paragraph
from lxml.etree import XMLSyntaxError

from pseudonymisateur.modeles import DocumentExtrait
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_octets,
)

logger = logging.getLogger(__name__)


def _tableau_docx_vers_markdown(tableau: Table) -> str:
    """Convertit un tableau Word en tableau Markdown lisible."""
    lignes_md: list[str] = []
    for index, ligne in enumerate(tableau.rows):
        cellules = [
            " ".join(cellule.text.split()).replace("|", "\\|")
            for cellule in ligne.cells
        ]
        lignes_md.append("| " + " | ".join(cellules) + " |")
        if index == 0:
            lignes_md.append("| " + " | ".join(["---"] * len(cellules)) + " |")
    return "\n".join(lignes_md)


def _extraire_blocs_conteneur(conteneur: object) -> list[str]:
    """Extrait les paragraphes et tableaux non vides d'un en-tête ou pied de page."""
    blocs: list[str] = []
    for paragraphe in getattr(conteneur, "paragraphs", []):
        texte = paragraphe.text.strip()
        if texte:
            blocs.append(texte)
    for tableau in getattr(conteneur, "tables", []):
        tableau_md = _tableau_docx_vers_markdown(tableau)
        if tableau_md:
            blocs.append(tableau_md)
    return blocs


def _extraire_entetes_et_pieds(document: Document) -> tuple[list[str], list[str]]:
    """Extrait en-têtes et pieds de page uniques de toutes les sections du document."""
    entetes: list[str] = []
    pieds: list[str] = []
    vus_entetes: set[str] = set()
    vus_pieds: set[str] = set()

    for section in document.sections:
        for bloc in _extraire_blocs_conteneur(section.header):
            if bloc not in vus_entetes:
                vus_entetes.add(bloc)
                entetes.append(bloc)
        for bloc in _extraire_blocs_conteneur(section.footer):
            if bloc not in vus_pieds:
                vus_pieds.add(bloc)
                pieds.append(bloc)

    return entetes, pieds


def extraire_docx(
    chemin_docx: Path,
    nom_fichier: str,
    empreinte_sha256: str | None = None,
) -> DocumentExtrait:
    """Extrait en-têtes, paragraphes, tableaux et pieds de page d'un fichier `.docx`.

    Args:
        chemin_docx: Chemin local temporaire du fichier `.docx`.
        nom_fichier: Nom d'origine du fichier.
        empreinte_sha256: Empreinte précalculée pour éviter une double lecture disque.

    Returns:
        Un `DocumentExtrait` avec `format_source="docx"`.

    Raises:
        ValueError: Si le fichier `.docx` est illisible ou corrompu.
    """
    nom_sain = assainir_nom_fichier(nom_fichier)
    empreinte = (
        empreinte_sha256
        if empreinte_sha256 is not None
        else calculer_empreinte_sha256_octets(chemin_docx.read_bytes())
    )

    try:
        document = Document(str(chemin_docx))
    except (PackageNotFoundError, BadZipFile, XMLSyntaxError, KeyError, OSError, ValueError) as err:
        raise ValueError(f"Impossible de lire le document Word ({nom_sain}) : {err}") from err

    entetes, pieds = _extraire_entetes_et_pieds(document)
    corps: list[str] = []
    for enfant in document.element.body.iterchildren():
        if isinstance(enfant, CT_P):
            texte = Paragraph(enfant, document).text.strip()
            if texte:
                corps.append(texte)
        elif isinstance(enfant, CT_Tbl):
            tableau_md = _tableau_docx_vers_markdown(Table(enfant, document))
            if tableau_md:
                corps.append(tableau_md)

    blocs = [*entetes, *corps, *pieds]
    logger.info("Extraction DOCX terminée : %d bloc(s) extraits.", len(blocs))
    return DocumentExtrait(
        nom_fichier=nom_sain,
        format_source="docx",
        empreinte_sha256=empreinte,
        texte="\n\n".join(blocs).strip(),
    )
