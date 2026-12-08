"""Extracteurs pour les documents LibreOffice Writer (.odt) et Calc (.ods)."""

from __future__ import annotations

import logging
from pathlib import Path
from xml.sax import SAXException
from zipfile import BadZipFile

from defusedxml.common import DefusedXmlException
from odf.namespaces import TABLENS, TEXTNS
from odf.opendocument import load
from odf.table import Table, TableRow
from odf.teletype import extractText

from pseudonymisateur.extracteurs.tableur import (
    formater_tableur_en_markdown,
    fusionner_feuilles_tableur,
    normaliser_entetes,
)
from pseudonymisateur.modeles import DocumentExtrait
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_octets,
)

logger = logging.getLogger(__name__)

_NB_MAX_LIGNES_ODS: int = 50_000
_NB_MAX_COLONNES_ODS: int = 500
_EXCEPTIONS_ODF = (BadZipFile, DefusedXmlException, SAXException, KeyError, OSError, ValueError)


def _lire_repetition(noeud: object, nom_attribut: str) -> int:
    """Lit un attribut ODF de répétition de ligne/colonne en entier >= 1."""
    valeur = noeud.getAttribute(nom_attribut)  # type: ignore[attr-defined]
    if not valeur:
        return 1
    try:
        return max(1, int(valeur))
    except ValueError:
        return 1


def _extraire_ligne_cellules_odf(ligne: TableRow) -> list[str]:
    """Extrait les cellules d'une ligne ODF en ignorant les répétitions vides de fin de ligne."""
    cellules: list[str] = []
    vides_en_attente = 0

    for enfant in ligne.childNodes:
        if getattr(enfant, "qname", None) not in {
            (TABLENS, "table-cell"),
            (TABLENS, "covered-table-cell"),
        }:
            continue

        repetition = _lire_repetition(enfant, "numbercolumnsrepeated")
        texte_cellule = " ".join(extractText(enfant).split()).strip()

        if not texte_cellule:
            # Diffère l'ajout de cellules vides : elles ne sont matérialisées que si
            # une cellule non vide suit (évite les 1024 colonnes vides de LibreOffice).
            vides_en_attente += repetition
            continue

        if len(cellules) + vides_en_attente + repetition > _NB_MAX_COLONNES_ODS:
            raise ValueError(
                f"Le document LibreOffice dépasse la limite de {_NB_MAX_COLONNES_ODS} colonnes."
            )

        if vides_en_attente:
            cellules.extend([""] * vides_en_attente)
            vides_en_attente = 0

        cellules.extend([texte_cellule] * repetition)

    return cellules


def _iterer_lignes_directes_table(tableau: Table) -> list[TableRow]:
    """Retourne les lignes directes d'un tableau ODF sans dupliquer les tableaux imbriqués."""
    lignes: list[TableRow] = []
    for enfant in tableau.childNodes:
        qname = getattr(enfant, "qname", None)
        if qname == (TABLENS, "table-row"):
            lignes.append(enfant)
        elif qname in {(TABLENS, "table-header-rows"), (TABLENS, "table-row-group")}:
            for sous in enfant.childNodes:
                if getattr(sous, "qname", None) == (TABLENS, "table-row"):
                    lignes.append(sous)
    return lignes


def _tableau_odf_vers_markdown(tableau: Table) -> str:
    """Convertit un tableau ODF (.odt) en tableau Markdown."""
    lignes_brutes: list[list[str]] = []
    for ligne in _iterer_lignes_directes_table(tableau):
        cellules = _extraire_ligne_cellules_odf(ligne)
        if any(cellules):
            lignes_brutes.append(cellules)

    if not lignes_brutes:
        return ""

    nb_cols = max(len(r) for r in lignes_brutes)
    entete = normaliser_entetes(lignes_brutes[0] + [""] * (nb_cols - len(lignes_brutes[0])))
    lignes_dict = [
        {col: (r[i] if i < len(r) else "") for i, col in enumerate(entete)}
        for r in lignes_brutes[1:]
    ]
    return formater_tableur_en_markdown(entete, lignes_dict)


def _parcourir_noeuds_odt(noeud: object, blocs: list[str]) -> None:
    """Parcourt l'arbre ODT en préservant l'ordre exact des paragraphes, titres et tableaux."""
    for enfant in getattr(noeud, "childNodes", []):
        qname = getattr(enfant, "qname", None)
        if qname in {(TEXTNS, "p"), (TEXTNS, "h")}:
            texte = " ".join(extractText(enfant).split()).strip()
            if texte:
                blocs.append(texte)
        elif qname == (TABLENS, "table"):
            tableau_md = _tableau_odf_vers_markdown(enfant)
            if tableau_md:
                blocs.append(tableau_md)
        elif qname in {(TEXTNS, "list"), (TEXTNS, "list-item"), (TEXTNS, "section")}:
            _parcourir_noeuds_odt(enfant, blocs)


def extraire_odt(
    chemin_odt: Path,
    nom_fichier: str,
    empreinte_sha256: str | None = None,
) -> DocumentExtrait:
    """Extrait les paragraphes, titres et tableaux d'un document LibreOffice Writer `.odt`.

    Args:
        chemin_odt: Chemin local du fichier `.odt`.
        nom_fichier: Nom d'origine du fichier.
        empreinte_sha256: Empreinte précalculée pour éviter une double lecture disque.

    Returns:
        Un `DocumentExtrait` avec `format_source="odt"`.

    Raises:
        ValueError: Si le document `.odt` est illisible, dangereux (XXE) ou corrompu.
    """
    nom_sain = assainir_nom_fichier(nom_fichier)
    empreinte = (
        empreinte_sha256
        if empreinte_sha256 is not None
        else calculer_empreinte_sha256_octets(chemin_odt.read_bytes())
    )

    try:
        document = load(str(chemin_odt))
    except _EXCEPTIONS_ODF as erreur:
        raise ValueError(
            f"Impossible de lire le document LibreOffice Writer ({nom_sain}) : {erreur}"
        ) from erreur

    blocs: list[str] = []
    _parcourir_noeuds_odt(document.text, blocs)

    logger.info("Extraction ODT terminée : %d bloc(s) extraits.", len(blocs))
    return DocumentExtrait(
        nom_fichier=nom_sain,
        format_source="odt",
        empreinte_sha256=empreinte,
        texte="\n\n".join(blocs).strip(),
    )


def extraire_ods(
    chemin_ods: Path,
    nom_fichier: str,
    empreinte_sha256: str | None = None,
) -> DocumentExtrait:
    """Extrait toutes les feuilles non vides d'un classeur LibreOffice Calc `.ods`.

    Args:
        chemin_ods: Chemin local du fichier `.ods`.
        nom_fichier: Nom d'origine du fichier.
        empreinte_sha256: Empreinte précalculée pour éviter une double lecture disque.

    Returns:
        Un `DocumentExtrait` avec rendu Markdown et colonnes/lignes structurées.

    Raises:
        ValueError: Si le fichier `.ods` est illisible ou dépasse les limites de sécurité.
    """
    nom_sain = assainir_nom_fichier(nom_fichier)
    empreinte = (
        empreinte_sha256
        if empreinte_sha256 is not None
        else calculer_empreinte_sha256_octets(chemin_ods.read_bytes())
    )

    try:
        document = load(str(chemin_ods))
    except _EXCEPTIONS_ODF as erreur:
        raise ValueError(
            f"Impossible de lire le classeur LibreOffice Calc ({nom_sain}) : {erreur}"
        ) from erreur

    feuilles_extraites: list[tuple[str, list[str], list[dict[str, str]]]] = []
    total_lignes = 0

    for idx, table in enumerate(document.spreadsheet.getElementsByType(Table), start=1):
        nom_feuille = table.getAttribute("name") or f"Feuille_{idx}"
        lignes_brutes: list[list[str]] = []

        for ligne in _iterer_lignes_directes_table(table):
            cellules = _extraire_ligne_cellules_odf(ligne)
            if not any(cellules):
                continue

            repetition_lignes = _lire_repetition(ligne, "numberrowsrepeated")
            if total_lignes + repetition_lignes > _NB_MAX_LIGNES_ODS:
                raise ValueError(
                    f"Le classeur LibreOffice dépasse la limite de {_NB_MAX_LIGNES_ODS} lignes."
                )
            total_lignes += repetition_lignes
            for _ in range(repetition_lignes):
                lignes_brutes.append(list(cellules))

        if not lignes_brutes:
            continue

        nb_cols = max(len(r) for r in lignes_brutes)
        entete = normaliser_entetes(lignes_brutes[0] + [""] * (nb_cols - len(lignes_brutes[0])))
        lignes_dict = [
            {col: (r[i] if i < len(r) else "") for i, col in enumerate(entete)}
            for r in lignes_brutes[1:]
        ]
        feuilles_extraites.append((nom_feuille, entete, lignes_dict))

    colonnes_finales, lignes_finales, texte_md = fusionner_feuilles_tableur(feuilles_extraites)
    logger.info(
        "Extraction ODS terminée : %d feuille(s), %d ligne(s).",
        len(feuilles_extraites),
        len(lignes_finales),
    )
    return DocumentExtrait(
        nom_fichier=nom_sain,
        format_source="ods",
        empreinte_sha256=empreinte,
        texte=texte_md,
        colonnes_tableur=colonnes_finales or None,
        lignes_tableur=lignes_finales if colonnes_finales else None,
    )
