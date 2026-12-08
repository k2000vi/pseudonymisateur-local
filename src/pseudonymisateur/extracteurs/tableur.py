"""Extracteurs pour les tableurs Excel (.xlsx) et fichiers CSV (.csv)."""

from __future__ import annotations

import csv
import io
import logging
from pathlib import Path
from xml.etree.ElementTree import ParseError
from zipfile import BadZipFile

import openpyxl
from defusedxml.common import DefusedXmlException
from openpyxl.utils.exceptions import InvalidFileException

from pseudonymisateur.modeles import DocumentExtrait
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_octets,
)

logger = logging.getLogger(__name__)

_NB_MAX_LIGNES_TABLEUR: int = 50_000
_NB_MAX_COLONNES_TABLEUR: int = 500
_DELIMITEURS_CSV: tuple[str, ...] = (";", ",", "\t")


def normaliser_entetes(entetes_bruts: list[str]) -> list[str]:
    """Remplace les en-têtes vides et garantit des noms de colonnes strictement uniques."""
    resultat: list[str] = []
    vus: set[str] = set()

    for index, brut in enumerate(entetes_bruts, 1):
        base = " ".join(brut.strip().split()) or f"Colonne_{index}"
        candidat = base
        suffixe = 2
        while candidat in vus:
            candidat = f"{base}_{suffixe}"
            suffixe += 1
        vus.add(candidat)
        resultat.append(candidat)

    return resultat


def _echapper_cellule_markdown(valeur: str) -> str:
    """Nettoie une cellule pour un affichage Markdown sûr sur une seule ligne."""
    return " ".join(valeur.replace("|", "\\|").splitlines()).strip()


def formater_tableur_en_markdown(colonnes: list[str], lignes: list[dict[str, str]]) -> str:
    """Convertit un ensemble structuré de colonnes et lignes en tableau Markdown."""
    if not colonnes:
        return ""

    entetes_md = [_echapper_cellule_markdown(col) for col in colonnes]
    lignes_md = [
        "| " + " | ".join(entetes_md) + " |",
        "| " + " | ".join("---" for _ in entetes_md) + " |",
    ]
    for ligne in lignes:
        valeurs = [_echapper_cellule_markdown(ligne.get(col, "")) for col in colonnes]
        lignes_md.append("| " + " | ".join(valeurs) + " |")

    return "\n".join(lignes_md)


def fusionner_feuilles_tableur(
    feuilles: list[tuple[str, list[str], list[dict[str, str]]]],
) -> tuple[list[str], list[dict[str, str]], str]:
    """Consolide une ou plusieurs feuilles en un schéma unifié + rendu Markdown.

    Args:
        feuilles: Liste de tuples `(nom_feuille, colonnes, lignes)`.

    Returns:
        Tuple `(colonnes_finales, lignes_finales, texte_markdown)`.
    """
    if not feuilles:
        return [], [], ""

    if len(feuilles) == 1:
        _, colonnes, lignes = feuilles[0]
        return colonnes, lignes, formater_tableur_en_markdown(colonnes, lignes)

    sections_md: list[str] = []
    toutes_colonnes: list[str] = []
    vues_colonnes: set[str] = set()

    for nom_feuille, colonnes, lignes in feuilles:
        sections_md.append(f"## {nom_feuille}\n\n{formater_tableur_en_markdown(colonnes, lignes)}")
        for col in colonnes:
            if col not in vues_colonnes:
                vues_colonnes.add(col)
                toutes_colonnes.append(col)

    col_feuille = "Feuille"
    suffixe = 2
    while col_feuille in vues_colonnes:
        col_feuille = f"_Feuille_{suffixe}"
        suffixe += 1

    colonnes_finales = [col_feuille, *toutes_colonnes]
    lignes_finales: list[dict[str, str]] = []

    for nom_feuille, _, lignes in feuilles:
        for ligne in lignes:
            ligne_complete = {col: ligne.get(col, "") for col in toutes_colonnes}
            ligne_complete[col_feuille] = nom_feuille
            lignes_finales.append(ligne_complete)

    return colonnes_finales, lignes_finales, "\n\n".join(sections_md)


def _cellule_en_texte(valeur: object) -> str:
    """Convertit proprement une valeur de cellule openpyxl en chaîne."""
    if valeur is None:
        return ""
    return str(valeur).strip()


def extraire_xlsx(
    chemin_xlsx: Path,
    nom_fichier: str,
    empreinte_sha256: str | None = None,
) -> DocumentExtrait:
    """Extrait toutes les feuilles non vides d'un classeur Excel `.xlsx`.

    Args:
        chemin_xlsx: Chemin local du fichier `.xlsx`.
        nom_fichier: Nom du fichier source.
        empreinte_sha256: Empreinte précalculée pour éviter une double lecture disque.

    Returns:
        Un `DocumentExtrait` avec rendu Markdown et colonnes/lignes structurées.

    Raises:
        ValueError: Si le fichier `.xlsx` est corrompu ou dépasse les limites autorisées.
    """
    nom_sain = assainir_nom_fichier(nom_fichier)
    empreinte = (
        empreinte_sha256
        if empreinte_sha256 is not None
        else calculer_empreinte_sha256_octets(chemin_xlsx.read_bytes())
    )

    try:
        classeur = openpyxl.load_workbook(
            filename=chemin_xlsx,
            read_only=True,
            data_only=True,
        )
    except (
        InvalidFileException,
        BadZipFile,
        DefusedXmlException,
        ParseError,
        KeyError,
        OSError,
        ValueError,
    ) as erreur:
        raise ValueError(
            "Impossible de lire ce classeur Excel (.xlsx) : fichier corrompu ou non supporté."
        ) from erreur

    feuilles_extraites: list[tuple[str, list[str], list[dict[str, str]]]] = []
    total_lignes = 0

    try:
        for nom_feuille in classeur.sheetnames:
            feuille = classeur[nom_feuille]
            lignes_brutes: list[list[str]] = []

            for ligne in feuille.iter_rows(values_only=True):
                cellules = [_cellule_en_texte(c) for c in ligne]
                while cellules and not cellules[-1]:
                    cellules.pop()
                if not any(cellules):
                    continue
                if len(cellules) > _NB_MAX_COLONNES_TABLEUR:
                    raise ValueError(
                        f"Le classeur Excel dépasse la limite de {_NB_MAX_COLONNES_TABLEUR} "
                        "colonnes."
                    )
                total_lignes += 1
                if total_lignes > _NB_MAX_LIGNES_TABLEUR:
                    raise ValueError(
                        f"Le classeur Excel dépasse la limite de {_NB_MAX_LIGNES_TABLEUR} lignes."
                    )
                lignes_brutes.append(cellules)

            if not lignes_brutes:
                continue

            nb_cols = max(len(r) for r in lignes_brutes)
            entete = normaliser_entetes(lignes_brutes[0] + [""] * (nb_cols - len(lignes_brutes[0])))
            lignes_dict = [
                {col: (r[i] if i < len(r) else "") for i, col in enumerate(entete)}
                for r in lignes_brutes[1:]
            ]
            feuilles_extraites.append((nom_feuille, entete, lignes_dict))
    except (DefusedXmlException, ParseError, BadZipFile, KeyError, OSError) as erreur:
        raise ValueError(
            "Impossible de lire une feuille du classeur Excel (.xlsx) : contenu XML invalide."
        ) from erreur
    finally:
        classeur.close()

    colonnes_finales, lignes_finales, texte_md = fusionner_feuilles_tableur(feuilles_extraites)
    logger.info(
        "Extraction XLSX terminée : %d feuille(s), %d ligne(s).",
        len(feuilles_extraites),
        len(lignes_finales),
    )
    return DocumentExtrait(
        nom_fichier=nom_sain,
        format_source="xlsx",
        empreinte_sha256=empreinte,
        texte=texte_md,
        colonnes_tableur=colonnes_finales or None,
        lignes_tableur=lignes_finales if colonnes_finales else None,
    )


def _decoder_texte_csv(contenu: bytes) -> str:
    """Décode un CSV en UTF-8 (avec ou sans BOM) puis en CP1252 en repli."""
    for encodage in ("utf-8-sig", "cp1252"):
        try:
            return contenu.decode(encodage)
        except UnicodeDecodeError:
            continue
    raise ValueError("Fichier CSV illisible : encodage non supporté (attendu UTF-8 ou CP1252).")


def _detecter_delimiteur_csv(texte: str) -> str:
    """Détecte le délimiteur CSV (`;`, `,` ou tabulation) avec repli robuste."""
    echantillon = "\n".join(texte.splitlines()[:20])
    try:
        dialecte = csv.Sniffer().sniff(echantillon, delimiters=";,\t")
        if dialecte.delimiter in _DELIMITEURS_CSV:
            return dialecte.delimiter
    except csv.Error:
        pass

    premiere_ligne = next((ligne for ligne in texte.splitlines() if ligne.strip()), "")
    meilleur = max(_DELIMITEURS_CSV, key=lambda d: premiere_ligne.count(d))
    return meilleur if premiere_ligne.count(meilleur) > 0 else ";"


def extraire_csv(
    chemin_csv: Path,
    nom_fichier: str,
    empreinte_sha256: str | None = None,
) -> DocumentExtrait:
    """Extrait les colonnes et lignes d'un fichier CSV (UTF-8 ou CP1252).

    Args:
        chemin_csv: Chemin local du fichier `.csv`.
        nom_fichier: Nom du fichier source.
        empreinte_sha256: Empreinte précalculée pour éviter une double lecture disque.

    Returns:
        Un `DocumentExtrait` avec rendu Markdown et colonnes/lignes structurées.

    Raises:
        ValueError: Si le CSV est illisible ou dépasse les limites autorisées.
    """
    nom_sain = assainir_nom_fichier(nom_fichier)
    contenu = chemin_csv.read_bytes()
    empreinte = (
        empreinte_sha256
        if empreinte_sha256 is not None
        else calculer_empreinte_sha256_octets(contenu)
    )
    texte_brut = _decoder_texte_csv(contenu)

    delimiteur = _detecter_delimiteur_csv(texte_brut)
    lecteur = csv.reader(io.StringIO(texte_brut), delimiter=delimiteur)

    lignes_brutes: list[list[str]] = []
    try:
        for ligne in lecteur:
            cellules = [c.strip() for c in ligne]
            if not any(cellules):
                continue
            if len(cellules) > _NB_MAX_COLONNES_TABLEUR:
                raise ValueError(
                    f"Le fichier CSV dépasse la limite de {_NB_MAX_COLONNES_TABLEUR} colonnes."
                )
            if len(lignes_brutes) >= _NB_MAX_LIGNES_TABLEUR:
                raise ValueError(
                    f"Le fichier CSV dépasse la limite de {_NB_MAX_LIGNES_TABLEUR} lignes."
                )
            lignes_brutes.append(cellules)
    except csv.Error as erreur:
        raise ValueError(f"Fichier CSV malformé ou cellule trop volumineuse : {erreur}") from erreur

    if not lignes_brutes:
        return DocumentExtrait(
            nom_fichier=nom_sain,
            format_source="csv",
            empreinte_sha256=empreinte,
            texte="",
        )

    nb_cols = max(len(r) for r in lignes_brutes)
    entete = normaliser_entetes(lignes_brutes[0] + [""] * (nb_cols - len(lignes_brutes[0])))
    lignes_dict = [
        {col: (r[i] if i < len(r) else "") for i, col in enumerate(entete)}
        for r in lignes_brutes[1:]
    ]
    texte_md = formater_tableur_en_markdown(entete, lignes_dict)

    logger.info(
        "Extraction CSV terminée : %d colonne(s), %d ligne(s).",
        len(entete),
        len(lignes_dict),
    )
    return DocumentExtrait(
        nom_fichier=nom_sain,
        format_source="csv",
        empreinte_sha256=empreinte,
        texte=texte_md,
        colonnes_tableur=entete,
        lignes_tableur=lignes_dict,
    )
