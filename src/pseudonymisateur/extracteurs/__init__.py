"""Routeur d'extraction multi-formats (PDF, Word, LibreOffice, Excel, CSV, texte brut)."""

from __future__ import annotations

import re
from pathlib import Path

from pseudonymisateur.extracteurs.libreoffice import extraire_ods, extraire_odt
from pseudonymisateur.extracteurs.pdf import extraire_pdf
from pseudonymisateur.extracteurs.tableur import extraire_csv, extraire_xlsx
from pseudonymisateur.extracteurs.word import extraire_docx
from pseudonymisateur.modeles import DocumentExtrait
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_octets,
    calculer_empreinte_sha256_texte,
    valider_fichier_uploade,
)


def nettoyer_texte_extrait(texte: str) -> str:
    """Normalise les sauts de ligne et supprime les lignes vides superflues."""
    texte = texte.replace("\r\n", "\n").replace("\r", "\n")
    lignes = [ligne.rstrip() for ligne in texte.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lignes)).strip()


def extraire_document(chemin_fichier: Path, nom_fichier: str | None = None) -> DocumentExtrait:
    """Valide un fichier selon OWASP puis extrait son contenu dans un `DocumentExtrait`.

    Args:
        chemin_fichier: Chemin local temporaire du fichier à analyser.
        nom_fichier: Nom original du fichier (par défaut le nom du chemin local).

    Returns:
        Le `DocumentExtrait` unifié (texte/Markdown et métadonnées tableur ou scan).

    Raises:
        ValueError: Si le fichier est introuvable, invalide ou illisible.
    """
    if not chemin_fichier.is_file():
        raise ValueError("Le fichier demandé est introuvable.")

    nom_effectif = nom_fichier if nom_fichier is not None else chemin_fichier.name
    contenu = chemin_fichier.read_bytes()
    extension = valider_fichier_uploade(nom_effectif, contenu)
    empreinte = calculer_empreinte_sha256_octets(contenu)

    if extension == ".pdf":
        return extraire_pdf(chemin_fichier, nom_effectif, empreinte_sha256=empreinte)
    if extension == ".docx":
        return extraire_docx(chemin_fichier, nom_effectif, empreinte_sha256=empreinte)
    if extension == ".odt":
        return extraire_odt(chemin_fichier, nom_effectif, empreinte_sha256=empreinte)
    if extension == ".xlsx":
        return extraire_xlsx(chemin_fichier, nom_effectif, empreinte_sha256=empreinte)
    if extension == ".ods":
        return extraire_ods(chemin_fichier, nom_effectif, empreinte_sha256=empreinte)
    if extension == ".csv":
        return extraire_csv(chemin_fichier, nom_effectif, empreinte_sha256=empreinte)

    raise ValueError(f"Format de document non pris en charge : {extension}.")


def construire_document_depuis_texte(
    texte: str,
    nom_document: str = "texte-colle.txt",
) -> DocumentExtrait:
    """Construit un `DocumentExtrait` à partir d'un texte ou email collé directement.

    Args:
        texte: Contenu brut saisi ou collé par l'utilisateur.
        nom_document: Libellé indicatif du document.

    Returns:
        Un `DocumentExtrait` de type `"texte"`.

    Raises:
        ValueError: Si le texte fourni est vide ou uniquement composé d'espaces.
    """
    if not isinstance(texte, str) or not texte.strip():
        raise ValueError("Le texte collé ne peut pas être vide.")

    texte_propre = nettoyer_texte_extrait(texte)
    nom_sain = assainir_nom_fichier(nom_document)
    empreinte = calculer_empreinte_sha256_texte(texte_propre)

    return DocumentExtrait(
        nom_fichier=nom_sain,
        format_source="texte",
        empreinte_sha256=empreinte,
        texte=texte_propre,
        est_scan=False,
    )


__all__ = [
    "construire_document_depuis_texte",
    "extraire_csv",
    "extraire_document",
    "extraire_docx",
    "extraire_ods",
    "extraire_odt",
    "extraire_pdf",
    "extraire_xlsx",
    "nettoyer_texte_extrait",
]
