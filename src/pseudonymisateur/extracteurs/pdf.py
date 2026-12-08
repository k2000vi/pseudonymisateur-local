"""Extraction de texte depuis un fichier PDF natif via pdfplumber."""

from __future__ import annotations

import logging
import re
from pathlib import Path

import pdfplumber
from pdfminer.pdfdocument import PDFPasswordIncorrect
from pdfminer.pdftypes import PDFException
from pdfminer.psparser import PSEOF
from pdfplumber.utils.exceptions import PdfminerException

from pseudonymisateur import config
from pseudonymisateur.modeles import DocumentExtrait
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_octets,
)

logger = logging.getLogger(__name__)


def _nettoyer_texte_pdf(texte: str) -> str:
    """Normalise les sauts de ligne excessifs tout en conservant les paragraphes."""
    lignes = [ligne.rstrip() for ligne in texte.splitlines()]
    texte_normalise = "\n".join(lignes)
    return re.sub(r"\n{3,}", "\n\n", texte_normalise).strip()


def extraire_pdf(
    chemin_pdf: Path,
    nom_fichier: str,
    empreinte_sha256: str | None = None,
) -> DocumentExtrait:
    """Extrait le texte d'un PDF natif ou signale un PDF scanné.

    Args:
        chemin_pdf: Chemin local temporaire du fichier PDF validé.
        nom_fichier: Nom d'origine du fichier.
        empreinte_sha256: Empreinte précalculée pour éviter une double lecture disque.

    Returns:
        Un `DocumentExtrait` (`format_source="pdf"` ou `"pdf_scan"` si texte insuffisant).

    Raises:
        ValueError: Si le PDF est protégé par mot de passe ou illisible.
    """
    nom_sain = assainir_nom_fichier(nom_fichier)
    empreinte = (
        empreinte_sha256
        if empreinte_sha256 is not None
        else calculer_empreinte_sha256_octets(chemin_pdf.read_bytes())
    )

    pages_brutes: list[tuple[int, str]] = []
    try:
        with pdfplumber.open(chemin_pdf) as pdf:
            for index_page, page in enumerate(pdf.pages, start=1):
                texte_page = (page.extract_text() or "").strip()
                if texte_page:
                    pages_brutes.append((index_page, texte_page))
    except PDFPasswordIncorrect as erreur:
        raise ValueError(
            "Ce PDF est protégé par un mot de passe et ne peut pas être lu."
        ) from erreur
    except PdfminerException as erreur:
        cause = erreur.args[0] if erreur.args else erreur.__context__
        if isinstance(cause, PDFPasswordIncorrect) or isinstance(
            erreur.__context__, PDFPasswordIncorrect
        ):
            raise ValueError(
                "Ce PDF est protégé par un mot de passe et ne peut pas être lu."
            ) from erreur
        raise ValueError(f"Impossible de lire le fichier PDF ({nom_sain}) : {erreur}") from erreur
    except (PDFException, PSEOF, OSError, ValueError) as erreur:
        raise ValueError(f"Impossible de lire le fichier PDF ({nom_sain}) : {erreur}") from erreur

    nb_caracteres_utiles = sum(len(texte) for _, texte in pages_brutes)
    if nb_caracteres_utiles < config.SEUIL_CARACTERES_PDF_TEXTE:
        logger.info(
            "PDF scanné détecté (%s : %d caractères utiles < %d).",
            nom_sain,
            nb_caracteres_utiles,
            config.SEUIL_CARACTERES_PDF_TEXTE,
        )
        return DocumentExtrait(
            nom_fichier=nom_sain,
            format_source="pdf_scan",
            empreinte_sha256=empreinte,
            texte="",
            est_scan=True,
        )

    if len(pages_brutes) == 1:
        texte_complet = _nettoyer_texte_pdf(pages_brutes[0][1])
    else:
        sections = [f"--- Page {num} ---\n{texte}" for num, texte in pages_brutes]
        texte_complet = _nettoyer_texte_pdf("\n\n".join(sections))

    return DocumentExtrait(
        nom_fichier=nom_sain,
        format_source="pdf",
        empreinte_sha256=empreinte,
        texte=texte_complet,
        est_scan=False,
    )
