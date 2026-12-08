"""Moteur OCR 100 % hors-ligne pour PDF scannés (pypdfium2 + RapidOCR ONNX Latin).

Rasterise les pages PDF une par une en images temporaires PNG via `pypdfium2`
(sans Poppler) et reconnaît le texte français/latin sur CPU via `rapidocr` +
`onnxruntime` (modèle PP-OCRv5 Latin pré-embarqué, sans Tesseract ni PyTorch).

Sécurité concurrence multi-utilisateurs :
- `libpdfium` (C++) n'est pas thread-safe : tous ses appels sont sérialisés via
  `_VERROU_PDFIUM`.
- `RapidOCR` mute son état interne pendant l'inférence : les appels au singleton
  sont sérialisés via `_VERROU_INFERENCE_OCR`.
"""

from __future__ import annotations

import importlib.util
import logging
import re
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PIL import Image, ImageDraw, ImageFont, UnidentifiedImageError

from pseudonymisateur import config
from pseudonymisateur.securite_fichiers import assainir_nom_fichier

logger = logging.getLogger(__name__)

CallbackProgression = Callable[[int, int, str], None]
VerifierAnnulation = Callable[[], bool]

_VERROU_MOTEUR_OCR = threading.Lock()
_VERROU_INFERENCE_OCR = threading.Lock()
_VERROU_PDFIUM = threading.Lock()
_MOTEUR_OCR_CACHE: Any | None = None
_DPI_MIN = 72
_DPI_MAX = 400


class ErreurAnnulationOCR(RuntimeError):
    """Signal interne levé lorsqu'un job OCR en cours a été annulé ou purgé."""


def ocr_disponible() -> bool:
    """Indique si les dépendances optionnelles `[ocr]` sont installées."""
    a_pypdfium = importlib.util.find_spec("pypdfium2") is not None
    a_rapidocr_v3 = (
        importlib.util.find_spec("rapidocr") is not None
        and importlib.util.find_spec("onnxruntime") is not None
    )
    a_rapidocr_legacy = importlib.util.find_spec("rapidocr_onnxruntime") is not None
    return a_pypdfium and (a_rapidocr_v3 or a_rapidocr_legacy)


def _obtenir_moteur_ocr() -> Any:
    """Initialise et met en cache le moteur `RapidOCR` (ONNX Latin FR) de façon thread-safe."""
    global _MOTEUR_OCR_CACHE
    if _MOTEUR_OCR_CACHE is not None:
        return _MOTEUR_OCR_CACHE

    with _VERROU_MOTEUR_OCR:
        if _MOTEUR_OCR_CACHE is not None:
            return _MOTEUR_OCR_CACHE
        if importlib.util.find_spec("rapidocr") is not None:
            from rapidocr import EngineType, LangRec, ModelType, OCRVersion, RapidOCR

            logger.info(
                "Initialisation paresseuse de RapidOCR ONNX (PP-OCRv5 Latin, 100 %% hors-ligne)."
            )
            _MOTEUR_OCR_CACHE = RapidOCR(
                params={
                    "Det.engine_type": EngineType.ONNXRUNTIME,
                    "Cls.engine_type": EngineType.ONNXRUNTIME,
                    "Rec.engine_type": EngineType.ONNXRUNTIME,
                    "Rec.lang_type": LangRec.LATIN,
                    "Rec.model_type": ModelType.MOBILE,
                    "Rec.ocr_version": OCRVersion.PPOCRV5,
                }
            )
            return _MOTEUR_OCR_CACHE

        try:
            from rapidocr_onnxruntime import RapidOCR as RapidOCRLegacy
        except ImportError as erreur:
            raise RuntimeError(
                "Le module OCR hors-ligne n'est pas installé sur ce serveur "
                "(installez les dépendances optionnelles `.[ocr]`)."
            ) from erreur

        logger.info("Initialisation paresseuse de RapidOCR ONNX legacy (100 %% hors-ligne).")
        _MOTEUR_OCR_CACHE = RapidOCRLegacy()
        return _MOTEUR_OCR_CACHE


def precharger_moteur_ocr() -> None:
    """Charge et vérifie les 3 modèles ONNX locaux (det, cls, rec) via une micro-inférence.

    RapidOCR v3 charge les modèles `det`, `cls` et `rec` de façon paresseuse lors de
    la première inférence contenant du texte : cette passe synthétique au `docker build`
    garantit que les 3 fichiers `.onnx` (dont `latin_PP-OCRv5_rec_mobile.onnx`) sont
    bien présents dans `/opt/venv` avant tout déploiement hors-ligne (`--network none`).
    """
    moteur = _obtenir_moteur_ocr()
    image_test = Image.new("RGB", (480, 120), "white")
    try:
        dessin = ImageDraw.Draw(image_test)
        police = ImageFont.load_default(size=36)
        dessin.text((24, 36), "TEST OCR LOCAL", fill="black", font=police)
        with _VERROU_INFERENCE_OCR:
            sortie = moteur(image_test)
    finally:
        image_test.close()

    lignes = _extraire_lignes_resultat_ocr(sortie)
    if not lignes:
        raise RuntimeError(
            "Échec de vérification du pré-chargement OCR : aucun texte reconnu sur l'image test."
        )


def _valider_dpi(dpi: int | None) -> int:
    """Valide et borne la résolution de rasterisation en DPI."""
    valeur = config.OCR_DPI_DEFAUT if dpi is None else dpi
    if (
        not isinstance(valeur, int)
        or isinstance(valeur, bool)
        or not (_DPI_MIN <= valeur <= _DPI_MAX)
    ):
        raise ValueError(
            f"La résolution OCR doit être comprise entre {_DPI_MIN} et {_DPI_MAX} DPI."
        )
    return valeur


def assainir_titre_markdown(titre: str) -> str:
    """Nettoie un titre utilisateur sur une seule ligne pour un en-tête Markdown H1/H2."""
    propre = re.sub(r"[\r\n\t]+", " ", titre).strip()
    propre = re.sub(r"\s{2,}", " ", propre)
    return propre[:140] if propre else "Compilation OCR"


def _ouvrir_pdf_pypdfium_verrouille(chemin_pdf: Path) -> Any:
    """Ouvre un PDF via `pypdfium2` (à appeler uniquement sous `_VERROU_PDFIUM`)."""
    if not chemin_pdf.is_file():
        raise ValueError("Le fichier PDF à analyser par OCR est introuvable.")
    try:
        import pypdfium2
    except ImportError as erreur:
        raise RuntimeError(
            "Le moteur de rasterisation PDF (`pypdfium2`) n'est pas installé."
        ) from erreur

    try:
        return pypdfium2.PdfDocument(chemin_pdf)
    except pypdfium2.PdfiumError as erreur:
        message = str(erreur).lower()
        if "password" in message:
            raise ValueError(
                "Ce PDF est protégé par un mot de passe et ne peut pas être traité par OCR."
            ) from erreur
        raise ValueError(
            f"Impossible d'ouvrir le fichier PDF pour l'OCR ({chemin_pdf.name})."
        ) from erreur
    except OSError as erreur:
        raise ValueError(f"Erreur de lecture du PDF ({chemin_pdf.name}).") from erreur


def _verifier_nombre_pages(nb_pages: int, nom_fichier: str) -> None:
    """Contrôle qu'un PDF contient au moins 1 page et respecte la limite anti-DoS."""
    if nb_pages == 0:
        raise ValueError(f"Le fichier PDF « {nom_fichier} » ne contient aucune page.")
    if nb_pages > config.OCR_MAX_PAGES_PAR_PDF:
        raise ValueError(
            f"Le fichier PDF « {nom_fichier} » contient {nb_pages} pages, "
            f"ce qui dépasse la limite autorisée ({config.OCR_MAX_PAGES_PAR_PDF} pages)."
        )


def compter_pages_pdf(chemin_pdf: Path) -> int:
    """Retourne le nombre de pages d'un PDF (thread-safe) en vérifiant la limite anti-DoS."""
    with _VERROU_PDFIUM:
        document_pdf = _ouvrir_pdf_pypdfium_verrouille(chemin_pdf)
        try:
            nb_pages = len(document_pdf)
        finally:
            document_pdf.close()

    _verifier_nombre_pages(nb_pages, chemin_pdf.name)
    return nb_pages


def _rendre_page_pdf_verrouille(
    document_pdf: Any,
    index_page: int,
    chemin_png: Path,
    echelle: float,
) -> Path:
    """Rend une page d'un `PdfDocument` ouvert vers un PNG (sous `_VERROU_PDFIUM`)."""
    page = document_pdf[index_page]
    bitmap = None
    try:
        bitmap = page.render(scale=echelle)
        image_pil = bitmap.to_pil()
        try:
            image_pil.save(chemin_png, format="PNG")
        finally:
            image_pil.close()
    finally:
        if bitmap is not None:
            bitmap.close()
        page.close()
    return chemin_png


def _rasteriser_une_page_png(
    chemin_pdf: Path,
    index_page: int,
    chemin_png: Path,
    dpi_effectif: int,
) -> Path:
    """Rasterise une seule page PDF vers un PNG temporaire sous verrou PDFium."""
    echelle = dpi_effectif / 72.0
    with _VERROU_PDFIUM:
        document_pdf = _ouvrir_pdf_pypdfium_verrouille(chemin_pdf)
        try:
            return _rendre_page_pdf_verrouille(document_pdf, index_page, chemin_png, echelle)
        finally:
            document_pdf.close()


def pdf_image_vers_images(
    chemin_pdf: Path,
    dossier_travail: Path,
    dpi: int | None = None,
) -> list[Path]:
    """Rasterise chaque page d'un PDF en image PNG temporaire (thread-safe)."""
    dpi_effectif = _valider_dpi(dpi)
    if not dossier_travail.is_dir():
        raise ValueError("Le dossier temporaire de rasterisation OCR est introuvable.")

    echelle = dpi_effectif / 72.0
    chemins_images: list[Path] = []
    with _VERROU_PDFIUM:
        document_pdf = _ouvrir_pdf_pypdfium_verrouille(chemin_pdf)
        try:
            nb_pages = len(document_pdf)
            _verifier_nombre_pages(nb_pages, chemin_pdf.name)
            for idx in range(nb_pages):
                chemin_png = dossier_travail / f"page_{idx + 1:04d}.png"
                chemins_images.append(
                    _rendre_page_pdf_verrouille(document_pdf, idx, chemin_png, echelle)
                )
        finally:
            document_pdf.close()

    logger.info(
        "Rasterisation OCR terminée (%s : %d page(s) à %d DPI).",
        chemin_pdf.name,
        len(chemins_images),
        dpi_effectif,
    )
    return chemins_images


def _extraire_lignes_resultat_ocr(sortie_moteur: Any) -> list[str]:
    """Extrait les chaînes non vides d'une sortie RapidOCR v3 (`RapidOCROutput`) ou legacy."""
    if sortie_moteur is None:
        return []

    # Format RapidOCR v3+ : objet avec attribut `.txts` (tuple[str, ...] | None).
    if hasattr(sortie_moteur, "txts"):
        txts = sortie_moteur.txts
        if not txts:
            return []
        return [str(t).strip() for t in txts if str(t).strip()]

    # Format RapidOCR legacy (`rapidocr-onnxruntime`) : tuple `(resultats, elapse)`.
    resultats = (
        sortie_moteur[0]
        if isinstance(sortie_moteur, tuple) and len(sortie_moteur) == 2
        else sortie_moteur
    )
    if not resultats:
        return []
    lignes: list[str] = []
    for element in resultats:
        if not isinstance(element, (list, tuple)) or len(element) < 2:
            continue
        texte = str(element[1]).strip()
        if texte:
            lignes.append(texte)
    return lignes


def _nettoyer_texte_ocr(texte: str) -> str:
    """Normalise les fins de lignes sans altérer la structure des paragraphes."""
    lignes = [ligne.rstrip() for ligne in texte.splitlines()]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lignes)).strip()


def ocr_une_image(chemin_image: Path) -> str:
    """Exécute RapidOCR sur une image locale (thread-safe) et renvoie le texte reconnu.

    Ouvre l'image via Pillow plutôt que par chemin brut OpenCV afin d'éviter tout
    échec sur les chemins contenant des caractères accentués sous Windows, et
    sérialise l'inférence car `RapidOCR` mute son état interne par appel.

    Args:
        chemin_image: Chemin du fichier image PNG/JPEG temporaire.

    Returns:
        Texte brut reconnu (chaîne vide si aucun texte détecté sur l'image).
    """
    if not chemin_image.is_file():
        raise ValueError("L'image temporaire à analyser par OCR est introuvable.")

    moteur = _obtenir_moteur_ocr()
    try:
        with Image.open(chemin_image) as image_source:
            image_rgb = image_source.convert("RGB")
            try:
                with _VERROU_INFERENCE_OCR:
                    sortie_moteur = moteur(image_rgb)
            finally:
                image_rgb.close()
    except (OSError, UnidentifiedImageError) as erreur:
        raise ValueError(f"Impossible de lire l'image OCR ({chemin_image.name}).") from erreur

    lignes = _extraire_lignes_resultat_ocr(sortie_moteur)
    return _nettoyer_texte_ocr("\n".join(lignes))


def _ocr_page_pdf_streaming(
    chemin_pdf: Path,
    index_page: int,
    dossier_tmp: Path,
    dpi_effectif: int,
) -> str:
    """Rasterise une page, lance l'OCR puis supprime aussitôt le PNG (empreinte `/tmp` ~2 Mo)."""
    chemin_png = dossier_tmp / f"page_{index_page + 1:04d}.png"
    try:
        _rasteriser_une_page_png(chemin_pdf, index_page, chemin_png, dpi_effectif)
        return ocr_une_image(chemin_png)
    finally:
        chemin_png.unlink(missing_ok=True)


def extraire_texte_pdf_scanne(
    chemin_pdf: Path,
    dpi: int | None = None,
    callback_progression: CallbackProgression | None = None,
    est_annule: VerifierAnnulation | None = None,
) -> str:
    """Extrait par OCR 100 % hors-ligne le texte complet d'un PDF scanné (page par page).

    Args:
        chemin_pdf: Chemin local temporaire du PDF scanné validé.
        dpi: Résolution de rasterisation optionnelle.
        callback_progression: Callback `(page_courante, total_pages, message)`.
        est_annule: Prédicat coopératif vérifié avant chaque page.

    Returns:
        Texte consolidé prêt pour la détection d'entités sensibles.

    Raises:
        ValueError: Si aucun texte n'a pu être reconnu dans le PDF.
        ErreurAnnulationOCR: Si la tâche a été annulée en cours d'exécution.
    """
    dpi_effectif = _valider_dpi(dpi)
    total_pages = compter_pages_pdf(chemin_pdf)
    pages_texte: list[tuple[int, str]] = []

    with tempfile.TemporaryDirectory(prefix="pseudo_ocr_") as dossier_tmp:
        racine_tmp = Path(dossier_tmp)
        for index_zero in range(total_pages):
            if est_annule is not None and est_annule():
                raise ErreurAnnulationOCR("Tâche OCR annulée par l'utilisateur.")
            numero_page = index_zero + 1
            if callback_progression is not None:
                callback_progression(
                    index_zero,
                    total_pages,
                    f"Lecture de la page {numero_page}/{total_pages}...",
                )
            texte_page = _ocr_page_pdf_streaming(
                chemin_pdf,
                index_zero,
                racine_tmp,
                dpi_effectif,
            )
            if texte_page:
                pages_texte.append((numero_page, texte_page))
            if callback_progression is not None:
                callback_progression(
                    numero_page,
                    total_pages,
                    f"Page {numero_page}/{total_pages} analysée.",
                )

    if not pages_texte:
        raise ValueError(
            "Aucun texte exploitable n'a pu être lu dans ce PDF scanné "
            "(document blanc ou numérisation trop dégradée)."
        )

    if len(pages_texte) == 1 and total_pages == 1:
        return pages_texte[0][1]
    sections = [f"--- Page {num} ---\n{texte}" for num, texte in pages_texte]
    return _nettoyer_texte_ocr("\n\n".join(sections))


def compiler_pdfs_en_markdown(
    chemins_pdfs: list[tuple[str, Path]],
    titre: str,
    dpi: int | None = None,
    callback_progression: CallbackProgression | None = None,
    est_annule: VerifierAnnulation | None = None,
) -> str:
    """Compile un ou plusieurs PDF scannés en un document Markdown structuré (page par page).

    Chaque page est rasterisée dans un dossier temporaire puis supprimée aussitôt après
    reconnaissance afin de maintenir une empreinte `/tmp` quasi nulle en Docker multi-utilisateurs.

    Args:
        chemins_pdfs: Liste de tuples `(nom_document_affiche, chemin_pdf_local)`.
        titre: Titre H1 du document Markdown compilé.
        dpi: Résolution de rasterisation optionnelle.
        callback_progression: Callback `(page_courante, total_pages, message)`.
        est_annule: Prédicat coopératif vérifié avant chaque page.

    Returns:
        Contenu Markdown complet (`# Titre`, `## Document`, `### Page N`).
    """
    dpi_effectif = _valider_dpi(dpi)
    if not chemins_pdfs:
        raise ValueError("Veuillez fournir au moins un fichier PDF à traiter par OCR.")
    if len(chemins_pdfs) > config.OCR_MAX_PDFS_PAR_JOB:
        raise ValueError(
            f"Trop de fichiers PDF fournis ({len(chemins_pdfs)}). "
            f"Limite autorisée : {config.OCR_MAX_PDFS_PAR_JOB} PDF par compilation."
        )

    titre_sain = assainir_titre_markdown(titre)
    pdfs_prepares: list[tuple[str, Path, int]] = []
    total_pages = 0
    for nom_doc, chemin_pdf in chemins_pdfs:
        nom_sain = assainir_nom_fichier(nom_doc)
        nb_pages = compter_pages_pdf(chemin_pdf)
        pdfs_prepares.append((nom_sain, chemin_pdf, nb_pages))
        total_pages += nb_pages

    if callback_progression is not None:
        callback_progression(
            0,
            total_pages,
            f"Démarrage de la lecture : {len(pdfs_prepares)} PDF ({total_pages} page(s) au total).",
        )

    sections_md: list[str] = [f"# {titre_sain}"]
    page_globale = 0

    with tempfile.TemporaryDirectory(prefix="pseudo_ocr_") as dossier_tmp:
        racine_tmp = Path(dossier_tmp)
        for nom_sain, chemin_pdf, nb_pages_pdf in pdfs_prepares:
            sections_md.append(f"## {nom_sain}")
            for index_zero in range(nb_pages_pdf):
                if est_annule is not None and est_annule():
                    raise ErreurAnnulationOCR("Compilation OCR annulée par l'utilisateur.")
                numero_page = index_zero + 1
                if callback_progression is not None:
                    callback_progression(
                        page_globale,
                        total_pages,
                        f"Lecture en cours : {nom_sain} — page {numero_page}/{nb_pages_pdf}...",
                    )
                texte_page = _ocr_page_pdf_streaming(
                    chemin_pdf,
                    index_zero,
                    racine_tmp,
                    dpi_effectif,
                )
                contenu_page = texte_page or "*(Aucun texte détecté sur cette page)*"
                sections_md.append(f"### Page {numero_page}\n\n{contenu_page}")
                page_globale += 1
                if callback_progression is not None:
                    callback_progression(
                        page_globale,
                        total_pages,
                        f"{nom_sain} — page {numero_page}/{nb_pages_pdf} terminée.",
                    )

    logger.info(
        "Compilation OCR terminée : %d PDF, %d page(s) traitée(s).",
        len(pdfs_prepares),
        total_pages,
    )
    return "\n\n".join(sections_md) + "\n"
