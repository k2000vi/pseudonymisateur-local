"""Tests du moteur OCR 100 % hors-ligne (`ocr_compilateur.py`).

Toutes les images et PDF générés sont 100 % synthétiques (zéro donnée réelle).
"""

from __future__ import annotations

import io
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont

from pseudonymisateur import config, ocr_compilateur
from pseudonymisateur.detecteur import detecter_entites, pretraiter_texte_casse


def _creer_pdf_image_synthetique(
    chemin_sortie: Path,
    lignes_par_page: list[list[str]],
    taille_image: tuple[int, int] = (1000, 320),
) -> Path:
    """Génère un PDF purement image (scanné) avec du texte fictif dessiné via Pillow."""
    images: list[Image.Image] = []
    try:
        try:
            police = ImageFont.truetype("arial.ttf", 34)
        except OSError:
            police = ImageFont.load_default(size=34)

        for lignes in lignes_par_page:
            img = Image.new("RGB", taille_image, "white")
            dessin = ImageDraw.Draw(img)
            y = 40
            for ligne in lignes:
                dessin.text((40, y), ligne, fill="black", font=police)
                y += 65
            images.append(img)

        images[0].save(
            chemin_sortie,
            format="PDF",
            save_all=len(images) > 1,
            append_images=images[1:],
        )
    finally:
        for img in images:
            img.close()
    return chemin_sortie


def test_ocr_disponible_et_validation_dpi(tmp_path: Path) -> None:
    """Vérifie la détection des paquets OCR et le rejet des DPI hors bornes."""
    assert ocr_compilateur.ocr_disponible() is True
    pdf = _creer_pdf_image_synthetique(tmp_path / "scan.pdf", [["Page 1"]])

    with pytest.raises(ValueError, match="résolution OCR"):
        ocr_compilateur.pdf_image_vers_images(pdf, tmp_path, dpi=10)
    with pytest.raises(ValueError, match="résolution OCR"):
        ocr_compilateur.pdf_image_vers_images(pdf, tmp_path, dpi=900)


def test_compter_pages_et_limite_anti_dos(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie le comptage PDFium, la limite max pages et le rejet de PDF corrompus."""
    pdf_multi = _creer_pdf_image_synthetique(
        tmp_path / "multi.pdf",
        [["Page 1"], ["Page 2"], ["Page 3"]],
    )
    assert ocr_compilateur.compter_pages_pdf(pdf_multi) == 3

    monkeypatch.setattr(config, "OCR_MAX_PAGES_PAR_PDF", 2)
    with pytest.raises(ValueError, match="dépasse la limite autorisée"):
        ocr_compilateur.compter_pages_pdf(pdf_multi)

    faux_pdf = tmp_path / "corrompu.pdf"
    faux_pdf.write_bytes(b"%PDF-1.4\ncorrompu")
    with pytest.raises(ValueError, match="Impossible d'ouvrir"):
        ocr_compilateur.compter_pages_pdf(faux_pdf)


def test_pdf_image_vers_images_et_ocr_mock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie la rasterisation multi-pages et le formatage Markdown avec moteur mocké."""
    pdf1 = _creer_pdf_image_synthetique(tmp_path / "piece_1.pdf", [["A"], ["B"]])
    pdf2 = _creer_pdf_image_synthetique(tmp_path / "piece_2.pdf", [["C"]])

    compteur_appel = {"n": 0}

    def faux_ocr_image(chemin_image: Path) -> str:
        assert chemin_image.is_file()
        compteur_appel["n"] += 1
        if compteur_appel["n"] == 2:
            return ""
        return f"Texte reconnu bloc {compteur_appel['n']}"

    monkeypatch.setattr(ocr_compilateur, "ocr_une_image", faux_ocr_image)

    progressions: list[tuple[int, int, str]] = []
    markdown = ocr_compilateur.compiler_pdfs_en_markdown(
        chemins_pdfs=[("piece_1.pdf", pdf1), ("piece_2.pdf", pdf2)],
        titre="Dossier\nSynthetique\t2026",
        dpi=100,
        callback_progression=lambda p, t, m: progressions.append((p, t, m)),
    )

    assert markdown.startswith("# Dossier Synthetique 2026\n")
    assert "## piece_1.pdf" in markdown
    assert "## piece_2.pdf" in markdown
    assert "### Page 1\n\nTexte reconnu bloc 1" in markdown
    assert "### Page 2\n\n*(Aucun texte détecté sur cette page)*" in markdown
    assert "### Page 1\n\nTexte reconnu bloc 3" in markdown
    assert progressions[0][:2] == (0, 3)
    assert progressions[-1][:2] == (3, 3)


def test_extraire_texte_pdf_scanne_vide_leve_erreur(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Un PDF scanné entièrement blanc doit lever une ValueError explicite en français."""
    pdf = _creer_pdf_image_synthetique(tmp_path / "blanc.pdf", [[""]])
    monkeypatch.setattr(ocr_compilateur, "ocr_une_image", lambda _p: "")

    with pytest.raises(ValueError, match="Aucun texte exploitable"):
        ocr_compilateur.extraire_texte_pdf_scanne(pdf, dpi=100)


def test_compiler_pdfs_limites_et_entrees_vides(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Rejette une liste vide ou dépassant OCR_MAX_PDFS_PAR_JOB."""
    with pytest.raises(ValueError, match="au moins un fichier PDF"):
        ocr_compilateur.compiler_pdfs_en_markdown([], "Titre")

    pdf = _creer_pdf_image_synthetique(tmp_path / "un.pdf", [["X"]])
    monkeypatch.setattr(config, "OCR_MAX_PDFS_PAR_JOB", 1)
    with pytest.raises(ValueError, match="Trop de fichiers PDF"):
        ocr_compilateur.compiler_pdfs_en_markdown([("a.pdf", pdf), ("b.pdf", pdf)], "Titre")


def test_ocr_reel_hors_ligne_sur_pdf_image_synthetique(tmp_path: Path) -> None:
    """Test end-to-end réel pypdfium2 + RapidOCR PP-OCRv5 Latin + détection d'entités FR."""
    pdf_scan = _creer_pdf_image_synthetique(
        tmp_path / "courrier_scan_fictif.pdf",
        [
            [
                "Préfecture de Bélisle - Dossier REF-2026-042",
                "Destinataire : Mme Camille Valmont",
                "Contact : test@exemple.invalid — 4 500 €",
            ]
        ],
        taille_image=(1100, 340),
    )
    # Vérifie que le PDF généré contient bien %PDF- et fonctionne sans aucun appel réseau.
    assert pdf_scan.read_bytes().startswith(b"%PDF-")

    texte = ocr_compilateur.extraire_texte_pdf_scanne(pdf_scan, dpi=180)
    assert "test@exemple.invalid" in texte.lower()
    assert "Camille Valmont" in texte
    assert "Bélisle" in texte
    assert io.StringIO(texte).getvalue().strip() != ""

    entites = detecter_entites(pretraiter_texte_casse(texte))
    types_detectes = {e.type_entite for e in entites}
    assert "NOM_COMPLET" in types_detectes
    assert "EMAIL" in types_detectes
    assert "REFERENCE_INTERNE" in types_detectes
    assert "MONTANT" in types_detectes


def test_traitement_page_par_page_limite_png_et_annulation_cooperative(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Garantit qu'au plus 1 PNG existe simultanément dans /tmp et que l'annulation stoppe l'OCR."""
    pdf = _creer_pdf_image_synthetique(tmp_path / "trois_pages.pdf", [["P1"], ["P2"], ["P3"]])
    max_png_simultanes = {"valeur": 0}
    pages_lues = {"n": 0}

    def faux_ocr_comptage(chemin_image: Path) -> str:
        nb_png = len(list(chemin_image.parent.glob("*.png")))
        max_png_simultanes["valeur"] = max(max_png_simultanes["valeur"], nb_png)
        pages_lues["n"] += 1
        return f"Page {pages_lues['n']}"

    monkeypatch.setattr(ocr_compilateur, "ocr_une_image", faux_ocr_comptage)

    texte = ocr_compilateur.extraire_texte_pdf_scanne(pdf, dpi=100)
    assert "Page 3" in texte
    assert max_png_simultanes["valeur"] == 1

    # Annulation coopérative dès la 2e page
    appels = {"n": 0}

    def annuler_apres_page_1() -> bool:
        appels["n"] += 1
        return appels["n"] > 1

    with pytest.raises(ocr_compilateur.ErreurAnnulationOCR):
        ocr_compilateur.extraire_texte_pdf_scanne(pdf, dpi=100, est_annule=annuler_apres_page_1)


def test_concurrence_multi_threads_pdfium_et_rapidocr_sans_crash(tmp_path: Path) -> None:
    """Vérifie la thread-safety de pypdfium2 + RapidOCR sur 2 PDF de tailles différentes."""
    pdf_a = _creer_pdf_image_synthetique(
        tmp_path / "scan_a.pdf",
        [["Contact A : alpha@exemple.invalid"]],
        taille_image=(1000, 280),
    )
    pdf_b = _creer_pdf_image_synthetique(
        tmp_path / "scan_b.pdf",
        [["Contact B : beta@exemple.invalid"]],
        taille_image=(860, 240),
    )

    with ThreadPoolExecutor(max_workers=2) as pool:
        fut_a = pool.submit(ocr_compilateur.extraire_texte_pdf_scanne, pdf_a, 160)
        fut_b = pool.submit(ocr_compilateur.extraire_texte_pdf_scanne, pdf_b, 160)
        res_a = fut_a.result(timeout=30)
        res_b = fut_b.result(timeout=30)

    assert "alpha@exemple.invalid" in res_a.lower()
    assert "beta@exemple.invalid" in res_b.lower()
