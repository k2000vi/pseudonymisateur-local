"""Tests unitaires de la validation OWASP des uploads et de la protection anti-zip-bomb."""

from __future__ import annotations

import io
import zipfile

import openpyxl
import pytest

from pseudonymisateur import config
from pseudonymisateur.securite_fichiers import (
    assainir_nom_fichier,
    calculer_empreinte_sha256_octets,
    calculer_empreinte_sha256_texte,
    valider_fichier_uploade,
    verifier_archive_zip_sure,
)


def _construire_zip(fichiers: dict[str, bytes], compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    """Crée une archive ZIP en mémoire pour les tests synthétiques."""
    tampon = io.BytesIO()
    with zipfile.ZipFile(tampon, "w", compression=compression) as archive:
        for nom, donnees in fichiers.items():
            archive.writestr(nom, donnees)
    return tampon.getvalue()


def test_assainir_nom_fichier_cas_nominaux_et_malveillants() -> None:
    """Vérifie le nettoyage contre path traversal, accents, noms Windows et longueur."""
    assert assainir_nom_fichier("../../etc/rapport été 2026.pdf") == "rapport_ete_2026.pdf"
    assert assainir_nom_fichier(r"C:\dossier\sous\courrier.docx") == "courrier.docx"
    assert assainir_nom_fichier("CON.pdf") == "doc_CON.pdf"
    assert assainir_nom_fichier("CON.rapport.pdf") == "doc_CON.rapport.pdf"

    nom_long = ("a" * 200) + ".xlsx"
    resultat_long = assainir_nom_fichier(nom_long)
    assert len(resultat_long) <= config.LONGUEUR_MAX_NOM_FICHIER
    assert resultat_long.endswith(".xlsx")

    with pytest.raises(ValueError, match="vide"):
        assainir_nom_fichier("   ")
    with pytest.raises(ValueError, match="nul"):
        assainir_nom_fichier("test\x00.pdf")


def test_valider_fichier_uploade_formats_legitimes() -> None:
    """Vérifie l'acceptation des 6 formats autorisés avec signatures valides."""
    assert valider_fichier_uploade("doc.pdf", b"%PDF-1.7\ncontenu") == ".pdf"

    docx = _construire_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "word/document.xml": b"<document/>",
        }
    )
    assert valider_fichier_uploade("courrier.docx", docx) == ".docx"

    xlsx = _construire_zip(
        {
            "[Content_Types].xml": b"<Types/>",
            "xl/workbook.xml": b"<workbook/>",
        }
    )
    assert valider_fichier_uploade("budget.xlsx", xlsx) == ".xlsx"

    odt = _construire_zip(
        {
            "mimetype": b"application/vnd.oasis.opendocument.text",
            "content.xml": b"<office:document-content/>",
        }
    )
    assert valider_fichier_uploade("note.odt", odt) == ".odt"

    ods = _construire_zip(
        {
            "mimetype": b"application/vnd.oasis.opendocument.spreadsheet",
            "content.xml": b"<office:document-content/>",
        }
    )
    assert valider_fichier_uploade("liste.ods", ods) == ".ods"

    csv_utf8 = "Nom;Commune\nTest;Exemple\n".encode("utf-8-sig")
    assert valider_fichier_uploade("export.csv", csv_utf8) == ".csv"
    assert valider_fichier_uploade("export_win.csv", "Élu;Bélisle\n".encode("cp1252")) == ".csv"


def test_vrai_xlsx_repetitif_legitime_est_accepte() -> None:
    """Vérifie qu'un vrai tableur Excel très compressible (< 1 Mo) n'est pas un faux positif."""
    classeur = openpyxl.Workbook()
    feuille = classeur.active
    assert feuille is not None
    feuille.append(["Commune", "Statut", "Montant"])
    for _ in range(800):
        feuille.append(["Commune Exemple", "Validé", 0])
    tampon = io.BytesIO()
    classeur.save(tampon)

    assert valider_fichier_uploade("suivi_repetitif.xlsx", tampon.getvalue()) == ".xlsx"


def test_valider_fichier_uploade_rejets_owasp(monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie le rejet des extensions interdites, fichiers vides, trop gros ou usurpés."""
    with pytest.raises(ValueError, match="non autorisée"):
        valider_fichier_uploade("script.exe", b"MZ\x90\x00")

    with pytest.raises(ValueError, match="vide"):
        valider_fichier_uploade("vide.pdf", b"")

    monkeypatch.setattr(config, "TAILLE_MAX_UPLOAD_OCTETS", 16)
    with pytest.raises(ValueError, match="taille maximale"):
        valider_fichier_uploade("gros.pdf", b"%PDF-1.7" + b"0" * 32)
    monkeypatch.undo()

    with pytest.raises(ValueError, match="%PDF-"):
        valider_fichier_uploade("faux.pdf", b"<html>pas un pdf</html>")

    # Un .xlsx renommé en .docx doit être rejeté par la vérification de structure interne.
    xlsx = _construire_zip({"[Content_Types].xml": b"<Types/>", "xl/workbook.xml": b"<wb/>"})
    with pytest.raises(ValueError, match="structure interne incomplète"):
        valider_fichier_uploade("usurpe.docx", xlsx)

    # Un .odt avec mauvais mimetype doit être rejeté.
    mauvais_odt = _construire_zip({"mimetype": b"text/plain", "content.xml": b"<c/>"})
    with pytest.raises(ValueError, match="type interne inattendu"):
        valider_fichier_uploade("faux.odt", mauvais_odt)

    # CSV binaire, contrôle après 4 Ko, ou contrôle C1 (0x7f) interdit.
    with pytest.raises(ValueError, match="binaire"):
        valider_fichier_uploade("binaire.csv", b"col1,col2\x00val")
    with pytest.raises(ValueError, match="caractères de contrôle"):
        valider_fichier_uploade("ctrl_loin.csv", (b"a;b\n" * 1500) + b"x\x07y\n")
    with pytest.raises(ValueError, match="caractères de contrôle"):
        valider_fichier_uploade("ctrl_c1.csv", b"col1;col2\nval\x7fok\n")


def test_verifier_archive_zip_sure_path_traversal_doublons_symlink_chiffree_corrompue() -> None:
    """Vérifie le blocage des entrées malveillantes ou corrompues dans les archives ZIP."""
    zip_traversal = _construire_zip({"../hors_racine.xml": b"<x/>"})
    with pytest.raises(ValueError, match="traversée"):
        verifier_archive_zip_sure(zip_traversal)

    zip_absolu = _construire_zip({"/etc/passwd": b"x"})
    with pytest.raises(ValueError, match="chemin absolu"):
        verifier_archive_zip_sure(zip_absolu)

    # Archive avec entrées dupliquées (risque parser differential)
    tampon_doublon = io.BytesIO()
    with zipfile.ZipFile(tampon_doublon, "w") as archive:
        archive.writestr("content.xml", b"<a/>")
        with pytest.warns(UserWarning, match="Duplicate name"):
            archive.writestr("content.xml", b"<b/>")
    with pytest.raises(ValueError, match="dupliquées"):
        verifier_archive_zip_sure(tampon_doublon.getvalue())

    # Archive avec lien symbolique Unix
    tampon_symlink = io.BytesIO()
    with zipfile.ZipFile(tampon_symlink, "w") as archive:
        info = zipfile.ZipInfo("lien.xml")
        info.external_attr = (0o120777) << 16
        archive.writestr(info, b"/etc/hosts")
    with pytest.raises(ValueError, match="lien symbolique"):
        verifier_archive_zip_sure(tampon_symlink.getvalue())

    # Archive marquée chiffrée (flag bit 0)
    tampon_chiffre = io.BytesIO()
    with zipfile.ZipFile(tampon_chiffre, "w") as archive:
        archive.writestr("content.xml", b"donnees")
    octets = bytearray(tampon_chiffre.getvalue())
    octets[6] |= 0x01
    index_cd = octets.find(b"PK\x01\x02")
    assert index_cd != -1
    octets[index_cd + 8] |= 0x01
    with pytest.raises(ValueError, match="mot de passe"):
        verifier_archive_zip_sure(bytes(octets))

    # Archive avec flux DEFLATE corrompu (doit lever ValueError, jamais zlib.error brute)
    zip_deflate = bytearray(
        _construire_zip({"word/document.xml": b"contenu texte repetitif " * 50})
    )
    # Altère des octets dans le flux compressé juste après le nom de fichier local
    offset_donnees = 30 + len("word/document.xml")
    zip_deflate[offset_donnees] ^= 0xFF
    zip_deflate[offset_donnees + 1] ^= 0xAA
    with pytest.raises(ValueError, match="illisible ou corrompue"):
        verifier_archive_zip_sure(bytes(zip_deflate))


def test_verifier_archive_zip_sure_bloque_zip_bomb(monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie la protection anti-zip-bomb par ratio (> 1 Mo) et par taille décompressée."""
    # 2 Mo de zéros compressés en ~2 Ko -> ratio > 500 (> RATIO_MAX_COMPRESSION_ZIP=100)
    zip_ratio = _construire_zip({"word/document.xml": b"0" * (2 * 1024 * 1024)})
    with pytest.raises(ValueError, match="anti-zip-bomb"):
        verifier_archive_zip_sure(zip_ratio)

    # Test de la borne de taille décompressée totale avec données peu compressibles
    monkeypatch.setattr(config, "TAILLE_MAX_DECOMPRESSEE_ZIP_OCTETS", 2048)
    zip_taille = _construire_zip(
        {"word/document.xml": bytes(range(256)) * 12},
        compression=zipfile.ZIP_STORED,
    )
    with pytest.raises(ValueError, match="anti-zip-bomb"):
        verifier_archive_zip_sure(zip_taille)


def test_calcul_empreintes_sha256() -> None:
    """Vérifie la cohérence des empreintes SHA-256 texte et binaire."""
    h_texte = calculer_empreinte_sha256_texte("bonjour")
    h_octets = calculer_empreinte_sha256_octets(b"bonjour")
    assert h_texte == h_octets
    assert len(h_texte) == 64
