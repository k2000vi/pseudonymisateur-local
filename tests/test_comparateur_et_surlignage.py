"""Tests du comparateur de modifications (étape 4), du surlignage restauré et du transit chiffré.

Toutes les données utilisées sont 100 % synthétiques.
"""

from __future__ import annotations

import base64
import hashlib
import re
import time

from starlette.testclient import TestClient

from pseudonymisateur import chiffrement
from pseudonymisateur.app import creer_application
from pseudonymisateur.comparateur import comparer_textes
from pseudonymisateur.extracteurs import construire_document_depuis_texte
from pseudonymisateur.http_securite import encoder_document
from pseudonymisateur.pseudonymiseur import pseudonymiser_tableur, pseudonymiser_texte
from pseudonymisateur.rendu_apercu import rendre_apercu_restaure_html
from pseudonymisateur.restaurateur import restaurer_texte_avec_comparaison


def test_comparateur_ignore_cosmetique_markdown_et_detecte_modifications() -> None:
    """Ignore les écarts purement cosmétiques et repère précisément modifs, ajouts et suppr."""
    orig = (
        "# Objet : Demande d'aide\n\n"
        "Bonjour Mme Camille Valmont, votre dossier est en cours d'instruction.\n\n"
        "Paragraphe supprimé par l'IA.\n"
    )
    # 1. Version identique sur le fond mais reformatée par l'IA (gras, apostrophe courbe, CRLF)
    cosmetique = (
        "## **Objet : Demande d’aide**\r\n\r\n"
        "Bonjour **Mme Camille Valmont**, votre dossier est en cours d’instruction.\r\n\r\n"
        "Paragraphe supprimé par l’IA.\r\n"
    )
    res_identique = comparer_textes(orig, cosmetique)
    assert res_identique.disponible is True
    assert res_identique.total_changements == 0
    assert res_identique.nb_paragraphes_identiques == 3
    assert "Aucune modification" in res_identique.message_info

    # 2. Version avec un paragraphe modifié, un supprimé et un ajouté
    modifiee = (
        "# Objet : Demande d'aide\n\n"
        "Bonjour Mme Camille Valmont, votre dossier est validé aujourd'hui.\n\n"
        "Nous vous remercions pour votre retour rapide.\n"
    )
    res_diff = comparer_textes(orig, modifiee)
    assert res_diff.disponible is True
    assert res_diff.mode == "detaille"
    assert res_diff.nb_paragraphes_identiques == 1
    assert res_diff.nb_paragraphes_modifies >= 1
    assert res_diff.total_changements >= 2
    assert 'class="diff-mot-suppr"' in res_diff.html_diff
    assert 'class="diff-mot-ajout"' in res_diff.html_diff
    assert "style=" not in res_diff.html_diff


def test_comparateur_protection_xss_et_plafonds_gros_documents() -> None:
    """Garantit l'échappement XSS strict et la rapidité sur de très gros documents."""
    orig_xss = "Clause initiale <script>alert('orig')</script>."
    rest_xss = "Clause modifiée <img src=x onerror=alert('rest')>."
    res_xss = comparer_textes(orig_xss, rest_xss)
    assert "<script>" not in res_xss.html_diff
    assert "<img " not in res_xss.html_diff
    assert "&lt;script&gt;" in res_xss.html_diff
    assert "&lt;img " in res_xss.html_diff

    # Document long (~160 Ko) -> mode paragraphes rapide (< 1 s)
    bloc = "Paragraphe synthétique de contrôle pour la montée en charge administrative. " * 4
    doc_long_orig = "\n\n".join(f"Section {i} : {bloc}" for i in range(450))
    doc_long_rest = doc_long_orig.replace("Section 10 :", "Section 10 modifiée :")
    t0 = time.monotonic()
    res_long = comparer_textes(doc_long_orig, doc_long_rest)
    duree = time.monotonic() - t0
    assert res_long.disponible is True
    assert res_long.mode == "paragraphes"
    assert res_long.nb_paragraphes_modifies == 1
    assert duree < 2.0

    # Document hors plafond (> 400 Ko) -> tronqué proprement sans blocage
    doc_geant = "A" * 450_000
    res_geant = comparer_textes(doc_geant, doc_geant + "B")
    assert res_geant.disponible is False
    assert res_geant.mode == "tronque"
    assert "très volumineux" in res_geant.message_info


def test_crypto_partagee_un_seul_pbkdf2_et_resilience_reference_invalide(monkeypatch) -> None:
    """Vérifie 1 seul PBKDF2HMAC à l'étape 3 et 1 seul à l'étape 4, sans texte clair."""
    appels = {"nb": 0}
    original_deriver = chiffrement.deriver_cle_depuis_mot_de_passe

    def _compter(mot_de_passe: str, sel: bytes) -> bytes:
        appels["nb"] += 1
        return original_deriver(mot_de_passe, sel)

    monkeypatch.setattr(chiffrement, "deriver_cle_depuis_mot_de_passe", _compter)

    texte = (
        "Courrier adressé à Mme Camille Valmont (camille.valmont@exemple.fr) "
        "pour instruction initiale."
    )
    empreinte = hashlib.sha256(texte.encode("utf-8")).hexdigest()
    res_pseudo = pseudonymiser_texte(
        texte=texte,
        mot_de_passe="MotDePasseTest2026!",
        empreinte_document=empreinte,
        nom_document="courrier.txt",
    )
    assert appels["nb"] == 1
    assert res_pseudo.texte_reference_chiffre != b""
    assert b"Camille Valmont" not in res_pseudo.texte_reference_chiffre
    assert b"camille.valmont" not in res_pseudo.texte_reference_chiffre

    reponse_ia = res_pseudo.texte_pseudonymise.replace("instruction initiale", "validation finale")
    res_rest, comp = restaurer_texte_avec_comparaison(
        reponse_ia,
        res_pseudo.mapping_chiffre,
        "MotDePasseTest2026!",
        texte_reference_chiffre=res_pseudo.texte_reference_chiffre,
    )
    assert appels["nb"] == 2
    assert "Mme Camille Valmont" in res_rest.texte_restaure
    assert len(res_rest.plages_restaurees) == 2
    assert comp is not None
    assert comp.disponible is True
    assert comp.nb_paragraphes_modifies == 1

    # Un jeton de référence altéré ne doit pas bloquer la restauration des données.
    res_secours, comp_invalide = restaurer_texte_avec_comparaison(
        reponse_ia,
        res_pseudo.mapping_chiffre,
        "MotDePasseTest2026!",
        texte_reference_chiffre=b"jeton-altere-invalide",
    )
    assert res_secours.texte_restaure == res_rest.texte_restaure
    assert comp_invalide is None


def test_surlignage_exact_sans_faux_positif_markdown_et_xss() -> None:
    """Surligne uniquement les valeurs réinjectées, gère Markdown/multiligne et bloque XSS."""
    texte_orig = "Client : M. Jean-Luc Moreau. Ref : <script>x</script>."
    empreinte = hashlib.sha256(texte_orig.encode("utf-8")).hexdigest()
    res_pseudo = pseudonymiser_texte(
        texte=texte_orig,
        mot_de_passe="MotDePasseTest2026!",
        empreinte_document=empreinte,
        nom_document="note.txt",
        termes_manuels=["<script>x</script>"],
    )
    # L'IA répète un nom hors balise + garde une balise dans du gras Markdown + la balise XSS
    ph_nom = next(ph for ph in res_pseudo.entites_uniques.values() if ph[0] == "NOM_COMPLET")[1]
    ph_xss = next(ph for ph in res_pseudo.entites_uniques.values() if ph[0] == "TERME_MANUEL")[1]
    reponse_ia = f"Note pour **{ph_nom}** (copie brute M. Jean-Luc Moreau) et {ph_xss}."

    res_rest, _ = restaurer_texte_avec_comparaison(
        reponse_ia,
        res_pseudo.mapping_chiffre,
        "MotDePasseTest2026!",
    )
    html_apercu = rendre_apercu_restaure_html(
        res_rest.texte_restaure,
        plages_restaurees=res_rest.plages_restaurees,
    )
    # Exactement 2 <mark> (les 2 balises), pas de 3e sur l'occurrence hors balise.
    assert html_apercu.count('<mark class="donnee-restauree') == 2
    assert "<strong><mark class=\"donnee-restauree" in html_apercu
    assert "<script>" not in html_apercu
    assert "&lt;script&gt;x&lt;/script&gt;" in html_apercu
    assert "style=" not in html_apercu


def test_tableur_ne_genere_pas_de_texte_reference_chiffre() -> None:
    """Le comparateur de modifications texte est désactivé sur les tableurs."""
    doc_tab = construire_document_depuis_texte("Nom;Email\nCamille Valmont;c@exemple.fr", "t.csv")
    doc_tab = doc_tab.model_copy(
        update={
            "format_source": "csv",
            "colonnes_tableur": ["Nom", "Email"],
            "lignes_tableur": [{"Nom": "Camille Valmont", "Email": "c@exemple.fr"}],
        }
    )
    res = pseudonymiser_tableur(
        document=doc_tab,
        colonnes_a_masquer=["Nom", "Email"],
        mot_de_passe="MotDePasseTest2026!",
    )
    assert res.texte_reference_chiffre == b""


def test_parcours_http_etape_3_vers_4_affiche_onglet_modifications_et_surlignage() -> None:
    """Valide de bout en bout le transit chiffré, l'onglet Modifications et le mode solo."""
    texte_source = (
        "Objet : Convention commune\n\n"
        "Mme Camille Valmont (camille.valmont@exemple.fr) demande une relecture initiale."
    )
    doc = construire_document_depuis_texte(texte_source, "convention.txt")
    doc_b64 = encoder_document(doc)

    with TestClient(creer_application()) as client:
        r_pseudo = client.post(
            "/pseudonymiser",
            data={
                "document_json_b64": doc_b64,
                "mode_cle": "fichier",
                "mot_de_passe": "MotDePasseTest2026!",
                "responsable": "Service juridique / DPO",
                "finalite": "Relecture de convention",
                "valeurs_exclues_json": "[]",
            },
        )
        assert r_pseudo.status_code == 200
        assert 'name="texte_reference_chiffre_b64"' in r_pseudo.text
        # Aucune valeur en clair dans le champ caché de référence chiffrée
        m_ref = re.search(
            r'name="texte_reference_chiffre_b64"[^>]*value="([^"]+)"',
            r_pseudo.text,
        )
        m_map = re.search(r'name="mapping_chiffre_b64"[^>]*value="([^"]+)"', r_pseudo.text)
        m_txt = re.search(
            r'<textarea[^>]*id="texte_pseudonymise_sortie"[^>]*>(.*?)</textarea>',
            r_pseudo.text,
            re.DOTALL,
        )
        assert m_ref and m_map and m_txt
        assert b"Camille Valmont" not in base64.b64decode(m_ref.group(1))

        # Réponse IA modifiant un mot en gardant les repères
        reponse_ia = m_txt.group(1).replace("relecture initiale", "validation définitive")

        # 1. Parcours complet avec texte de référence chiffré -> onglet Modifications + surlignage
        r_rest = client.post(
            "/restaurer",
            data={
                "texte_reponse_ia": reponse_ia,
                "mot_de_passe": "MotDePasseTest2026!",
                "mapping_chiffre_b64": m_map.group(1),
                "texte_reference_chiffre_b64": m_ref.group(1),
            },
        )
        assert r_rest.status_code == 200
        assert "Modifications " in r_rest.text
        assert 'data-toggle-surlignage="' in r_rest.text
        assert 'data-filtre-diff="' in r_rest.text
        assert 'class="donnee-restauree' in r_rest.text
        assert 'class="diff-mot-suppr"' in r_rest.text
        assert 'class="diff-mot-ajout"' in r_rest.text
        assert "Camille Valmont" in r_rest.text

        # 2. Onglet Restaurer seul (sans texte_reference_chiffre_b64) -> pas d'onglet Modifications
        r_solo = client.post(
            "/restaurer",
            data={
                "texte_reponse_ia": reponse_ia,
                "mot_de_passe": "MotDePasseTest2026!",
                "mapping_chiffre_b64": m_map.group(1),
            },
        )
        assert r_solo.status_code == 200
        assert 'data-filtre-diff="' not in r_solo.text
        assert "badge-onglet-diff" not in r_solo.text
        assert 'class="donnee-restauree' in r_solo.text

        # 3. Base64 corrompu sur texte_reference_chiffre_b64 -> restauration toujours OK (tolérant)
        r_b64_corrompu = client.post(
            "/restaurer",
            data={
                "texte_reponse_ia": reponse_ia,
                "mot_de_passe": "MotDePasseTest2026!",
                "mapping_chiffre_b64": m_map.group(1),
                "texte_reference_chiffre_b64": "%%%base64-invalide%%%",
            },
        )
        assert r_b64_corrompu.status_code == 200
        assert "alerte-erreur" not in r_b64_corrompu.text
        assert "Camille Valmont" in r_b64_corrompu.text
        assert "badge-onglet-diff" not in r_b64_corrompu.text


def test_pdf_email_casse_sur_deux_lignes_ne_cree_pas_de_faux_diff() -> None:
    """Un email PDF recollé par pretraiter_texte_casse ne doit pas générer de faux diff."""
    texte_pdf_casse = "Merci de contacter camille.valmont\n@exemple.fr avant vendredi."
    empreinte = hashlib.sha256(texte_pdf_casse.encode("utf-8")).hexdigest()
    res_pseudo = pseudonymiser_texte(
        texte=texte_pdf_casse,
        mot_de_passe="MotDePasseTest2026!",
        empreinte_document=empreinte,
        nom_document="courrier.pdf",
    )
    res_rest, comp = restaurer_texte_avec_comparaison(
        res_pseudo.texte_pseudonymise,
        res_pseudo.mapping_chiffre,
        "MotDePasseTest2026!",
        texte_reference_chiffre=res_pseudo.texte_reference_chiffre,
    )
    assert "camille.valmont@exemple.fr" in res_rest.texte_restaure
    assert comp is not None
    assert comp.total_changements == 0


def test_parcours_http_mode_rapide_et_emplacement_toggle_surlignage() -> None:
    """Valide le mode aller-retour rapide et le placement du toggle dans le panneau aperçu."""
    texte_source = "Dossier suivi par M. Jean-Luc Moreau pour avis initial."
    doc = construire_document_depuis_texte(texte_source, "note.txt")
    doc_b64 = encoder_document(doc)
    cle_ephemere = "CleSessionRapideAleatoire2026XYZ"

    with TestClient(creer_application()) as client:
        r_pseudo = client.post(
            "/pseudonymiser",
            data={
                "document_json_b64": doc_b64,
                "mode_cle": "rapide",
                "mot_de_passe": cle_ephemere,
                "responsable": "Service juridique / DPO",
                "finalite": "Relecture rapide",
                "valeurs_exclues_json": "[]",
            },
        )
        assert r_pseudo.status_code == 200
        m_ref = re.search(
            r'name="texte_reference_chiffre_b64"[^>]*value="([^"]+)"',
            r_pseudo.text,
        )
        m_map = re.search(r'name="mapping_chiffre_b64"[^>]*value="([^"]+)"', r_pseudo.text)
        m_txt = re.search(
            r'<textarea[^>]*id="texte_pseudonymise_sortie"[^>]*>(.*?)</textarea>',
            r_pseudo.text,
            re.DOTALL,
        )
        assert m_ref and m_map and m_txt

        reponse_ia = m_txt.group(1).replace("avis initial", "avis favorable")
        r_rest = client.post(
            "/restaurer",
            data={
                "texte_reponse_ia": reponse_ia,
                "mot_de_passe": cle_ephemere,
                "mapping_chiffre_b64": m_map.group(1),
                "texte_reference_chiffre_b64": m_ref.group(1),
            },
        )
        assert r_rest.status_code == 200
        assert "Jean-Luc Moreau" in r_rest.text
        assert "Modifications " in r_rest.text
        # Le toggle de surlignage doit se trouver dans le panneau aperçu (après role="tablist").
        pos_tablist = r_rest.text.find('role="tablist"')
        pos_panneau_apercu = r_rest.text.find('id="vue_rest_apercu_')
        pos_toggle = r_rest.text.find('data-toggle-surlignage="')
        assert pos_tablist != -1 and pos_panneau_apercu > pos_tablist
        assert pos_toggle > pos_panneau_apercu
