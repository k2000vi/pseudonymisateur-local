"""Tests d'intégration HTTP de l'application FastHTML (cycle complet + sécurité).

Toutes les données utilisées sont 100 % synthétiques.
"""

from __future__ import annotations

import html
import io
import json
import re

import openpyxl
from docx import Document
from starlette.testclient import TestClient

from pseudonymisateur.app import creer_application

MDP = "MotDePasse!WebTest2026"


def _extraire_champ_cache(contenu_html: str, nom: str) -> str:
    """Extrait la valeur d'un champ caché `<input name="..." value="..."|'...'>`."""
    motifs = (
        rf'name="{re.escape(nom)}"[^>]*value="([^"]*)"',
        rf"name=\"{re.escape(nom)}\"[^>]*value='([^']*)'",
        rf'value="([^"]*)"[^>]*name="{re.escape(nom)}"',
        rf"value='([^']*)'[^>]*name=\"{re.escape(nom)}\"",
    )
    for motif in motifs:
        match = re.search(motif, contenu_html)
        if match is not None:
            return html.unescape(match.group(1))
    raise AssertionError(f"Champ caché {nom!r} introuvable dans le HTML.")


def _generer_pdf_vide_minimal() -> bytes:
    """Génère un PDF 1.4 valide sans texte pour simuler un PDF scanné (image)."""
    objets = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>\nendobj\n",
    ]
    sortie = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objets:
        offsets.append(len(sortie))
        sortie.extend(obj)
    pos_xref = len(sortie)
    sortie.extend(f"xref\n0 {len(objets) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        sortie.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    sortie.extend(
        f"trailer\n<< /Size {len(objets) + 1} /Root 1 0 R >>\n"
        f"startxref\n{pos_xref}\n%%EOF\n".encode("ascii")
    )
    return bytes(sortie)


def test_accueil_sante_assets_et_entetes_securite_sans_cdn() -> None:
    """Vérifie le lifespan ASGI (startup/shutdown), l'accueil, /sante et les en-têtes OWASP."""
    with TestClient(creer_application()) as client:
        resp_sante = client.get("/sante")
        assert resp_sante.status_code == 200
        assert resp_sante.json()["statut"] == "ok"

        resp_accueil = client.get("/")
        assert resp_accueil.status_code == 200
        corps = resp_accueil.text
        assert "Pseudonymisateur Local" in corps
        assert "/static/logo.png" in corps
        assert "frise-etapes" in corps
        assert 'aria-current="step"' in corps
        assert 'data-ecran-etape="1"' in corps
        assert 'id="zone-alerte-parcours"' in corps
        assert "options-avancees" in corps
        assert "data-mode-ui" not in corps
        # Fonctionnement 100 % hors-ligne : zéro URL externe / CDN dans le HTML.
        assert "http://" not in corps
        assert "https://" not in corps

        # En-têtes de sécurité OWASP
        assert resp_accueil.headers["x-content-type-options"] == "nosniff"
        assert resp_accueil.headers["x-frame-options"] == "DENY"
        assert resp_accueil.headers["referrer-policy"] == "same-origin"
        assert resp_accueil.headers["cache-control"] == "no-store"
        assert "default-src 'none'" in resp_accueil.headers["content-security-policy"]

        assert client.get("/favicon.ico").status_code == 204
        assert client.get("/static/style.css").status_code == 200
        resp_js = client.get("/static/app.js")
        assert resp_js.status_code == 200
        assert 'setAttribute("style"' not in resp_js.text
        assert "setAttribute('style'" not in resp_js.text
        resp_logo = client.get("/static/logo.png")
        assert resp_logo.status_code == 200
        assert resp_logo.headers["content-type"] == "image/png"
        assert resp_logo.content.startswith(b"\x89PNG")
        assert client.get("/static/inexistant.css").status_code == 404
    assert client.get("/pyproject.toml").status_code == 404


def test_protection_csrf_bloque_requetes_cross_site() -> None:
    """Vérifie le rejet en 403 des requêtes POST cross-site et l'acceptation same-origin."""
    client = TestClient(creer_application())

    r_fetch_site = client.post(
        "/analyser",
        data={"texte_brut": "Test"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert r_fetch_site.status_code == 403

    r_origin_tiers = client.post(
        "/analyser",
        data={"texte_brut": "Test"},
        headers={"Origin": "https://site-malveillant.invalid"},
    )
    assert r_origin_tiers.status_code == 403

    r_origin_null = client.post(
        "/analyser",
        data={"texte_brut": "Test"},
        headers={"Origin": "null"},
    )
    assert r_origin_null.status_code == 403

    # Origin: null doit rester bloqué si Sec-Fetch-Site n'est pas strictement same-origin
    for site_refuse in ("cross-site", "same-site", "none"):
        r_refuse = client.post(
            "/analyser",
            data={"texte_brut": "Test"},
            headers={"Sec-Fetch-Site": site_refuse, "Origin": "null"},
        )
        assert r_refuse.status_code == 403

    r_same_origin = client.post(
        "/analyser",
        data={"texte_brut": "Texte légitime pour test."},
        headers={"Sec-Fetch-Site": "same-origin", "Origin": "http://testserver"},
    )
    assert r_same_origin.status_code == 200

    # Formulaire natif same-origin envoyant Origin: null avec Sec-Fetch-Site: same-origin -> OK
    r_form_natif = client.post(
        "/analyser",
        data={"texte_brut": "Texte formulaire natif."},
        headers={"Sec-Fetch-Site": "same-origin", "Origin": "null"},
    )
    assert r_form_natif.status_code == 200


def test_cycle_complet_texte_revue_telechargements_et_restauration() -> None:
    """Vérifie tout le workflow : analyser -> revue -> pseudonymiser -> exports -> restaurer."""
    client = TestClient(creer_application())
    texte = (
        "Projet HorizonAlpha : Mme Camille Valmont (camille.valmont@exemple.invalid) "
        "valide un montant de 1500 € et le téléphone 06 00 00 00 00."
    )

    # 1. Analyse initiale (doit retourner un fragment pur sans wrapper <html>)
    r_analyse = client.post("/analyser", data={"texte_brut": texte})
    assert r_analyse.status_code == 200
    assert "<html" not in r_analyse.text.lower()
    assert "FastHTML page" not in r_analyse.text
    assert "Étape 2 - Revue humaine" in r_analyse.text
    assert "camille.valmont@exemple.invalid" in r_analyse.text
    assert 'data-valeur-entite="camille.valmont@exemple.invalid"' in r_analyse.text
    assert 'id="barre-selection-manuel"' in r_analyse.text
    assert 'data-mode-cle-radio="rapide"' in r_analyse.text
    assert 'id="finalite_choix"' in r_analyse.text
    assert 'data-generer-mdp="mot_de_passe"' in r_analyse.text
    assert 'id="filtre-recherche-entites"' in r_analyse.text
    assert 'id="filtre-categorie-entites"' in r_analyse.text

    doc_b64 = _extraire_champ_cache(r_analyse.text, "document_json_b64")
    toutes_json = _extraire_champ_cache(r_analyse.text, "toutes_entites_json")
    toutes_valeurs = json.loads(toutes_json)
    # On simule le décochage du téléphone lors de la revue humaine.
    conservees = [v for v in toutes_valeurs if v != "06 00 00 00 00"]

    # 2. Pseudonymisation avec terme manuel + exclusion revue humaine
    r_pseudo = client.post(
        "/pseudonymiser",
        data={
            "document_json_b64": doc_b64,
            "mot_de_passe": MDP,
            "responsable": "Service Data",
            "finalite": "Synthèse interne",
            "termes_manuels": "HorizonAlpha",
            "toutes_entites_json": toutes_json,
            "entites_conservees": conservees,
        },
    )
    assert r_pseudo.status_code == 200
    assert "Étape 3 - Texte pseudonymisé" in r_pseudo.text
    assert 'data-ecran-etape="3"' in r_pseudo.text
    assert 'data-ecran-etape="4"' in r_pseudo.text
    assert 'data-aller-etape="4"' in r_pseudo.text
    assert "feuille-apercu" in r_pseudo.text
    assert "pastille-masquee" in r_pseudo.text
    assert "inclure_consigne_ia" in r_pseudo.text
    assert "Camille Valmont" not in r_pseudo.text
    assert "camille.valmont@exemple.invalid" not in r_pseudo.text
    assert "HorizonAlpha" not in r_pseudo.text
    assert "06 00 00 00 00" in r_pseudo.text

    mapping_b64 = _extraire_champ_cache(r_pseudo.text, "mapping_chiffre_b64")
    rapport_b64 = _extraire_champ_cache(r_pseudo.text, "rapport_json_b64")
    contenu_pseudo_b64 = _extraire_champ_cache(r_pseudo.text, "contenu_b64")

    # 2b. Téléchargement Word (.docx) pseudonymisé neuf purgé de métadonnées
    r_docx = client.post(
        "/telecharger/document/docx",
        data={
            "contenu_b64": contenu_pseudo_b64,
            "nom_document": "courrier.pdf",
            "variante": "pseudonymise",
        },
    )
    assert r_docx.status_code == 200
    assert 'filename="courrier-pseudonymise.docx"' in r_docx.headers["content-disposition"]
    doc_pseudo = Document(io.BytesIO(r_docx.content))
    assert doc_pseudo.core_properties.author == ""
    texte_docx_pseudo = "\n".join(p.text for p in doc_pseudo.paragraphs)
    assert "Camille Valmont" not in texte_docx_pseudo
    assert "[[NOM_COMPLET_001]]" in texte_docx_pseudo

    match_txt = re.search(
        r'id="texte_pseudonymise_sortie"[^>]*>(.*?)</textarea>',
        r_pseudo.text,
        re.DOTALL,
    )
    assert match_txt is not None
    texte_pseudo = html.unescape(match_txt.group(1))

    # 3. Téléchargement du fichier clé .mapping.enc
    r_map = client.post(
        "/telecharger/mapping",
        data={"mapping_chiffre_b64": mapping_b64, "nom_document": "courrier.pdf"},
    )
    assert r_map.status_code == 200
    assert 'attachment; filename="courrier.mapping.enc"' in r_map.headers["content-disposition"]
    fichier_enc = r_map.content
    assert b"Camille Valmont" not in fichier_enc

    # 4. Téléchargement des rapports RGPD (HTML & Markdown) : 0 donnée personnelle !
    for fmt in ("html", "md"):
        r_rgpd = client.post(
            f"/telecharger/rapport/{fmt}",
            data={"rapport_json_b64": rapport_b64},
        )
        assert r_rgpd.status_code == 200
        assert "Service Data" in r_rgpd.text
        assert "Camille Valmont" not in r_rgpd.text
        assert "camille.valmont@exemple.invalid" not in r_rgpd.text
        assert "HorizonAlpha" not in r_rgpd.text
        if fmt == "html":
            assert "#0f056b" in r_rgpd.text
            assert "#37b0c6" in r_rgpd.text

    # 5. Restauration en réimportant le fichier .mapping.enc téléchargé
    fichier_upload = ("courrier.mapping.enc", fichier_enc, "application/octet-stream")
    r_rest = client.post(
        "/restaurer",
        data={"texte_reponse_ia": f"Résumé IA : {texte_pseudo}", "mot_de_passe": MDP},
        files={"fichier_mapping": fichier_upload},
    )
    assert r_rest.status_code == 200
    assert "Parcours terminé" in r_rest.text
    assert 'data-nouveau-document="1"' in r_rest.text
    assert "data-copier-riche-id=" in r_rest.text
    assert "Mme Camille Valmont" in r_rest.text
    contenu_rest_b64 = _extraire_champ_cache(r_rest.text, "contenu_b64")
    r_docx_rest = client.post(
        "/telecharger/document/docx",
        data={
            "contenu_b64": contenu_rest_b64,
            "nom_document": "document",
            "variante": "restaure",
        },
    )
    assert r_docx_rest.status_code == 200
    assert 'filename="document-restaure.docx"' in r_docx_rest.headers["content-disposition"]
    doc_rest = Document(io.BytesIO(r_docx_rest.content))
    assert any("Mme Camille Valmont" in p.text for p in doc_rest.paragraphs)
    assert "camille.valmont@exemple.invalid" in r_rest.text
    assert "HorizonAlpha" in r_rest.text

    # 6. Restauration avec mauvais mot de passe
    r_err = client.post(
        "/restaurer",
        data={"texte_reponse_ia": texte_pseudo, "mot_de_passe": "MauvaisMdp2026"},
        files={"fichier_mapping": fichier_upload},
    )
    assert r_err.status_code == 200
    assert "mot de passe incorrect" in r_err.text


def test_cycle_upload_csv_pdf_scan_gros_texte_et_rejets_owasp() -> None:
    """Vérifie CSV par colonnes, PDF scanné, champ > 1 Mo, erreurs FR et rejets OWASP."""
    client = TestClient(creer_application())
    contenu_csv = "Agent;Commune;Note\nCamille Valmont;Commune A;RAS\n".encode("utf-8-sig")

    r_analyse = client.post(
        "/analyser",
        files={"fichier": ("suivi.csv", contenu_csv, "text/csv")},
    )
    assert r_analyse.status_code == 200
    assert "Mode tableur détecté" in r_analyse.text
    assert 'data-colonne-toggle="0"' in r_analyse.text
    assert 'data-colonne-index="0"' in r_analyse.text
    doc_b64 = _extraire_champ_cache(r_analyse.text, "document_json_b64")

    # Responsable/finalité vide -> message explicite en français (jamais trace anglaise Pydantic)
    r_rgpd_vide = client.post(
        "/pseudonymiser",
        data={
            "document_json_b64": doc_b64,
            "mot_de_passe": MDP,
            "responsable": "   ",
            "finalite": "",
        },
    )
    assert "Veuillez renseigner le responsable et la finalité" in r_rgpd_vide.text

    r_pseudo = client.post(
        "/pseudonymiser",
        data={
            "document_json_b64": doc_b64,
            "colonnes_a_masquer": ["Agent"],
            "activer_detection_auto": "1",
            "mot_de_passe": MDP,
            "responsable": "Direction générale",
            "finalite": "Analyse tableau",
        },
    )
    assert r_pseudo.status_code == 200
    assert "table-apercu table-excel" in r_pseudo.text
    assert "[[COL_AGENT_001]]" in r_pseudo.text
    assert "Camille Valmont" not in r_pseudo.text
    contenu_xlsx_b64 = _extraire_champ_cache(r_pseudo.text, "contenu_b64")
    r_xlsx = client.post(
        "/telecharger/document/xlsx",
        data={
            "contenu_b64": contenu_xlsx_b64,
            "nom_document": "suivi.csv",
            "variante": "pseudonymise",
        },
    )
    assert r_xlsx.status_code == 200
    assert 'filename="suivi-pseudonymise.xlsx"' in r_xlsx.headers["content-disposition"]
    wb = openpyxl.load_workbook(io.BytesIO(r_xlsx.content))
    ws = wb.active
    assert ws is not None
    assert ws["A2"].value == "[[COL_AGENT_001]]"
    assert wb.properties.creator in {"", None}

    # PDF scanné (image sans texte natif) -> alerte dédiée
    r_scan = client.post(
        "/analyser",
        files={"fichier": ("scan.pdf", _generer_pdf_vide_minimal(), "application/pdf")},
    )
    assert r_scan.status_code == 200
    assert "PDF scanné (image) détecté" in r_scan.text

    # Texte > 1 Mo (dépasse le défaut 1 Mo de Starlette multipart) -> accepté proprement
    gros_texte = ("Ligne technique générique de test sans donnée sensible.\n") * 22_000
    assert len(gros_texte.encode("utf-8")) > 1024 * 1024
    r_gros = client.post("/analyser", data={"texte_brut": gros_texte})
    assert r_gros.status_code == 200
    assert "Étape 2 - Revue humaine" in r_gros.text

    # Rejet d'un faux PDF (signature binaire invalide)
    r_faux_pdf = client.post(
        "/analyser",
        files={"fichier": ("piege.pdf", b"<html>pas un pdf</html>", "application/pdf")},
    )
    assert r_faux_pdf.status_code == 200
    assert "%PDF-" in r_faux_pdf.text

    # Rejet soumission vide, format rapport/document invalide et document corrompu
    assert "Veuillez sélectionner un fichier" in client.post("/analyser", data={}).text
    assert client.post("/telecharger/rapport/exe", data={}).status_code == 400
    assert client.post("/telecharger/document/exe", data={}).status_code == 400
    r_docx_invalide = client.post(
        "/telecharger/document/docx",
        data={"contenu_b64": "invalide"},
    )
    assert r_docx_invalide.status_code == 400
    assert "invalides ou corrompues" in client.post(
        "/pseudonymiser",
        data={
            "document_json_b64": "invalide!!!",
            "mot_de_passe": MDP,
            "responsable": "Direction générale",
            "finalite": "Test",
        },
    ).text


def test_mode_aller_retour_rapide_masque_telechargement_cle_et_restaure() -> None:
    """Vérifie le mode clé éphémère (aller-retour immédiat) et sa restauration."""
    client = TestClient(creer_application())
    r_an = client.post(
        "/analyser",
        data={"texte_brut": "Contact : Mme Camille Valmont (camille.valmont@exemple.invalid)."},
    )
    doc_b64 = _extraire_champ_cache(r_an.text, "document_json_b64")
    cle_ephemere = "CleSessionEphemereAleatoire256BitsTest"

    r_pseudo = client.post(
        "/pseudonymiser",
        data={
            "document_json_b64": doc_b64,
            "mode_cle": "rapide",
            "mot_de_passe": cle_ephemere,
            "responsable": "Service juridique",
            "finalite": "Synthèse ou résumé de document",
        },
    )
    assert r_pseudo.status_code == 200
    assert "Aller-retour rapide actif" in r_pseudo.text
    assert 'data-mode-cle="rapide"' in r_pseudo.text
    assert "/telecharger/mapping" not in r_pseudo.text
    # La clé éphémère ne doit jamais être réinjectée dans le HTML rendu.
    assert cle_ephemere not in r_pseudo.text

    mapping_b64 = _extraire_champ_cache(r_pseudo.text, "mapping_chiffre_b64")
    match_txt = re.search(
        r'id="texte_pseudonymise_sortie"[^>]*>(.*?)</textarea>',
        r_pseudo.text,
        re.DOTALL,
    )
    assert match_txt is not None
    texte_pseudo = html.unescape(match_txt.group(1))

    r_rest = client.post(
        "/restaurer",
        data={
            "texte_reponse_ia": f"Réponse : {texte_pseudo}",
            "mapping_chiffre_b64": mapping_b64,
            "mot_de_passe": cle_ephemere,
        },
    )
    assert r_rest.status_code == 200
    assert "Mme Camille Valmont" in r_rest.text
    assert "camille.valmont@exemple.invalid" in r_rest.text

    # Restauration partielle (type résumé IA) -> repères non repris repliés dans <details>
    r_resume = client.post(
        "/restaurer",
        data={
            "texte_reponse_ia": "Résumé court : [[NOM_COMPLET_001]].",
            "mapping_chiffre_b64": mapping_b64,
            "mot_de_passe": cle_ephemere,
        },
    )
    assert r_resume.status_code == 200
    assert 'class="details-reperes"' in r_resume.text
    assert "non repris dans cette réponse" in r_resume.text
    assert "Mme Camille Valmont" in r_resume.text


def test_gros_formulaire_exclusions_json_et_plus_de_1000_champs() -> None:
    """Vérifie le support > 1 000 champs POST (gros documents 100 p.) et valeurs_exclues_json."""
    client = TestClient(creer_application())
    r_an = client.post(
        "/analyser",
        data={
            "texte_brut": (
                "Mme Camille Valmont (camille.valmont@exemple.invalid) — 06 00 00 00 00"
            )
        },
    )
    doc_b64 = _extraire_champ_cache(r_an.text, "document_json_b64")

    # 1. Mode compact JS : un seul champ valeurs_exclues_json
    r_compact = client.post(
        "/pseudonymiser",
        data={
            "document_json_b64": doc_b64,
            "valeurs_exclues_json": json.dumps(["06 00 00 00 00"]),
            "mode_cle": "rapide",
            "mot_de_passe": MDP,
            "responsable": "Service DPO",
            "finalite": "Synthèse",
        },
    )
    assert r_compact.status_code == 200
    assert "Camille Valmont" not in r_compact.text
    assert "06 00 00 00 00" in r_compact.text

    # 2. Soumission directe > 1 000 champs (vérifie l'absence de limite Starlette 1 000)
    entites_1200 = [f"val_{i}" for i in range(1200)] + ["camille.valmont@exemple.invalid"]
    r_1200 = client.post(
        "/pseudonymiser",
        data={
            "document_json_b64": doc_b64,
            "toutes_entites_json": json.dumps(["camille.valmont@exemple.invalid"]),
            "entites_conservees": entites_1200,
            "mot_de_passe": MDP,
            "responsable": "Service DPO",
            "finalite": "Test 1200 champs",
        },
    )
    assert r_1200.status_code == 200
    assert "Étape 3 - Texte pseudonymisé" in r_1200.text
