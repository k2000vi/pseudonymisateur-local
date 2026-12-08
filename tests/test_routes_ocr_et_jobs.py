"""Tests du gestionnaire de jobs OCR et des routes HTTP OCR / auto-OCR.

Toutes les données utilisées sont 100 % synthétiques (zéro donnée personnelle réelle).
"""

from __future__ import annotations

import io
import re
import time
from pathlib import Path

import pytest
from PIL import Image
from starlette.testclient import TestClient

from pseudonymisateur import config
from pseudonymisateur import gestionnaire_jobs as gj_module
from pseudonymisateur.app import creer_application
from pseudonymisateur.gestionnaire_jobs import GestionnaireJobsOCR, est_job_id_valide
from pseudonymisateur.ocr_compilateur import ErreurAnnulationOCR


def _pdf_image_bytes(nb_pages: int = 1) -> bytes:
    """Crée un PDF image valide minimal en mémoire (100 % synthétique)."""
    images = [Image.new("RGB", (200, 100), "white") for _ in range(nb_pages)]
    tampon = io.BytesIO()
    try:
        images[0].save(
            tampon,
            format="PDF",
            save_all=nb_pages > 1,
            append_images=images[1:],
        )
    finally:
        for img in images:
            img.close()
    return tampon.getvalue()


def _attendre_fin_job(gestionnaire: GestionnaireJobsOCR, job_id: str, timeout: float = 5.0) -> None:
    """Attend la fin d'un job asynchrone dans un test avec garde-fou temporel."""
    limite = time.monotonic() + timeout
    while time.monotonic() < limite:
        job = gestionnaire.obtenir_job(job_id)
        if job is None or job.statut in {"termine", "erreur"}:
            return
        time.sleep(0.02)
    raise AssertionError(f"Le job OCR {job_id} n'a pas terminé dans le délai imparti.")


def test_validation_job_id_et_ttl_purge(monkeypatch: pytest.MonkeyPatch) -> None:
    """Vérifie le format UUID, le cycle compilation mocké, le TTL et la limite mémoire."""
    assert est_job_id_valide("0123456789abcdef0123456789abcdef") is True
    assert est_job_id_valide("../etc/passwd") is False
    assert est_job_id_valide("trop-court") is False

    def faux_compilateur(
        chemins_pdfs: list[tuple[str, Path]],
        titre: str,
        callback_progression=None,
        est_annule=None,
    ) -> str:
        assert len(chemins_pdfs) == 1
        assert chemins_pdfs[0][1].is_file()
        assert est_annule is None or est_annule() is False
        if callback_progression:
            callback_progression(1, 1, "Page 1/1 analysée.")
        return f"# {titre}\n\nContact : camille.valmont@exemple.invalid\n"

    monkeypatch.setattr(gj_module, "compiler_pdfs_en_markdown", faux_compilateur)
    monkeypatch.setattr(gj_module, "ocr_disponible", lambda: True)

    gestionnaire = GestionnaireJobsOCR(max_workers=1, ttl_secondes=60, max_jobs_en_memoire=2)
    try:
        pdf = _pdf_image_bytes()
        job_id_1 = gestionnaire.soumettre_compilation([("scan1.pdf", pdf)], titre="Lot 1")
        _attendre_fin_job(gestionnaire, job_id_1)

        etat = gestionnaire.obtenir_job(job_id_1)
        assert etat is not None
        assert etat.statut == "termine"
        assert etat.pourcentage == 100
        assert etat.markdown_resultat is not None
        assert "camille.valmont@exemple.invalid" in etat.markdown_resultat
        # RGPD : aucune valeur personnelle ne doit apparaître dans les logs techniques du job.
        assert all("camille.valmont@exemple.invalid" not in ligne for ligne in etat.logs)

        # Éviction automatique des jobs terminés les plus anciens au-delà de max_jobs_en_memoire=2
        job_id_2 = gestionnaire.soumettre_compilation([("scan2.pdf", pdf)], titre="Lot 2")
        _attendre_fin_job(gestionnaire, job_id_2)
        job_id_3 = gestionnaire.soumettre_compilation([("scan3.pdf", pdf)], titre="Lot 3")
        _attendre_fin_job(gestionnaire, job_id_3)
        assert gestionnaire.obtenir_job(job_id_1) is None
        assert gestionnaire.obtenir_job(job_id_3) is not None

        # Expiration TTL forcée -> purge automatique
        with gestionnaire._verrou:
            gestionnaire._jobs[job_id_3].expire_a = time.monotonic() - 1.0
        assert gestionnaire.obtenir_job(job_id_3) is None

        # Suppression manuelle
        assert gestionnaire.supprimer_job(job_id_2) is True
        assert gestionnaire.supprimer_job(job_id_2) is False
    finally:
        gestionnaire.fermer()


def test_routes_ocr_compilation_telechargement_transfert_et_purge(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie le cycle complet onglet OCR -> statut -> .md -> transfert étape 2 -> purge."""
    monkeypatch.setattr(gj_module, "ocr_disponible", lambda: True)
    monkeypatch.setattr(
        gj_module,
        "compiler_pdfs_en_markdown",
        lambda chemins_pdfs, titre, callback_progression=None, est_annule=None: (
            f"# {titre}\n\n## {chemins_pdfs[0][0]}\n\n### Page 1\n\n"
            "Courrier de Mme Camille Valmont (camille.valmont@exemple.invalid)."
        ),
    )

    gestionnaire = GestionnaireJobsOCR(max_workers=1, ttl_secondes=120)
    app = creer_application(gestionnaire_jobs=gestionnaire)
    try:
        client = TestClient(app)

        # 1. Accueil & santé
        r_sante = client.get("/sante")
        assert r_sante.status_code == 200
        assert r_sante.json()["ocr_disponible"] is True

        r_accueil = client.get("/")
        assert r_accueil.status_code == 200
        assert 'action="/ocr/lancer"' in r_accueil.text
        assert "PDF scannés" in r_accueil.text
        assert "CDN" not in r_accueil.text
        assert "v0.2" not in r_accueil.text
        assert "activer_ocr_auto" in r_accueil.text

        # 2. Lancement multi-PDF
        pdf = _pdf_image_bytes()
        r_lancer = client.post(
            "/ocr/lancer",
            data={"titre": "Dossier Marche 2026"},
            files=[
                ("fichiers_pdf", ("piece1.pdf", pdf, "application/pdf")),
                ("fichiers_pdf", ("piece2.pdf", pdf, "application/pdf")),
            ],
        )
        assert r_lancer.status_code == 200
        match_poll = re.search(r'data-ocr-poll="/ocr/statut/([0-9a-f]{32})"', r_lancer.text)
        if match_poll is not None:
            job_id = match_poll.group(1)
            assert "<progress" in r_lancer.text
            # Zéro style inline (compatibilité CSP stricte style-src 'self')
            assert 'style="' not in r_lancer.text
        else:
            match_dl = re.search(r'href="/ocr/telecharger/([0-9a-f]{32})"', r_lancer.text)
            assert match_dl is not None
            job_id = match_dl.group(1)

        _attendre_fin_job(gestionnaire, job_id)

        # 3. Statut terminé
        r_statut = client.get(f"/ocr/statut/{job_id}")
        assert r_statut.status_code == 200
        assert "Extraction terminée" in r_statut.text
        assert f'href="/ocr/telecharger/{job_id}"' in r_statut.text
        assert f'data-ocr-vers-pseudo="/ocr/vers-pseudonymiseur/{job_id}"' in r_statut.text
        assert 'style="' not in r_statut.text

        # 4. Téléchargement Markdown
        r_md = client.get(f"/ocr/telecharger/{job_id}")
        assert r_md.status_code == 200
        assert r_md.headers["content-type"].startswith("text/markdown")
        assert "attachment;" in r_md.headers["content-disposition"]
        assert "# Dossier Marche 2026" in r_md.text

        # 5. Transfert 1 clic vers le Pseudonymiseur (Étape 2 Revue humaine)
        r_vers = client.post(f"/ocr/vers-pseudonymiseur/{job_id}")
        assert r_vers.status_code == 200
        assert 'data-etape-rendue="2"' in r_vers.text
        assert "Étape 2 - Revue humaine" in r_vers.text
        assert "camille.valmont@exemple.invalid" in r_vers.text
        assert "Direction générale" in r_vers.text
        assert "Service juridique / DPO" in r_vers.text
        assert "Direction informatique (DSI)" in r_vers.text
        assert "Ressources humaines" in r_vers.text
        assert "Service finances et achats" in r_vers.text
        assert "ChatGPT" not in r_accueil.text
        assert "une IA externe" in r_accueil.text

        # 6. Purge mémoire immédiate
        r_purge = client.post(f"/ocr/purger/{job_id}")
        assert r_purge.status_code == 200
        assert "effacé de la mémoire" in r_purge.text
        assert client.get(f"/ocr/telecharger/{job_id}").status_code == 404
    finally:
        gestionnaire.fermer()


def test_auto_ocr_depuis_etape_1_bascule_etape_2_et_securite_csrf(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie le bouton auto-OCR sur PDF scanné, la bascule étape 2 et l'anti-CSRF."""
    monkeypatch.setattr(gj_module, "ocr_disponible", lambda: True)
    monkeypatch.setattr(
        gj_module,
        "extraire_texte_pdf_scanne",
        lambda _chemin, callback_progression=None, est_annule=None: (
            "Attestation transmise par M. Lucas Martin (lucas.martin@exemple.invalid)."
        ),
    )

    gestionnaire = GestionnaireJobsOCR(max_workers=1, ttl_secondes=120)
    app = creer_application(gestionnaire_jobs=gestionnaire)
    try:
        client = TestClient(app)
        pdf_scan = _pdf_image_bytes()

        # 1. Sans option auto-OCR : l'alerte propose le bouton en 1 clic
        r_scan = client.post(
            "/analyser",
            files={"fichier": ("scan_courrier.pdf", pdf_scan, "application/pdf")},
        )
        assert r_scan.status_code == 200
        assert 'data-lancer-ocr-scan="1"' in r_scan.text

        # 2. Lancement via POST /ocr/analyser-scan -> polling OU Étape 2 immédiate (anti-race)
        r_auto = client.post(
            "/ocr/analyser-scan",
            files={"fichier": ("scan_courrier.pdf", pdf_scan, "application/pdf")},
        )
        assert r_auto.status_code == 200
        match_poll = re.search(r'data-ocr-poll="/ocr/statut/([0-9a-f]{32})"', r_auto.text)
        if match_poll is not None:
            job_id = match_poll.group(1)
            _attendre_fin_job(gestionnaire, job_id)
            r_etape2 = client.get(f"/ocr/statut/{job_id}")
            assert r_etape2.status_code == 200
            html_etape2 = r_etape2.text
            assert gestionnaire.obtenir_job(job_id) is None
        else:
            html_etape2 = r_auto.text
        assert 'data-etape-rendue="2"' in html_etape2
        assert "lucas.martin@exemple.invalid" in html_etape2

        # 3. Option avancée activer_ocr_auto=1 sur /analyser -> suivi OCR ou Étape 2 directe
        r_direct = client.post(
            "/analyser",
            data={"activer_ocr_auto": "1"},
            files={"fichier": ("scan_auto.pdf", pdf_scan, "application/pdf")},
        )
        assert r_direct.status_code == 200
        assert ("data-ocr-poll=" in r_direct.text) or ('data-etape-rendue="2"' in r_direct.text)

        # 4. Rejets sécurité OWASP : non-PDF, faux magic bytes, job_id invalide, CSRF 403
        r_faux = client.post(
            "/ocr/lancer",
            files=[("fichiers_pdf", ("faux.pdf", b"pas un pdf", "application/pdf"))],
        )
        assert r_faux.status_code == 200
        assert "%PDF-" in r_faux.text

        r_ext = client.post(
            "/ocr/lancer",
            files=[("fichiers_pdf", ("note.csv", b"a;b\n1;2\n", "text/csv"))],
        )
        assert r_ext.status_code == 200
        assert "uniquement des fichiers PDF" in r_ext.text

        assert client.get("/ocr/telecharger/invalide!").status_code == 400
        assert "expiré ou n'existe plus" in client.get("/ocr/statut/invalide!").text

        entetes_csrf = {"Sec-Fetch-Site": "cross-site"}
        for route_post in (
            "/ocr/lancer",
            "/ocr/analyser-scan",
            "/ocr/vers-pseudonymiseur/0123456789abcdef0123456789abcdef",
            "/ocr/purger/0123456789abcdef0123456789abcdef",
        ):
            r_csrf = client.post(route_post, headers=entetes_csrf)
            assert r_csrf.status_code == 403
    finally:
        gestionnaire.fermer()


def test_correctifs_audit_lot_max_cloisonnement_nom_et_anti_zombie(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verrouille les correctifs d'audit : lot max, modes cloisonnés, titre v1.2, anti-zombie."""
    monkeypatch.setattr(gj_module, "ocr_disponible", lambda: True)
    pdf = _pdf_image_bytes()

    # 1. Nom d'export préservant les points internes + titre assaini + pas de backticks dans l'UI
    monkeypatch.setattr(
        gj_module,
        "compiler_pdfs_en_markdown",
        lambda chemins_pdfs, titre, callback_progression=None, est_annule=None: f"# {titre}\n",
    )
    gestionnaire = GestionnaireJobsOCR(max_workers=1, ttl_secondes=60)
    app = creer_application(gestionnaire_jobs=gestionnaire)
    try:
        client = TestClient(app)
        r_accueil = client.get("/")
        assert "`#`" not in r_accueil.text
        assert "`.md`" not in r_accueil.text
        assert "`pypdfium2`" not in r_accueil.text

        job_id = gestionnaire.soumettre_compilation(
            [("scan.pdf", pdf)],
            titre="Dossier v1.2\nSuite",
        )
        _attendre_fin_job(gestionnaire, job_id)
        etat = gestionnaire.obtenir_job(job_id)
        assert etat is not None
        assert etat.titre == "Dossier v1.2 Suite"
        assert etat.nom_document == "Dossier_v1.2_Suite.md"

        # 2. Dépassement taille cumulée, Content-Length amont et max_files Starlette
        r_content_len = client.post(
            "/analyser",
            content=b"x",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Content-Length": str(config.TAILLE_MAX_UPLOAD_OCTETS + 10_000_000),
            },
        )
        assert r_content_len.status_code == 200
        assert "taille maximale autorisée" in r_content_len.text

        monkeypatch.setattr(config, "OCR_MAX_PDFS_PAR_JOB", 1)
        r_max_files = client.post(
            "/ocr/lancer",
            files=[
                ("fichiers_pdf", ("a.pdf", pdf, "application/pdf")),
                ("fichiers_pdf", ("b.pdf", pdf, "application/pdf")),
            ],
        )
        assert r_max_files.status_code == 200
        assert "limites autorisées" in r_max_files.text or "Trop de fichiers" in r_max_files.text

        monkeypatch.setattr(config, "OCR_MAX_PDFS_PAR_JOB", 20)
        monkeypatch.setattr(config, "OCR_MAX_TAILLE_LOT_OCTETS", len(pdf) + 10)
        r_lot = client.post(
            "/ocr/lancer",
            files=[
                ("fichiers_pdf", ("a.pdf", pdf, "application/pdf")),
                ("fichiers_pdf", ("b.pdf", pdf, "application/pdf")),
            ],
        )
        assert r_lot.status_code == 200
        assert "taille cumulée" in r_lot.text

        # 3. Cloisonnement : un job mode="analyse" est exclu des routes compilation
        monkeypatch.setattr(
            gj_module,
            "extraire_texte_pdf_scanne",
            lambda _chemin, callback_progression=None, est_annule=None: "Texte analyse fictif.",
        )
        job_analyse_id = gestionnaire.soumettre_analyse_scan("scan.pdf", pdf)
        _attendre_fin_job(gestionnaire, job_analyse_id)
        assert client.get(f"/ocr/telecharger/{job_analyse_id}").status_code == 404
        r_interdit = client.post(f"/ocr/vers-pseudonymiseur/{job_analyse_id}")
        assert "n'est plus disponible" in r_interdit.text

        # 4. Garde-fou finally anti-zombie sur exception imprévue (hors ValueError/RuntimeError)
        def moteur_crash_imprevu(_chemin, callback_progression=None, est_annule=None):
            raise KeyError("erreur_interne_imprevue")

        monkeypatch.setattr(gj_module, "extraire_texte_pdf_scanne", moteur_crash_imprevu)
        job_crash_id = gestionnaire.soumettre_analyse_scan("crash.pdf", pdf)
        _attendre_fin_job(gestionnaire, job_crash_id)
        etat_crash = gestionnaire.obtenir_job(job_crash_id)
        assert etat_crash is not None
        assert etat_crash.statut == "erreur"
        assert "inattendue" in (etat_crash.message_erreur or "")

        # 5. Annulation coopérative lors d'un supprimer_job sur tâche active
        annule_vu = {"ok": False}

        def moteur_annule(_chemin, callback_progression=None, est_annule=None):
            if est_annule is not None:
                raise ErreurAnnulationOCR("stop")
            return "jamais"

        monkeypatch.setattr(gj_module, "extraire_texte_pdf_scanne", moteur_annule)
        job_annul_id = gestionnaire.soumettre_analyse_scan("annul.pdf", pdf)
        assert gestionnaire.supprimer_job(job_annul_id) is True
        annule_vu["ok"] = gestionnaire.obtenir_job(job_annul_id) is None
        assert annule_vu["ok"] is True
    finally:
        gestionnaire.fermer()
