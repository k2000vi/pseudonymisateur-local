"""Tests du mode Desktop autonome (session locale HttpOnly, arrêt propre et Briefcase).

Toutes les données utilisées sont 100 % synthétiques.
"""

from __future__ import annotations

import http.cookiejar
import importlib.metadata
import json
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlencode

import uvicorn
from starlette.testclient import TestClient

from pseudonymisateur import __main__ as cli_main
from pseudonymisateur import desktop
from pseudonymisateur.app import creer_application
from pseudonymisateur.desktop import (
    EtatSessionDesktop,
    choisir_port_libre,
    est_environnement_briefcase,
    ouvrir_socket_local,
    securiser_flux_sans_console,
)
from pseudonymisateur.http_securite import NOM_COOKIE_SESSION_DESKTOP


def test_mode_serveur_n_expose_pas_les_routes_ni_le_bouton_desktop() -> None:
    """En mode serveur Docker/LAN, aucune route ni bouton Desktop ne doit être exposé."""
    with TestClient(creer_application()) as client:
        r_sante = client.get("/sante")
        assert r_sante.status_code == 200
        assert r_sante.json()["mode"] == "serveur"

        r_home = client.get("/")
        assert r_home.status_code == 200
        assert 'action="/quitter"' not in r_home.text
        assert client.get("/session/demarrer?jeton=test").status_code == 404
        assert client.post("/quitter").status_code == 404


def test_session_locale_desktop_jeton_usage_unique_cookie_httponly_et_quitter() -> None:
    """Vérifie le cycle Desktop : 403 sans cookie, échange jeton, cookie strict, /quitter."""
    etat_session = EtatSessionDesktop()
    jeton_valide = etat_session.jeton_initial
    arret_appele = {"ok": False}

    app = creer_application(
        mode_desktop=True,
        etat_session_desktop=etat_session,
        callback_arret=lambda: arret_appele.__setitem__("ok", True),
    )
    with TestClient(app, base_url="http://127.0.0.1") as client:
        # 1. /sante et /static/* restent accessibles sans cookie ; / et /analyser renvoient 403
        r_sante = client.get("/sante")
        assert r_sante.status_code == 200
        assert r_sante.json()["mode"] == "desktop"
        assert client.get("/static/style.css").status_code == 200

        r_refus = client.get("/")
        assert r_refus.status_code == 403
        assert "Session locale requise" in r_refus.text
        # Les en-têtes OWASP doivent rester présents même sur un 403 du middleware de session.
        assert r_refus.headers["x-content-type-options"] == "nosniff"
        assert r_refus.headers["x-frame-options"] == "DENY"
        assert client.post("/analyser", data={"texte_brut": "test"}).status_code == 403
        assert client.post("/quitter").status_code == 403

        # 2. Mauvais jeton -> 403
        r_bad = client.get("/session/demarrer?jeton=jeton-invalide", follow_redirects=False)
        assert r_bad.status_code == 403
        assert r_bad.headers["referrer-policy"] == "no-referrer"

        # 3. Bon jeton -> cookie HttpOnly; SameSite=Strict distinct du jeton + 303 vers /
        r_init = client.get(
            f"/session/demarrer?jeton={jeton_valide}",
            follow_redirects=False,
        )
        assert r_init.status_code == 303
        assert r_init.headers["location"] == "/"
        assert r_init.headers["referrer-policy"] == "no-referrer"
        set_cookie = r_init.headers.get("set-cookie", "")
        assert NOM_COOKIE_SESSION_DESKTOP in set_cookie
        assert "httponly" in set_cookie.lower()
        assert "samesite=strict" in set_cookie.lower()
        assert jeton_valide not in set_cookie

        # 4. Le jeton URL est à usage unique : un second client ne peut pas le rejouer
        with TestClient(app, base_url="http://127.0.0.1") as autre_client:
            r_rejeu = autre_client.get(
                f"/session/demarrer?jeton={jeton_valide}",
                follow_redirects=False,
            )
            assert r_rejeu.status_code == 403

        # 5. Accès à l'accueil autorisé avec le cookie + présence du bouton Quitter
        r_home = client.get("/")
        assert r_home.status_code == 200
        assert 'action="/quitter"' in r_home.text
        assert 'data-confirmer-quitter="1"' in r_home.text
        assert "http://" not in r_home.text
        assert "https://" not in r_home.text

        # 6. /quitter reste protégé par anti-CSRF même avec un cookie valide
        r_csrf = client.post("/quitter", headers={"Sec-Fetch-Site": "cross-site"})
        assert r_csrf.status_code == 403
        assert arret_appele["ok"] is False

        # 7. Appel légitime à POST /quitter -> page d'arrêt propre + déclenchement arrêt
        r_quit = client.post("/quitter")
        assert r_quit.status_code == 200
        assert "Application arrêtée en toute sécurité" in r_quit.text
        assert arret_appele["ok"] is True


def test_securiser_flux_sans_console_et_port_libre(monkeypatch) -> None:
    """Vérifie la protection pythonw.exe (stdout/stderr=None) et l'allocation de port libre."""
    port = choisir_port_libre("127.0.0.1")
    assert 1 <= port <= 65535

    ancien_out = sys.stdout
    ancien_err = sys.stderr
    monkeypatch.setattr(sys, "stdout", None)
    monkeypatch.setattr(sys, "stderr", None)
    try:
        securiser_flux_sans_console()
        assert sys.stdout is not None
        assert sys.stderr is not None
        sys.stdout.write("test silencieux\n")
        sys.stderr.write("test silencieux\n")
    finally:
        if sys.stdout is not None and sys.stdout is not ancien_out:
            sys.stdout.close()
        if sys.stderr is not None and sys.stderr is not ancien_err:
            sys.stderr.close()
        monkeypatch.setattr(sys, "stdout", ancien_out)
        monkeypatch.setattr(sys, "stderr", ancien_err)


def test_lancement_reel_cli_desktop_port_dynamique_et_arret_propre() -> None:
    """Lance un vrai processus `python -m pseudonymisateur --desktop --sans-navigateur`."""
    port_libre = choisir_port_libre("127.0.0.1")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "pseudonymisateur",
            "--desktop",
            "--port",
            str(port_libre),
            "--sans-navigateur",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        pret = desktop.attendre_serveur_pret("127.0.0.1", port_libre, timeout=15.0)
        sortie_cli = proc.stdout.read() if (not pret and proc.stdout) else ""
        assert pret is True, f"Échec démarrage CLI desktop : {sortie_cli}"

        with opener.open(f"http://127.0.0.1:{port_libre}/sante", timeout=3) as resp:
            donnees = json.loads(resp.read().decode("utf-8"))
            assert donnees["statut"] == "ok"
            assert donnees["mode"] == "desktop"

        # Accès à / sans cookie -> 403 Forbidden garanti
        code_refus = None
        try:
            opener.open(f"http://127.0.0.1:{port_libre}/", timeout=3)
        except urllib.error.HTTPError as err:
            code_refus = err.code
        assert code_refus == 403
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_configuration_briefcase_et_icone_windows_presents() -> None:
    """Vérifie que pyproject.toml contient [tool.briefcase] et que l'icône .ico est valide."""
    racine = Path(__file__).resolve().parent.parent
    pyproject = (racine / "pyproject.toml").read_text(encoding="utf-8")
    assert "[tool.briefcase]" in pyproject
    assert "[tool.briefcase.app.pseudonymisateur]" in pyproject
    assert "[tool.briefcase.app.pseudonymisateur.windows]" in pyproject
    assert re.search(r"console_app\s*=\s*false", pyproject) is not None

    icone = racine / "assets" / "icones" / "pseudonymisateur.ico"
    assert icone.is_file()
    # En-tête binaire officiel d'un fichier ICO Windows (00 00 01 00).
    assert icone.read_bytes().startswith(b"\x00\x00\x01\x00")
    assert time.monotonic() > 0


def test_anti_dns_rebinding_desktop_bloque_host_externe() -> None:
    """Vérifie le rejet 403 de tout en-tête Host non local (anti-DNS Rebinding)."""
    etat_session = EtatSessionDesktop()
    jeton = etat_session.jeton_initial
    app = creer_application(mode_desktop=True, etat_session_desktop=etat_session)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        for hote_suspect in (
            "attaquant.example",
            "attaquant.example:54321",
            "127.0.0.1.attaquant.example",
            "user@127.0.0.1:8080",
            "127.0.0.1:99999",
            "testserver",
        ):
            for route in ("/sante", "/static/style.css", f"/session/demarrer?jeton={jeton}"):
                rep = client.get(route, headers={"Host": hote_suspect}, follow_redirects=False)
                assert rep.status_code == 403, f"Host {hote_suspect} accepté sur {route}"
                assert rep.headers["x-content-type-options"] == "nosniff"

        for hote_valide in ("127.0.0.1", "127.0.0.1:54321", "localhost", "LOCALHOST:8080"):
            rep_ok = client.get("/sante", headers={"Host": hote_valide})
            assert rep_ok.status_code == 200, f"Host valide {hote_valide} refusé"


def test_jeton_demarrage_desktop_expire_apres_ttl() -> None:
    """Vérifie qu'un jeton de démarrage non consommé expire bien après son TTL court."""
    etat_session = EtatSessionDesktop(ttl_jeton_secondes=0.02)
    jeton = etat_session.jeton_initial
    app = creer_application(mode_desktop=True, etat_session_desktop=etat_session)

    time.sleep(0.05)
    with TestClient(app, base_url="http://127.0.0.1") as client:
        rep = client.get(f"/session/demarrer?jeton={jeton}", follow_redirects=False)
        assert rep.status_code == 403
        assert "set-cookie" not in rep.headers


def test_detection_environnement_briefcase_et_routage_cli(monkeypatch) -> None:
    """Vérifie la détection fiable d'un bundle Briefcase et la priorité de --serveur."""
    # En environnement de développement standard (.venv), ce n'est pas un bundle Briefcase.
    assert est_environnement_briefcase() is False

    # 1. Présence du champ Briefcase-Version dans les métadonnées du package
    monkeypatch.setattr(
        importlib.metadata,
        "metadata",
        lambda _nom: {"Briefcase-Version": "0.4.7"},
    )
    assert est_environnement_briefcase() is True

    # 2. Routage CLI automatique vers lancer_mode_desktop sans --serveur
    appels: dict[str, object] = {}
    monkeypatch.setattr(
        cli_main,
        "lancer_mode_desktop",
        lambda *, port, ouvrir_navigateur: appels.update(
            {"desktop": True, "port": port, "ouvrir_navigateur": ouvrir_navigateur}
        ),
    )
    cli_main.main(["--sans-navigateur"])
    assert appels == {"desktop": True, "port": 0, "ouvrir_navigateur": False}

    # 3. --serveur force le mode serveur même dans un environnement Briefcase
    appels.clear()
    monkeypatch.setattr(
        cli_main.uvicorn,
        "run",
        lambda app_ref, *, host, port, log_config: appels.update(
            {"serveur": True, "app": app_ref, "host": host, "port": port}
        ),
    )
    cli_main.main(["--serveur", "--port", "8085"])
    assert appels.get("serveur") is True
    assert appels.get("port") == 8085

    # 4. Secours via app_packages dans sys.path même sans métadonnées dist-info
    def _sans_metadata(_nom: str) -> object:
        raise importlib.metadata.PackageNotFoundError("pseudonymisateur")

    monkeypatch.setattr(importlib.metadata, "metadata", _sans_metadata)
    monkeypatch.setattr(sys, "path", [*sys.path, r"C:\Apps\Pseudonymisateur\app_packages"])
    assert est_environnement_briefcase() is True


def test_socket_prebinde_et_arret_reel_uvicorn_via_quitter() -> None:
    """Valide en conditions réelles le socket pré-bindé, la session locale et POST /quitter."""
    sock_local, port_effectif = ouvrir_socket_local("127.0.0.1", 0)
    etat_session = EtatSessionDesktop()
    jeton_url = etat_session.jeton_initial
    reference_serveur: dict[str, uvicorn.Server | None] = {"serveur": None}

    def declencher_arret() -> None:
        srv = reference_serveur["serveur"]
        if srv is not None:
            threading.Timer(0.15, lambda: setattr(srv, "should_exit", True)).start()

    application = creer_application(
        mode_desktop=True,
        etat_session_desktop=etat_session,
        callback_arret=declencher_arret,
    )
    serveur = uvicorn.Server(
        uvicorn.Config(application, host="127.0.0.1", port=port_effectif, log_config=None)
    )
    reference_serveur["serveur"] = serveur

    thread_serveur = threading.Thread(
        target=lambda: serveur.run(sockets=[sock_local]),
        daemon=True,
        name="test-desktop-uvicorn",
    )
    thread_serveur.start()

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(jar),
    )
    base_url = f"http://127.0.0.1:{port_effectif}"
    try:
        assert desktop.attendre_serveur_pret("127.0.0.1", port_effectif, timeout=10.0) is True

        # 1. Anti-DNS Rebinding vérifié sur un vrai serveur HTTP Uvicorn
        req_host_externe = urllib.request.Request(
            f"{base_url}/sante",
            headers={"Host": "attaquant.example"},
        )
        code_dns = None
        try:
            opener.open(req_host_externe, timeout=3)
        except urllib.error.HTTPError as err:
            code_dns = err.code
        assert code_dns == 403

        # 2. Échange du jeton URL -> cookie HttpOnly conservé par CookieJar + page d'accueil
        url_demarrage = f"{base_url}/session/demarrer?{urlencode({'jeton': jeton_url})}"
        with opener.open(url_demarrage, timeout=3) as resp_accueil:
            html_accueil = resp_accueil.read().decode("utf-8")
            assert resp_accueil.status == 200
            assert 'action="/quitter"' in html_accueil
        assert any(cookie.name == NOM_COOKIE_SESSION_DESKTOP for cookie in jar)

        # 3. POST /quitter authentifié -> page d'arrêt propre + terminaison réelle du thread Uvicorn
        req_quitter = urllib.request.Request(
            f"{base_url}/quitter",
            data=b"",
            method="POST",
            headers={"Sec-Fetch-Site": "same-origin"},
        )
        with opener.open(req_quitter, timeout=3) as resp_quitter:
            html_quitter = resp_quitter.read().decode("utf-8")
            assert resp_quitter.status == 200
            assert "Application arrêtée en toute sécurité" in html_quitter

        thread_serveur.join(timeout=8.0)
        assert not thread_serveur.is_alive(), (
            "Le serveur Uvicorn ne s'est pas arrêté après /quitter."
        )
    finally:
        serveur.should_exit = True
        thread_serveur.join(timeout=5.0)
        sock_local.close()
