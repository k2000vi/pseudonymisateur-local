"""Support du mode Desktop autonome (Briefcase Windows / poste isolé hors réseau).

Fournit :
- la détection fiable d'un lancement emballé Briefcase (`Briefcase-Version` / `app_packages`) ;
- la sécurisation des flux standard sous `pythonw.exe` (Windows sans console) ;
- l'ouverture d'un socket TCP pré-bindé sur `127.0.0.1` (zéro fenêtre TOCTOU) ;
- un jeton de démarrage à usage unique et TTL court échangé contre un cookie
  `HttpOnly; SameSite=Strict` ;
- l'ouverture du navigateur uniquement après réponse réelle de `/sante` (sans proxy) ;
- l'arrêt propre d'Uvicorn via le bouton « Quitter » de l'interface locale.
"""

from __future__ import annotations

import importlib.metadata
import logging
import os
import secrets
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from urllib.parse import urlencode

import uvicorn
from fasthtml.common import H1, Body, Div, Head, Html, Img, Link, Main, Meta, P, Title

from pseudonymisateur import __version__
from pseudonymisateur.ui_icones import icone_check

logger = logging.getLogger(__name__)

_HOTE_DESKTOP = "127.0.0.1"
_DELAI_ARRET_SECONDES = 0.5
_TTL_JETON_DEMARRAGE_SECONDES = 120.0


def est_environnement_briefcase() -> bool:
    """Détecte si l'application est exécutée depuis un bundle emballé Briefcase."""
    try:
        meta = importlib.metadata.metadata("pseudonymisateur")
        if meta.get("Briefcase-Version"):
            return True
    except importlib.metadata.PackageNotFoundError:
        pass

    return any(Path(entree).name == "app_packages" for entree in sys.path if entree)


def securiser_flux_sans_console() -> None:
    """Remplace `sys.stdout`/`sys.stderr` s'ils valent `None` (ex. `pythonw.exe` / Briefcase)."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115


def ouvrir_socket_local(
    hote: str = _HOTE_DESKTOP,
    port: int = 0,
) -> tuple[socket.socket, int]:
    """Ouvre et bind un socket TCP local réutilisable directement par `uvicorn.Server.run`."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((hote, port))
        port_effectif = int(sock.getsockname()[1])
        return sock, port_effectif
    except OSError:
        sock.close()
        raise


def choisir_port_libre(hote: str = _HOTE_DESKTOP) -> int:
    """Réserve temporairement un port TCP libre auprès du système d'exploitation."""
    sock, port = ouvrir_socket_local(hote, 0)
    sock.close()
    return port


def attendre_serveur_pret(
    hote: str,
    port: int,
    timeout: float = 10.0,
    intervalle: float = 0.15,
) -> bool:
    """Attend que `GET /sante` réponde `200` en boucle locale (sans passer par le proxy OS)."""
    url_sante = f"http://{hote}:{port}/sante"
    opener_local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    limite = time.monotonic() + timeout
    while time.monotonic() < limite:
        try:
            with opener_local.open(url_sante, timeout=1.0) as reponse:
                if reponse.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(intervalle)
    return False


class EtatSessionDesktop:
    """Gère le jeton de démarrage à usage unique (TTL court) et le secret du cookie Desktop."""

    def __init__(self, ttl_jeton_secondes: float = _TTL_JETON_DEMARRAGE_SECONDES) -> None:
        self._verrou = threading.Lock()
        self._jeton_demarrage: str | None = secrets.token_urlsafe(32)
        self._expire_jeton_a: float = time.monotonic() + max(0.0, ttl_jeton_secondes)
        self._valeur_cookie: str = secrets.token_urlsafe(32)

    @property
    def valeur_cookie(self) -> str:
        """Retourne la valeur secrète attendue dans le cookie `HttpOnly; SameSite=Strict`."""
        return self._valeur_cookie

    @property
    def jeton_initial(self) -> str:
        """Retourne le jeton de démarrage initial (pour construire l'URL du lanceur)."""
        with self._verrou:
            if self._jeton_demarrage is None:
                raise RuntimeError("Le jeton de démarrage Desktop a déjà été consommé.")
            return self._jeton_demarrage

    def echanger_jeton(self, jeton_recu: str) -> str | None:
        """Consomme le jeton à usage unique (si non expiré) et renvoie le secret du cookie."""
        if not jeton_recu:
            return None
        with self._verrou:
            attendu = self._jeton_demarrage
            if attendu is None:
                return None
            if time.monotonic() > self._expire_jeton_a:
                self._jeton_demarrage = None
                return None
            if not secrets.compare_digest(jeton_recu, attendu):
                return None
            self._jeton_demarrage = None
            return self._valeur_cookie


def page_application_arretee() -> Html:
    """Rend une page locale confirmant l'arrêt propre de l'application Desktop."""
    return Html(
        Head(
            Meta(charset="utf-8"),
            Meta(name="viewport", content="width=device-width, initial-scale=1"),
            Title("Pseudonymisateur Local - Application fermée"),
            Link(rel="stylesheet", href="/static/style.css"),
        ),
        Body(
            Main(
                Div(
                    Div(
                        Img(
                            src="/static/logo.png",
                            alt="Pseudonymisateur Local",
                            cls="logo-app",
                        ),
                        Div(icone_check("icone-xl"), cls="etat-vide-icone"),
                        H1("Application arrêtée en toute sécurité"),
                        P(
                            "Le serveur local du Pseudonymisateur a été arrêté et toutes "
                            "les données temporaires en mémoire vive ont été effacées.",
                            cls="etat-vide-texte",
                        ),
                        P(
                            "Vous pouvez maintenant fermer cet onglet du navigateur.",
                            cls="aide",
                        ),
                        cls="etat-vide",
                    ),
                    cls="carte carte-arret-desktop",
                ),
                cls="conteneur",
            ),
        ),
        lang="fr",
    )


def lancer_mode_desktop(
    port: int = 0,
    ouvrir_navigateur: bool = True,
) -> None:
    """Lance le Pseudonymisateur en mode poste local sécurisé (`127.0.0.1`, sans TOCTOU)."""
    from pseudonymisateur.app import creer_application

    securiser_flux_sans_console()
    sock_local, port_effectif = ouvrir_socket_local(_HOTE_DESKTOP, port)
    try:
        etat_session = EtatSessionDesktop()
        jeton_url = etat_session.jeton_initial
        reference_serveur: dict[str, uvicorn.Server | None] = {"serveur": None}

        def declencher_arret() -> None:
            serveur_actif = reference_serveur["serveur"]
            if serveur_actif is None:
                return

            def _signaler_sortie() -> None:
                serveur_actif.should_exit = True

            threading.Timer(_DELAI_ARRET_SECONDES, _signaler_sortie).start()

        application = creer_application(
            mode_desktop=True,
            etat_session_desktop=etat_session,
            callback_arret=declencher_arret,
        )
        configuration = uvicorn.Config(
            application,
            host=_HOTE_DESKTOP,
            port=port_effectif,
            log_config=None,
        )
        serveur = uvicorn.Server(configuration)
        reference_serveur["serveur"] = serveur

        if ouvrir_navigateur:
            requete_url = urlencode({"jeton": jeton_url})
            url_demarrage = (
                f"http://{_HOTE_DESKTOP}:{port_effectif}/session/demarrer?{requete_url}"
            )

            def _ouvrir_quand_pret() -> None:
                if attendre_serveur_pret(_HOTE_DESKTOP, port_effectif, timeout=15.0):
                    webbrowser.open(url_demarrage)
                else:
                    logger.warning("Le serveur local n'a pas répondu dans le délai imparti.")

            threading.Thread(target=_ouvrir_quand_pret, daemon=True, name="desktop-nav").start()

        logger.info(
            "Démarrage Pseudonymisateur Local v%s en mode Desktop sur http://%s:%d.",
            __version__,
            _HOTE_DESKTOP,
            port_effectif,
        )
        serveur.run(sockets=[sock_local])
    finally:
        sock_local.close()
