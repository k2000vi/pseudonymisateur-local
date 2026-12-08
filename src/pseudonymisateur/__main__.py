"""Point d'entrée CLI, serveur Uvicorn et mode Desktop (Briefcase) du pseudonymisateur local."""

from __future__ import annotations

import argparse
import logging
import sys
import webbrowser
from threading import Thread

import uvicorn

from pseudonymisateur import config
from pseudonymisateur.desktop import (
    attendre_serveur_pret,
    choisir_port_libre,
    est_environnement_briefcase,
    lancer_mode_desktop,
    securiser_flux_sans_console,
)


def _configurer_journaux() -> None:
    """Configure le logging standard sans dépendre de sys.stdout (compatible pythonw.exe)."""
    securiser_flux_sans_console()
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    )


def main(arguments: list[str] | None = None) -> None:
    """Démarre le serveur FastHTML/Uvicorn en mode serveur interne ou Desktop autonome."""
    lance_sans_console = sys.stdout is None
    _configurer_journaux()
    parseur = argparse.ArgumentParser(
        prog="pseudonymisateur",
        description="Lance l'application locale de pseudonymisation multi-formats.",
    )
    parseur.add_argument(
        "--hote",
        default=config.HOTE_DEFAUT,
        help=f"Adresse d'écoute en mode serveur (défaut : {config.HOTE_DEFAUT}).",
    )
    parseur.add_argument(
        "--port",
        type=int,
        default=None,
        help=f"Port TCP d'écoute, 0 pour choix automatique (défaut : {config.PORT_DEFAUT}).",
    )
    parseur.add_argument(
        "--ouvrir-navigateur",
        action="store_true",
        help="Ouvre automatiquement le navigateur local après le démarrage.",
    )
    parseur.add_argument(
        "--sans-navigateur",
        action="store_true",
        help="Empêche l'ouverture automatique du navigateur en mode --desktop (tests/scripts).",
    )
    groupe_mode = parseur.add_mutually_exclusive_group()
    groupe_mode.add_argument(
        "--desktop",
        action="store_true",
        help=(
            "Lance le mode poste isolé sécurisé (port libre, cookie de session local "
            "HttpOnly; SameSite=Strict, bouton Quitter)."
        ),
    )
    groupe_mode.add_argument(
        "--serveur",
        action="store_true",
        help="Force le mode serveur interne (Docker / LAN).",
    )
    options = parseur.parse_args(arguments)

    est_desktop = options.desktop or (
        not options.serveur
        and (config.MODE_DESKTOP_DEFAUT or lance_sans_console or est_environnement_briefcase())
    )

    port_demande = (
        (0 if est_desktop else config.PORT_DEFAUT) if options.port is None else options.port
    )
    if not (0 <= port_demande <= 65535):
        raise ValueError(f"Le port TCP doit être compris entre 0 et 65535 (reçu : {port_demande}).")

    if est_desktop:
        lancer_mode_desktop(
            port=port_demande,
            ouvrir_navigateur=not options.sans_navigateur,
        )
        return

    port_effectif = choisir_port_libre(options.hote) if port_demande == 0 else port_demande

    if options.ouvrir_navigateur and not options.sans_navigateur:
        hote_nav = "127.0.0.1" if options.hote == "0.0.0.0" else options.hote
        url = f"http://{hote_nav}:{port_effectif}"

        def _ouvrir_local() -> None:
            if attendre_serveur_pret(hote_nav, port_effectif, timeout=15.0):
                webbrowser.open(url)

        Thread(target=_ouvrir_local, daemon=True, name="local-nav").start()

    # log_config=None évite le crash d'Uvicorn sous Windows sans console (pythonw.exe).
    uvicorn.run(
        "pseudonymisateur.app:app",
        host=options.hote,
        port=port_effectif,
        log_config=None,
    )


if __name__ == "__main__":
    main()
