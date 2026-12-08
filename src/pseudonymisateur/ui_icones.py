"""Icônes SVG vectorielles locales (100 % hors-ligne, sans CDN ni style inline).

Conformément à HTML5, les balises `<svg>` intégrées au DOM n'ont pas besoin
d'attribut `xmlns` (évite toute URL `http://` dans le code HTML).
"""

from __future__ import annotations

from fasthtml.common import NotStr


def _svg(contenu: str, classe: str = "icone") -> NotStr:
    """Enveloppe des primitives SVG dans un conteneur accessible (`aria-hidden`)."""
    return NotStr(
        f'<svg class="{classe}" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
        f'stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" '
        f'aria-hidden="true">{contenu}</svg>'
    )


def icone_bouclier(classe: str = "icone") -> NotStr:
    """Icône bouclier (pseudonymisation / protection des données)."""
    return _svg('<path d="M12 3l7 3v5c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V6l7-3z"/>', classe)


def icone_cle(classe: str = "icone") -> NotStr:
    """Icône clé (chiffrement et restauration)."""
    return _svg(
        '<circle cx="8" cy="15" r="4"/>'
        '<path d="M11 12l8-8"/>'
        '<path d="M16 7l3 3"/>'
        '<path d="M19 4l2 2"/>',
        classe,
    )


def icone_scan(classe: str = "icone") -> NotStr:
    """Icône document scanné (OCR PDF)."""
    return _svg(
        '<path d="M4 7V5a1 1 0 0 1 1-1h2"/>'
        '<path d="M17 4h2a1 1 0 0 1 1 1v2"/>'
        '<path d="M20 17v2a1 1 0 0 1-1 1h-2"/>'
        '<path d="M7 20H5a1 1 0 0 1-1-1v-2"/>'
        '<path d="M7 12h10"/>',
        classe,
    )


def icone_depot(classe: str = "icone-lg") -> NotStr:
    """Icône nuage / dépôt de fichier."""
    return _svg(
        '<path d="M12 16V7"/>'
        '<path d="M8.5 10.5L12 7l3.5 3.5"/>'
        '<path d="M20 16.5A4.5 4.5 0 0 0 17.5 8h-.7A6 6 0 0 0 5.2 10.2 4 4 0 0 0 6 18h11.5"/>',
        classe,
    )


def icone_fichier(classe: str = "icone") -> NotStr:
    """Icône fichier document."""
    return _svg(
        '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/>'
        '<path d="M14 3v5h5"/>',
        classe,
    )


def icone_copier(classe: str = "icone") -> NotStr:
    """Icône presse-papiers / copie."""
    return _svg(
        '<rect x="9" y="9" width="11" height="11" rx="2"/>'
        '<path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
        classe,
    )


def icone_telecharger(classe: str = "icone") -> NotStr:
    """Icône téléchargement."""
    return _svg(
        '<path d="M12 4v11"/>'
        '<path d="M7.5 11.5L12 16l4.5-4.5"/>'
        '<path d="M4 19h16"/>',
        classe,
    )


def icone_loupe(classe: str = "icone") -> NotStr:
    """Icône analyse / détection."""
    return _svg(
        '<circle cx="11" cy="11" r="7"/>'
        '<path d="M20 20l-3.5-3.5"/>',
        classe,
    )


def icone_oeil(classe: str = "icone") -> NotStr:
    """Icône affichage / masquage de mot de passe."""
    return _svg(
        '<path d="M2 12s3.8-6 10-6 10 6 10 6-3.8 6-10 6-10-6-10-6z"/>'
        '<circle cx="12" cy="12" r="2.8"/>',
        classe,
    )


def icone_info(classe: str = "icone") -> NotStr:
    """Icône information / conformité."""
    return _svg(
        '<circle cx="12" cy="12" r="9"/>'
        '<path d="M12 10v6"/>'
        '<circle cx="12" cy="7.2" r="0.5"/>',
        classe,
    )


def icone_check(classe: str = "icone") -> NotStr:
    """Icône validation."""
    return _svg('<path d="M5 12.5l4.2 4.2L19 7"/>', classe)


def icone_quitter(classe: str = "icone") -> NotStr:
    """Icône arrêt / fermeture propre (mode Desktop uniquement)."""
    return _svg(
        '<path d="M12 3v8"/>'
        '<path d="M7.05 6.05a7 7 0 1 0 9.9 0"/>',
        classe,
    )
