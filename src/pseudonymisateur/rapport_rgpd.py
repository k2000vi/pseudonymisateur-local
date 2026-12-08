"""Générateur de fiche de traçabilité RGPD (HTML autonome et Markdown).

Sécurité by design : ce module ne reçoit jamais le mapping en clair afin de
garantir structurellement qu'aucune donnée personnelle originale ne peut figurer
dans le rapport généré.
"""

from __future__ import annotations

import html
import uuid
from datetime import UTC, datetime

from pseudonymisateur.constantes import (
    AVERTISSEMENT_CONFORMITE_RGPD,
    LIBELLES_TYPES_ENTITES,
    MESURES_TECHNIQUES_DEFAUT,
    REFERENCES_REGLEMENTAIRES_RGPD,
)
from pseudonymisateur.modeles import RapportRGPD, ResultatPseudonymisation

BASE_LEGALE_DEFAUT: str = (
    "Mission d'intérêt public / Intérêt légitime (à confirmer par le responsable de traitement)"
)


def _echapper_html(texte: str) -> str:
    """Échappe les caractères spéciaux HTML contre toute injection XSS."""
    return html.escape(texte, quote=True)


def _ligne_unique(texte: str) -> str:
    """Compacte un texte sur une seule ligne pour préserver la structure Markdown."""
    return " ".join(texte.split())


def _formater_categorie(categorie: str) -> str:
    """Traduit un code interne de catégorie en libellé français lisible."""
    if categorie in LIBELLES_TYPES_ENTITES:
        return f"{LIBELLES_TYPES_ENTITES[categorie]} ({categorie})"
    if categorie.startswith("COL_"):
        nom_col = categorie[4:].replace("_", " ").capitalize()
        return f"Colonne tableur masquée : {nom_col} ({categorie})"
    return categorie


def construire_rapport_rgpd(
    resultat: ResultatPseudonymisation,
    responsable_traitement: str,
    finalite: str,
    base_legale: str = BASE_LEGALE_DEFAUT,
) -> RapportRGPD:
    """Construit le modèle `RapportRGPD` à partir des seules métadonnées non identifiantes.

    Args:
        resultat: Résultat de la pseudonymisation (seules les catégories et stats sont lues).
        responsable_traitement: Service ou responsable déclaré par l'utilisateur.
        finalite: Finalité déclarée du traitement.
        base_legale: Base légale indicative.

    Returns:
        Une instance `RapportRGPD` prête pour l'export HTML ou Markdown.
    """
    maintenant = datetime.now(UTC)
    reference = f"RGPD-{maintenant.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"

    return RapportRGPD(
        reference=reference,
        date_traitement=maintenant,
        responsable_traitement=responsable_traitement,
        document_source=resultat.nom_document,
        empreinte_document=resultat.empreinte_document,
        finalite=finalite,
        categories_donnees=list(resultat.categories_detectees),
        mesures_techniques=list(MESURES_TECHNIQUES_DEFAUT),
        base_legale=base_legale,
        nombre_placeholders=resultat.nombre_placeholders,
        avertissement_conformite=AVERTISSEMENT_CONFORMITE_RGPD,
    )


def generer_rapport_markdown(rapport: RapportRGPD) -> str:
    """Génère la fiche de traçabilité RGPD au format Markdown."""
    date_iso = rapport.date_traitement.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    categories_lignes = (
        "\n".join(f"- {_formater_categorie(c)}" for c in rapport.categories_donnees)
        if rapport.categories_donnees
        else "- Aucune catégorie sensible détectée"
    )
    mesures_lignes = "\n".join(f"- {m}" for m in rapport.mesures_techniques)
    refs_lignes = "\n".join(f"- {r}" for r in REFERENCES_REGLEMENTAIRES_RGPD)

    return (
        f"# Fiche de traçabilité RGPD — Pseudonymisation\n\n"
        f"- **Référence** : `{_ligne_unique(rapport.reference)}`\n"
        f"- **Date et heure** : {date_iso}\n"
        f"- **Responsable du traitement** : {_ligne_unique(rapport.responsable_traitement)}\n"
        f"- **Finalité** : {_ligne_unique(rapport.finalite)}\n"
        f"- **Base légale (indicative)** : {_ligne_unique(rapport.base_legale)}\n"
        f"- **Document source** : `{_ligne_unique(rapport.document_source)}`\n"
        f"- **Empreinte SHA-256** : `{rapport.empreinte_document}`\n"
        f"- **Nombre de placeholders générés** : {rapport.nombre_placeholders}\n\n"
        f"## Catégories de données pseudonymisées\n\n"
        f"{categories_lignes}\n\n"
        f"## Mesures techniques et organisationnelles\n\n"
        f"{mesures_lignes}\n\n"
        f"## Références réglementaires\n\n"
        f"{refs_lignes}\n\n"
        f"## Avertissement de conformité\n\n"
        f"> {rapport.avertissement_conformite}\n"
    )


def generer_rapport_html(rapport: RapportRGPD) -> str:
    """Génère une fiche de traçabilité RGPD HTML autonome (sans CDN externe, échappée XSS)."""
    date_iso = rapport.date_traitement.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")

    if rapport.categories_donnees:
        categories_html = "".join(
            f"<li>{_echapper_html(_formater_categorie(c))}</li>"
            for c in rapport.categories_donnees
        )
    else:
        categories_html = "<li>Aucune catégorie sensible détectée</li>"

    mesures_html = "".join(f"<li>{_echapper_html(m)}</li>" for m in rapport.mesures_techniques)
    refs_html = "".join(f"<li>{_echapper_html(r)}</li>" for r in REFERENCES_REGLEMENTAIRES_RGPD)

    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
  <meta charset="utf-8">
  <title>Fiche de traçabilité RGPD — {_echapper_html(rapport.reference)}</title>
  <style>
    body {{ font-family: "Century Gothic", "Segoe UI", system-ui, sans-serif; max-width: 820px;
           margin: 2rem auto; padding: 0 1.25rem; color: #222938; line-height: 1.55; }}
    h1 {{ border-bottom: 3px solid #37b0c6; padding-bottom: 0.5rem; color: #0f056b; }}
    h2 {{ margin-top: 1.6rem; color: #14397c; font-size: 1.1rem; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
    th, td {{ text-align: left; padding: 0.5rem 0.75rem; border-bottom: 1px solid #d2e0ea; }}
    th {{ width: 32%; background: #edf8f9; color: #0f056b; }}
    code {{ background: #edf8f9; color: #0f056b; padding: 0.1rem 0.35rem; border-radius: 4px;
            word-break: break-all; }}
    .avertissement {{ margin-top: 1.5rem; padding: 1rem; background: #fffbeb;
                      border-left: 4px solid #d97706; color: #78350f; }}
    @media print {{
      body {{ margin: 0; max-width: none; font-size: 11pt; }}
      .avertissement, th, code {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }}
    }}
  </style>
</head>
<body>
  <h1>Fiche de traçabilité RGPD — Pseudonymisation</h1>
  <table>
    <tr><th>Référence</th><td><code>{_echapper_html(rapport.reference)}</code></td></tr>
    <tr><th>Date et heure</th><td>{_echapper_html(date_iso)}</td></tr>
    <tr>
      <th>Responsable du traitement</th>
      <td>{_echapper_html(rapport.responsable_traitement)}</td>
    </tr>
    <tr><th>Finalité</th><td>{_echapper_html(rapport.finalite)}</td></tr>
    <tr><th>Base légale (indicative)</th><td>{_echapper_html(rapport.base_legale)}</td></tr>
    <tr><th>Document source</th><td><code>{_echapper_html(rapport.document_source)}</code></td></tr>
    <tr>
      <th>Empreinte SHA-256</th>
      <td><code>{_echapper_html(rapport.empreinte_document)}</code></td>
    </tr>
    <tr><th>Placeholders générés</th><td>{rapport.nombre_placeholders}</td></tr>
  </table>
  <h2>Catégories de données pseudonymisées</h2>
  <ul>{categories_html}</ul>
  <h2>Mesures techniques et organisationnelles</h2>
  <ul>{mesures_html}</ul>
  <h2>Références réglementaires</h2>
  <ul>{refs_html}</ul>
  <div class="avertissement">
    <strong>Avertissement de conformité :</strong><br>
    {_echapper_html(rapport.avertissement_conformite)}
  </div>
</body>
</html>
"""
