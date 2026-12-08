"""Générateur d'aperçus visuels HTML sûrs (façon Word / Excel) sans dépendance externe.

Sécurité XSS by design : tout contenu utilisateur ou généré par une IA est
systématiquement échappé via `html.escape(..., quote=True)` avant toute mise en
forme structurelle (tableaux, titres, listes, pastilles colorées). Zéro attribut
`style=` inline et zéro gestionnaire JS inline (compatibilité CSP stricte).
"""

from __future__ import annotations

import html
import re
import secrets

from pseudonymisateur.modeles import EntiteSensible

# Balise produite par le pseudonymisateur : [[TYPE_001]] ou [[COL_AGENT_002]]
_PATTERN_PLACEHOLDER = re.compile(r"\[\[([A-Z0-9_]+)_(\d{1,5})\]\]")
_PATTERN_TITRE_MD = re.compile(r"^(#{1,6})\s+(.+)$")
_PATTERN_LISTE_PUCE = re.compile(r"^\s*[-*•]\s+(.+)$")
_PATTERN_LISTE_NUM = re.compile(r"^\s*\d+[.)]\s+(.+)$")
_PATTERN_SEP_TABLEAU = re.compile(
    r"^\|(?:\s*:?-{3,}:?\s*\|)+$|^(?:\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*$"
)
_PATTERN_GRAS = re.compile(r"\*\*([^*\n]+?)\*\*")
_PATTERN_ITALIQUE = re.compile(r"(?<!\*)\*([^*\n]+?)\*(?!\*)")
_PATTERN_CODE_INLINE = re.compile(r"`([^`\n]+?)`")

_LIMITE_LIGNES_APERCU_TABLEUR: int = 200

# Libellés humains courts + classe CSS par catégorie (contrastes WCAG AA >= 4,5:1)
_LIBELLES_COURTS_PASTILLES: dict[str, tuple[str, str]] = {
    "NOM_COMPLET": ("Personne", "cat-personne"),
    "EMAIL": ("Email", "cat-contact"),
    "TELEPHONE": ("Téléphone", "cat-contact"),
    "ADRESSE_POSTALE": ("Adresse", "cat-lieu"),
    "MONTANT": ("Montant", "cat-finance"),
    "IBAN": ("IBAN", "cat-finance"),
    "NUMERO_CARTE": ("Carte bancaire", "cat-finance"),
    "NIR": ("N° Sécu", "cat-id"),
    "SIREN_SIRET": ("SIREN/SIRET", "cat-id"),
    "REFERENCE_INTERNE": ("Référence", "cat-id"),
    "DATE": ("Date", "cat-date"),
    "CLE_API": ("Secret technique", "cat-tech"),
    "URL_PRIVEE": ("Lien interne", "cat-tech"),
    "FILTRE_RENFORCE": ("Code masqué", "cat-tech"),
    "TERME_MANUEL": ("Terme masqué", "cat-manuel"),
}


def formater_libelle_pastille(type_entite: str, numero: int | None = None) -> tuple[str, str]:
    """Traduit un type d'entité technique en étiquette lisible et classe CSS couleur."""
    if type_entite in _LIBELLES_COURTS_PASTILLES:
        libelle_base, classe = _LIBELLES_COURTS_PASTILLES[type_entite]
    elif type_entite.startswith("COL_"):
        nom = type_entite[4:].replace("_", " ").capitalize() or "Champ"
        libelle_base, classe = nom, "cat-colonne"
    else:
        libelle_base, classe = type_entite.replace("_", " ").capitalize(), "cat-id"

    if numero is not None:
        return f"{libelle_base} {numero}", classe
    return libelle_base, classe


def decouper_ligne_tableau_md(ligne: str) -> list[str]:
    """Découpe une ligne de tableau Markdown en cellules en respectant `\\|`."""
    propre = ligne.strip()
    if propre.startswith("|"):
        propre = propre[1:]
    if propre.endswith("|") and not propre.endswith("\\|"):
        propre = propre[:-1]

    cellules: list[str] = []
    courante: list[str] = []
    echappe = False
    for car in propre:
        if echappe:
            courante.append(car)
            echappe = False
        elif car == "\\":
            echappe = True
        elif car == "|":
            cellules.append("".join(courante).strip())
            courante = []
        else:
            courante.append(car)
    if echappe:
        courante.append("\\")
    cellules.append("".join(courante).strip())
    return cellules


def est_debut_tableau(lignes: list[str], index: int) -> bool:
    """Détermine si `lignes[index]` démarre un tableau Markdown valide."""
    if index + 1 >= len(lignes):
        return False
    ligne_entete = lignes[index].strip()
    ligne_sep = lignes[index + 1].strip()
    if "|" not in ligne_entete or not _PATTERN_SEP_TABLEAU.match(ligne_sep):
        return False
    nb_entetes = len(decouper_ligne_tableau_md(ligne_entete))
    nb_seps = len(decouper_ligne_tableau_md(ligne_sep))
    return nb_entetes >= 1 and nb_entetes == nb_seps


def _transformer_inline_placeholders(texte_brut: str) -> str:
    """Échappe le texte et remplace chaque `[[TYPE_NNN]]` par une pastille visuelle."""
    morceaux: list[str] = []
    position = 0
    for match in _PATTERN_PLACEHOLDER.finditer(texte_brut):
        morceaux.append(html.escape(texte_brut[position : match.start()], quote=True))
        type_entite = match.group(1)
        numero = int(match.group(2))
        libelle, classe = formater_libelle_pastille(type_entite, numero)
        balise = html.escape(match.group(0), quote=True)
        morceaux.append(
            f'<span class="pastille-masquee {classe}" '
            f'title="Repère envoyé à l&#x27;IA : {balise}">'
            f"{html.escape(libelle, quote=True)}</span>"
        )
        position = match.end()
    morceaux.append(html.escape(texte_brut[position:], quote=True))
    return "".join(morceaux)


def _transformer_inline_riche(texte_brut: str) -> str:
    """Échappe le texte puis applique une mise en forme Markdown simple et sûre."""
    # On échappe d'abord intégralement le texte : impossible d'injecter du HTML/JS.
    echappe = html.escape(texte_brut, quote=True)
    # Code inline en premier pour protéger son contenu d'un gras/italique ultérieur.
    codes: list[str] = []
    nonce = secrets.token_hex(6)

    def _stocker_code(match: re.Match[str]) -> str:
        idx = len(codes)
        codes.append(f"<code>{match.group(1)}</code>")
        return f"\x00{nonce}_{idx}\x00"

    echappe = _PATTERN_CODE_INLINE.sub(_stocker_code, echappe)
    echappe = _PATTERN_GRAS.sub(r"<strong>\1</strong>", echappe)
    echappe = _PATTERN_ITALIQUE.sub(r"<em>\1</em>", echappe)

    for idx, snippet in enumerate(codes):
        echappe = echappe.replace(f"\x00{nonce}_{idx}\x00", snippet)
    return echappe


def _rendre_tableau_html(
    entetes: list[str],
    lignes_corps: list[list[str]],
    rendre_cellule: object,
    style_excel: bool = False,
    max_lignes: int | None = None,
) -> str:
    """Construit un tableau HTML propre façon Excel ou tableau Word."""
    nb_total = len(lignes_corps)
    lignes_affichees = lignes_corps[:max_lignes] if max_lignes is not None else lignes_corps
    nb_cols = len(entetes)

    ths = "".join(f"<th>{rendre_cellule(c)}</th>" for c in entetes)  # type: ignore[operator]
    trs_list: list[str] = []
    for idx_ligne, cellules in enumerate(lignes_affichees, 1):
        cellules_norm = cellules[:nb_cols] + [""] * max(0, nb_cols - len(cellules))
        prefixe = f'<td class="col-index-excel">{idx_ligne}</td>' if style_excel else ""
        tds = "".join(
            f"<td>{rendre_cellule(c)}</td>" for c in cellules_norm  # type: ignore[operator]
        )
        trs_list.append(f"<tr>{prefixe}{tds}</tr>")

    th_index = '<th class="col-index-excel">#</th>' if style_excel else ""
    classe_table = "table-apercu table-excel" if style_excel else "table-apercu"
    bloc_table = (
        f'<div class="tableau-wrapper tableau-apercu-scroll">'
        f'<table class="{classe_table}">'
        f"<thead><tr>{th_index}{ths}</tr></thead>"
        f"<tbody>{''.join(trs_list)}</tbody>"
        f"</table></div>"
    )
    if max_lignes is not None and nb_total > max_lignes:
        bloc_table += (
            f'<p class="note-troncature">Aperçu limité aux {max_lignes} premières lignes '
            f"sur {nb_total} — l'intégralité du tableau est bien incluse dans la copie "
            "et les exports.</p>"
        )
    return bloc_table


def _rendre_blocs_markdown(
    texte: str,
    rendre_inline: object,
    style_excel: bool = False,
    max_lignes_tableur: int | None = None,
) -> str:
    """Convertit un texte structuré (paragraphes, titres, listes, tableaux) en HTML sûr."""
    if not texte or not texte.strip():
        return '<p class="apercu-vide">Aucun contenu à afficher.</p>'

    lignes = texte.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    blocs_html: list[str] = []
    i = 0
    total = len(lignes)

    while i < total:
        ligne = lignes[i]
        stripped = ligne.strip()

        if not stripped:
            i += 1
            continue

        # 1. Tableau Markdown
        if est_debut_tableau(lignes, i):
            entetes = decouper_ligne_tableau_md(lignes[i])
            i += 2
            lignes_corps: list[list[str]] = []
            while i < total and "|" in lignes[i] and lignes[i].strip():
                lignes_corps.append(decouper_ligne_tableau_md(lignes[i]))
                i += 1
            blocs_html.append(
                _rendre_tableau_html(
                    entetes,
                    lignes_corps,
                    rendre_inline,
                    style_excel=style_excel,
                    max_lignes=max_lignes_tableur,
                )
            )
            continue

        # 2. Séparateur horizontal
        if stripped in {"---", "***", "___"}:
            blocs_html.append("<hr>")
            i += 1
            continue

        # 3. Titre Markdown (# .. ######)
        match_titre = _PATTERN_TITRE_MD.match(stripped)
        if match_titre:
            niveau = min(len(match_titre.group(1)) + 1, 6)
            contenu_titre = rendre_inline(match_titre.group(2).strip())  # type: ignore[operator]
            blocs_html.append(f"<h{niveau}>{contenu_titre}</h{niveau}>")
            i += 1
            continue

        # 4. Citation (> ...)
        if stripped.startswith(">"):
            lignes_cit: list[str] = []
            while i < total and lignes[i].strip().startswith(">"):
                lignes_cit.append(lignes[i].strip().lstrip(">").strip())
                i += 1
            contenu_cit = "<br>".join(
                rendre_inline(c) for c in lignes_cit  # type: ignore[operator]
            )
            blocs_html.append(f"<blockquote>{contenu_cit}</blockquote>")
            continue

        # 5. Liste à puces
        if _PATTERN_LISTE_PUCE.match(ligne):
            items: list[str] = []
            while i < total:
                m_puce = _PATTERN_LISTE_PUCE.match(lignes[i])
                if not m_puce:
                    break
                items.append(
                    f"<li>{rendre_inline(m_puce.group(1).strip())}</li>"  # type: ignore[operator]
                )
                i += 1
            blocs_html.append(f"<ul>{''.join(items)}</ul>")
            continue

        # 6. Liste numérotée
        if _PATTERN_LISTE_NUM.match(ligne):
            items_num: list[str] = []
            while i < total:
                m_num = _PATTERN_LISTE_NUM.match(lignes[i])
                if not m_num:
                    break
                items_num.append(
                    f"<li>{rendre_inline(m_num.group(1).strip())}</li>"  # type: ignore[operator]
                )
                i += 1
            blocs_html.append(f"<ol>{''.join(items_num)}</ol>")
            continue

        # 7. Paragraphe standard (lignes consécutives jusqu'à ligne vide ou bloc spécial)
        lignes_para: list[str] = []
        while i < total:
            cour = lignes[i]
            cour_s = cour.strip()
            if (
                not cour_s
                or est_debut_tableau(lignes, i)
                or cour_s in {"---", "***", "___"}
                or _PATTERN_TITRE_MD.match(cour_s)
                or cour_s.startswith(">")
                or _PATTERN_LISTE_PUCE.match(cour)
                or _PATTERN_LISTE_NUM.match(cour)
            ):
                break
            lignes_para.append(rendre_inline(cour))  # type: ignore[operator]
            i += 1
        blocs_html.append(f"<p>{'<br>'.join(lignes_para)}</p>")

    return "\n".join(blocs_html)


def rendre_apercu_pseudonymise_html(
    texte_pseudo: str,
    est_tableur: bool = False,
    max_lignes_tableur: int = _LIMITE_LIGNES_APERCU_TABLEUR,
) -> str:
    """Rend le résultat pseudonymisé en feuille document ou tableau Excel sans `|` brut."""
    return _rendre_blocs_markdown(
        texte_pseudo,
        rendre_inline=_transformer_inline_placeholders,
        style_excel=est_tableur,
        max_lignes_tableur=max_lignes_tableur if est_tableur else None,
    )


def rendre_apercu_restaure_html(
    texte_restaure: str,
    plages_restaurees: list[tuple[int, int, str]] | None = None,
) -> str:
    """Rend la réponse IA restaurée en document riche propre (avec surlignage sûr optionnel)."""
    if not plages_restaurees:
        return _rendre_blocs_markdown(
            texte_restaure,
            rendre_inline=_transformer_inline_riche,
            style_excel=False,
            max_lignes_tableur=None,
        )

    nonce = secrets.token_hex(6)
    table_marqueurs: dict[str, tuple[str, str]] = {}
    texte_marque = texte_restaure
    compteur = 0

    for debut, fin, type_entite in sorted(
        plages_restaurees,
        key=lambda plage: plage[0],
        reverse=True,
    ):
        if not (0 <= debut < fin <= len(texte_restaure)):
            continue
        valeur = texte_restaure[debut:fin]
        # Encadre chaque sous-ligne séparément pour ne jamais casser le découpage Markdown.
        morceaux_val: list[str] = []
        for idx_ligne, sous_ligne in enumerate(valeur.split("\n")):
            if idx_ligne > 0:
                morceaux_val.append("\n")
            if sous_ligne:
                jeton = f"\x01{nonce}_{compteur}\x02"
                compteur += 1
                table_marqueurs[jeton] = (type_entite, sous_ligne)
                morceaux_val.append(jeton)
        texte_marque = texte_marque[:debut] + "".join(morceaux_val) + texte_marque[fin:]

    pattern_jeton = re.compile(rf"\x01{nonce}_(\d+)\x02")

    def _inline_restaure(segment: str) -> str:
        html_riche = _transformer_inline_riche(segment)

        def _substituer_mark(match: re.Match[str]) -> str:
            trouve = table_marqueurs.get(match.group(0))
            if trouve is None:
                return match.group(0)
            typ, val = trouve
            libelle, classe = formater_libelle_pastille(typ)
            val_ech = html.escape(val, quote=True)
            lib_ech = html.escape(libelle, quote=True)
            return (
                f'<mark class="donnee-restauree {classe}" '
                f'title="Donnée restaurée ({lib_ech})">{val_ech}</mark>'
            )

        return pattern_jeton.sub(_substituer_mark, html_riche)

    return _rendre_blocs_markdown(
        texte_marque,
        rendre_inline=_inline_restaure,
        style_excel=False,
        max_lignes_tableur=None,
    )


def rendre_apercu_source_surligne_html(
    texte_prepare: str,
    entites: list[EntiteSensible],
) -> str:
    """Rend le document source (Étape 2) avec les entités détectées surlignées en contexte.

    Les tableaux Markdown issus de Word/ODT sont également mis en forme en vrais tableaux
    HTML tout en surlignant chaque entité repérée.
    """
    # Remplace temporairement chaque occurrence par un marqueur interne sans collision
    # afin de traverser le découpage de blocs/tableaux sans décaler les index.
    nonce = secrets.token_hex(6)
    marqueurs: list[tuple[str, str, str]] = []
    texte_marque = texte_prepare
    for idx, entite in enumerate(
        sorted(entites, key=lambda e: e.position_debut, reverse=True)
    ):
        jeton = f"\x01{nonce}_{idx}\x02"
        marqueurs.append((jeton, entite.type_entite, entite.valeur_originale))
        texte_marque = (
            texte_marque[: entite.position_debut]
            + jeton
            + texte_marque[entite.position_fin :]
        )

    table_marqueurs = {jeton: (typ, val) for jeton, typ, val in marqueurs}
    pattern_jeton = re.compile(rf"\x01{nonce}_(\d+)\x02")

    def _inline_surligne(segment: str) -> str:
        morceaux: list[str] = []
        pos = 0
        for m in pattern_jeton.finditer(segment):
            morceaux.append(html.escape(segment[pos : m.start()], quote=True))
            trouve = table_marqueurs.get(m.group(0))
            if trouve is None:
                morceaux.append(html.escape(m.group(0), quote=True))
            else:
                typ, val = trouve
                libelle, classe = formater_libelle_pastille(typ)
                val_ech = html.escape(val, quote=True)
                lib_ech = html.escape(libelle, quote=True)
                morceaux.append(
                    f'<span class="surligne-entite {classe}" '
                    f'role="button" tabindex="0" aria-pressed="true" '
                    f'data-valeur-entite="{val_ech}" '
                    f'title="Cliquer pour exclure ou réinclure ({lib_ech})">'
                    f'{val_ech}<span class="surligne-tag">{lib_ech}</span>'
                    f"</span>"
                )
            pos = m.end()
        morceaux.append(html.escape(segment[pos:], quote=True))
        return "".join(morceaux)

    return _rendre_blocs_markdown(
        texte_marque,
        rendre_inline=_inline_surligne,
        style_excel=False,
        max_lignes_tableur=None,
    )
