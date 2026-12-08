"""Comparateur local borné entre le document d'origine et la réponse IA restaurée.

Conçu pour rester rapide sur de longs documents (100+ pages) et sûr contre XSS :
- alignement par paragraphes normalisés (ignore les écarts purement cosmétiques
  comme les marqueurs Markdown ajoutés par l'IA ou les apostrophes typographiques) ;
- diff mot à mot borné uniquement sur les paires de paragraphes remplacés courts ;
- échappement intégral via `html.escape(..., quote=True)` avant toute balise HTML ;
- zéro `style=` inline (compatibilité CSP stricte).
"""

from __future__ import annotations

import difflib
import html
import re
from dataclasses import dataclass
from typing import Literal

ModeComparaison = Literal["detaille", "paragraphes", "tronque"]

_MAX_CARACTERES_DIFF_DETAILLE: int = 120_000
_MAX_CARACTERES_DIFF_PARAGRAPHES: int = 400_000
_MAX_PARAGRAPHES_DIFF: int = 1_500
_MAX_MOTS_DIFF_INTRA_PARAGRAPHE: int = 400

_PATTERN_PREFIXE_TITRE = re.compile(r"^\s*#{1,6}\s+")
_PATTERN_PREFIXE_PUCE = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
_PATTERN_MARQUEURS_MD = re.compile(r"(\*\*|__|~~|`)")
_PATTERN_ITALIQUE_MD = re.compile(r"(?<!\*)\*([^*\n]+?)\*(?!\*)")
_PATTERN_ESPACES = re.compile(r"[ \t]+")
_PATTERN_TOKENS_MOTS = re.compile(r"\S+|\s+")


@dataclass(frozen=True)
class ResultatComparaison:
    """Synthèse structurée et rendu HTML sûr des modifications détectées."""

    disponible: bool
    mode: ModeComparaison
    nb_paragraphes_identiques: int
    nb_paragraphes_modifies: int
    nb_paragraphes_ajoutes: int
    nb_paragraphes_supprimes: int
    html_diff: str
    message_info: str = ""

    @property
    def total_changements(self) -> int:
        """Nombre total de paragraphes modifiés, ajoutés ou supprimés."""
        return (
            self.nb_paragraphes_modifies
            + self.nb_paragraphes_ajoutes
            + self.nb_paragraphes_supprimes
        )


def decouper_en_paragraphes(texte: str) -> list[str]:
    """Découpe un texte en paragraphes logiques (en séparant titres et listes)."""
    lignes = texte.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    paragraphes: list[str] = []
    tampon: list[str] = []

    def _vider_tampon() -> None:
        if tampon:
            bloc = "\n".join(tampon).strip()
            if bloc:
                paragraphes.append(bloc)
            tampon.clear()

    for ligne in lignes:
        propre = ligne.strip()
        if not propre:
            _vider_tampon()
            continue
        est_item_isole = bool(
            _PATTERN_PREFIXE_TITRE.match(propre)
            or _PATTERN_PREFIXE_PUCE.match(propre)
            or propre.startswith("|")
        )
        if est_item_isole:
            _vider_tampon()
            paragraphes.append(propre)
        else:
            tampon.append(propre)

    _vider_tampon()
    return paragraphes


def normaliser_pour_comparaison(paragraphe: str) -> str:
    """Produit une clé normalisée ignorant la mise en forme Markdown cosmétique."""
    texte = paragraphe.replace("\r\n", "\n").replace("\r", "\n")
    texte = texte.replace("\u00a0", " ").replace("’", "'").replace("‘", "'")
    texte = texte.replace("«", '"').replace("»", '"').replace("“", '"').replace("”", '"')
    texte = _PATTERN_PREFIXE_TITRE.sub("", texte)
    texte = _PATTERN_PREFIXE_PUCE.sub("- ", texte)
    texte = _PATTERN_MARQUEURS_MD.sub("", texte)
    texte = _PATTERN_ITALIQUE_MD.sub(r"\1", texte)
    texte = _PATTERN_ESPACES.sub(" ", texte)
    return "\n".join(ligne.strip() for ligne in texte.split("\n")).strip()


def _echapper_avec_br(texte: str) -> str:
    """Échappe un texte contre XSS et convertit les sauts de ligne en `<br>`."""
    return html.escape(texte, quote=True).replace("\n", "<br>")


def _rendre_diff_mots(original: str, restaure: str) -> str:
    """Rend un diff mot à mot sûr (`<del>` / `<ins>`) sur deux paragraphes modifiés."""
    tokens_orig = _PATTERN_TOKENS_MOTS.findall(original)
    tokens_rest = _PATTERN_TOKENS_MOTS.findall(restaure)
    if (
        len(tokens_orig) > _MAX_MOTS_DIFF_INTRA_PARAGRAPHE
        or len(tokens_rest) > _MAX_MOTS_DIFF_INTRA_PARAGRAPHE
    ):
        return (
            f'<div class="diff-paire-longue">'
            f'<div class="diff-ligne-avant"><del class="diff-del">'
            f"{_echapper_avec_br(original)}</del></div>"
            f'<div class="diff-ligne-apres"><ins class="diff-ins">'
            f"{_echapper_avec_br(restaure)}</ins></div>"
            f"</div>"
        )

    norm_orig = [normaliser_pour_comparaison(t) if t.strip() else " " for t in tokens_orig]
    norm_rest = [normaliser_pour_comparaison(t) if t.strip() else " " for t in tokens_rest]
    matcher = difflib.SequenceMatcher(None, norm_orig, norm_rest, autojunk=False)
    morceaux: list[str] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            morceaux.append(_echapper_avec_br("".join(tokens_rest[j1:j2])))
        elif tag == "delete":
            seg = "".join(tokens_orig[i1:i2])
            morceaux.append(f'<del class="diff-mot-suppr">{_echapper_avec_br(seg)}</del>')
        elif tag == "insert":
            seg = "".join(tokens_rest[j1:j2])
            morceaux.append(f'<ins class="diff-mot-ajout">{_echapper_avec_br(seg)}</ins>')
        elif tag == "replace":
            seg_o = "".join(tokens_orig[i1:i2])
            seg_r = "".join(tokens_rest[j1:j2])
            morceaux.append(f'<del class="diff-mot-suppr">{_echapper_avec_br(seg_o)}</del>')
            morceaux.append(f'<ins class="diff-mot-ajout">{_echapper_avec_br(seg_r)}</ins>')
    return "".join(morceaux)


def comparer_textes(texte_original: str, texte_restaure: str) -> ResultatComparaison:
    """Compare localement le texte déposé (étape 1) et le texte restauré (étape 4)."""
    if not texte_original.strip() or not texte_restaure.strip():
        return ResultatComparaison(
            disponible=False,
            mode="tronque",
            nb_paragraphes_identiques=0,
            nb_paragraphes_modifies=0,
            nb_paragraphes_ajoutes=0,
            nb_paragraphes_supprimes=0,
            html_diff="",
            message_info="Comparaison indisponible : l'un des deux textes est vide.",
        )

    volume_max = max(len(texte_original), len(texte_restaure))
    if volume_max > _MAX_CARACTERES_DIFF_PARAGRAPHES:
        return ResultatComparaison(
            disponible=False,
            mode="tronque",
            nb_paragraphes_identiques=0,
            nb_paragraphes_modifies=0,
            nb_paragraphes_ajoutes=0,
            nb_paragraphes_supprimes=0,
            html_diff="",
            message_info=(
                "Document très volumineux : la comparaison automatique est désactivée "
                "pour préserver la réactivité de l'application."
            ),
        )

    paras_orig = decouper_en_paragraphes(texte_original)
    paras_rest = decouper_en_paragraphes(texte_restaure)
    if len(paras_orig) > _MAX_PARAGRAPHES_DIFF or len(paras_rest) > _MAX_PARAGRAPHES_DIFF:
        return ResultatComparaison(
            disponible=False,
            mode="tronque",
            nb_paragraphes_identiques=0,
            nb_paragraphes_modifies=0,
            nb_paragraphes_ajoutes=0,
            nb_paragraphes_supprimes=0,
            html_diff="",
            message_info=(
                "Trop de paragraphes pour une comparaison visuelle rapide "
                f"(plafond : {_MAX_PARAGRAPHES_DIFF} paragraphes)."
            ),
        )

    mode: ModeComparaison = (
        "detaille" if volume_max <= _MAX_CARACTERES_DIFF_DETAILLE else "paragraphes"
    )
    cles_orig = [normaliser_pour_comparaison(p) for p in paras_orig]
    cles_rest = [normaliser_pour_comparaison(p) for p in paras_rest]
    matcher = difflib.SequenceMatcher(None, cles_orig, cles_rest, autojunk=False)

    nb_egaux = 0
    nb_modifies = 0
    nb_ajoutes = 0
    nb_supprimes = 0
    blocs_html: list[str] = []

    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            for p_rest in paras_rest[j1:j2]:
                nb_egaux += 1
                blocs_html.append(
                    f'<div class="diff-bloc diff-egal">'
                    f'<p class="diff-contenu">{_echapper_avec_br(p_rest)}</p>'
                    f"</div>"
                )
        elif tag == "delete":
            for p_orig in paras_orig[i1:i2]:
                nb_supprimes += 1
                blocs_html.append(
                    f'<div class="diff-bloc diff-supprime">'
                    f'<span class="diff-badge diff-badge-suppr">Supprimé</span>'
                    f'<p class="diff-contenu"><del class="diff-del">'
                    f"{_echapper_avec_br(p_orig)}</del></p>"
                    f"</div>"
                )
        elif tag == "insert":
            for p_rest in paras_rest[j1:j2]:
                nb_ajoutes += 1
                blocs_html.append(
                    f'<div class="diff-bloc diff-ajoute">'
                    f'<span class="diff-badge diff-badge-ajout">Ajouté</span>'
                    f'<p class="diff-contenu"><ins class="diff-ins">'
                    f"{_echapper_avec_br(p_rest)}</ins></p>"
                    f"</div>"
                )
        elif tag == "replace":
            nb_paires = min(i2 - i1, j2 - j1)
            for k in range(nb_paires):
                p_orig = paras_orig[i1 + k]
                p_rest = paras_rest[j1 + k]
                nb_modifies += 1
                if mode == "detaille":
                    corps = _rendre_diff_mots(p_orig, p_rest)
                else:
                    corps = (
                        f'<div class="diff-paire-longue">'
                        f'<div class="diff-ligne-avant"><del class="diff-del">'
                        f"{_echapper_avec_br(p_orig)}</del></div>"
                        f'<div class="diff-ligne-apres"><ins class="diff-ins">'
                        f"{_echapper_avec_br(p_rest)}</ins></div>"
                        f"</div>"
                    )
                blocs_html.append(
                    f'<div class="diff-bloc diff-modifie">'
                    f'<span class="diff-badge diff-badge-modif">Modifié</span>'
                    f'<div class="diff-contenu">{corps}</div>'
                    f"</div>"
                )
            for p_orig in paras_orig[i1 + nb_paires : i2]:
                nb_supprimes += 1
                blocs_html.append(
                    f'<div class="diff-bloc diff-supprime">'
                    f'<span class="diff-badge diff-badge-suppr">Supprimé</span>'
                    f'<p class="diff-contenu"><del class="diff-del">'
                    f"{_echapper_avec_br(p_orig)}</del></p>"
                    f"</div>"
                )
            for p_rest in paras_rest[j1 + nb_paires : j2]:
                nb_ajoutes += 1
                blocs_html.append(
                    f'<div class="diff-bloc diff-ajoute">'
                    f'<span class="diff-badge diff-badge-ajout">Ajouté</span>'
                    f'<p class="diff-contenu"><ins class="diff-ins">'
                    f"{_echapper_avec_br(p_rest)}</ins></p>"
                    f"</div>"
                )

    message_info = ""
    total_changements = nb_modifies + nb_ajoutes + nb_supprimes
    if total_changements == 0:
        message_info = (
            "Aucune modification de contenu détectée par rapport au document déposé à l'étape 1."
        )
    elif mode == "paragraphes":
        message_info = (
            "Document long : comparaison affichée paragraphe par paragraphe pour rester fluide."
        )
    elif (
        nb_egaux == 0
        and len(paras_orig) >= 3
        and len(paras_rest) >= 1
        and matcher.ratio() < 0.15
    ):
        message_info = (
            "La réponse de l'IA diffère fortement du document d'origine "
            "(par exemple un résumé ou un nouveau courrier)."
        )

    return ResultatComparaison(
        disponible=True,
        mode=mode,
        nb_paragraphes_identiques=nb_egaux,
        nb_paragraphes_modifies=nb_modifies,
        nb_paragraphes_ajoutes=nb_ajoutes,
        nb_paragraphes_supprimes=nb_supprimes,
        html_diff="\n".join(blocs_html),
        message_info=message_info,
    )
