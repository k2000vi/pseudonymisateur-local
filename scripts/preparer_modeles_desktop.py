"""Prépare le bundle Windows Briefcase avec les modèles ONNX PP-OCRv5 Latin pré-embarqués.

À exécuter entre `briefcase create windows` (ou `briefcase update windows`) et
`briefcase package windows` afin que le `.msi` fonctionne 100 % hors internet
sur un poste Windows vierge sans aucun téléchargement au premier lancement.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

from pseudonymisateur.ocr_compilateur import precharger_moteur_ocr

MODELES_ONNX_REQUIS: tuple[str, ...] = (
    "PP-OCRv6_det_small.onnx",
    "ch_ppocr_mobile_v2.0_cls_mobile.onnx",
    "latin_PP-OCRv5_rec_mobile.onnx",
)


def _dossier_modeles_source() -> Path:
    """Télécharge/valide les 3 modèles ONNX dans l'environnement local et renvoie leur dossier."""
    precharger_moteur_ocr()
    import rapidocr

    dossier = Path(rapidocr.__file__).parent / "models"
    if not dossier.is_dir():
        raise FileNotFoundError(f"Dossier des modèles RapidOCR introuvable : {dossier}")
    return dossier


def _trouver_dossier_modeles_bundle(racine_projet: Path) -> Path:
    """Localise le dossier `rapidocr/models` dans le répertoire `build/` généré par Briefcase."""
    racine_build = racine_projet / "build" / "pseudonymisateur" / "windows"
    if not racine_build.is_dir():
        raise FileNotFoundError(
            "Le dossier de build Briefcase Windows est introuvable. "
            "Exécutez d'abord `briefcase create windows`."
        )

    candidats = list(racine_build.rglob("app_packages/rapidocr/models"))
    if not candidats:
        raise FileNotFoundError(
            "Le dossier `app_packages/rapidocr/models` est introuvable dans le build Briefcase."
        )
    return candidats[0]


def embarquer_modeles_dans_bundle(racine_projet: Path) -> list[Path]:
    """Copie les 3 modèles ONNX validés dans le bundle Windows Briefcase."""
    source = _dossier_modeles_source()
    cible = _trouver_dossier_modeles_bundle(racine_projet)
    cible.mkdir(parents=True, exist_ok=True)

    copies: list[Path] = []
    for nom_modele in MODELES_ONNX_REQUIS:
        fichier_src = source / nom_modele
        if not fichier_src.is_file():
            raise FileNotFoundError(f"Modèle ONNX manquant dans l'environnement : {fichier_src}")
        fichier_dst = cible / nom_modele
        shutil.copy2(fichier_src, fichier_dst)
        copies.append(fichier_dst)
    return copies


def main() -> int:
    """Point d'entrée CLI du script de préparation offline Briefcase."""
    racine = Path(__file__).resolve().parent.parent
    try:
        copies = embarquer_modeles_dans_bundle(racine)
    except (FileNotFoundError, RuntimeError, OSError) as erreur:
        print(f"Erreur : {erreur}", file=sys.stderr)
        return 1

    print(f"Modèles ONNX pré-embarqués ({len(copies)} fichiers) :")
    for chemin in copies:
        print(f"  - {chemin}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
