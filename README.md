# Pseudonymisateur Local

Application web et bureautique 100 % hors internet pour pseudonymiser des documents avant de les soumettre à une IA externe, puis restaurer localement les valeurs d'origine dans la réponse.

## Ce que fait l'outil

- **Multi-formats + OCR local** : texte collé, `.pdf` (texte et scanné via `pypdfium2` + `rapidocr` / `onnxruntime` PP-OCRv5 Latin), `.docx`, `.odt`, `.xlsx`, `.ods` et `.csv`.
- **Parcours en 4 étapes** : détection française (noms, emails, téléphones, adresses, NIR, IBAN, SIREN/SIRET, montants), revue humaine interactive, chiffrement local (`Fernet` + `PBKDF2HMAC` 480 000 itérations) et restauration avec surlignage et comparateur de modifications.
- **Traçabilité RGPD** : attestation HTML/Markdown générée sans jamais recevoir le mapping en clair.
- **Deux modes** : serveur interne Docker (multi-utilisateurs, conteneur `read_only` sans réseau) ou mode Desktop autonome (`--desktop` / installeur Windows `.msi`).

## Démarrage rapide

```bash
# Installation locale (Python 3.11+, 3.12 recommandé)
uv venv --python 3.12 .venv
uv pip install --python .venv/Scripts/python.exe -e ".[ocr,dev]"

# Lancer en mode Desktop sécurisé (port libre sur 127.0.0.1, bouton Quitter)
.venv/Scripts/python.exe -m pseudonymisateur --desktop

# Ou en conteneur Docker (http://127.0.0.1:8000)
docker compose up --build -d
```

Vérifier les tests et le linter :

```bash
.venv/Scripts/ruff.exe check src tests scripts
.venv/Scripts/pytest.exe -q
```

## Sécurité et limites

- **100 % hors internet** : aucun appel externe, aucun CDN, aucune base de données, aucun mot de passe ni donnée originale dans les logs.
- **Relecture humaine obligatoire** : la pseudonymisation (Art. 4(5) RGPD) est réversible et ne remplace pas une anonymisation ; les quasi-identifiants et scans dégradés doivent être vérifiés à l'étape 2.
- **Comparateur de modifications** : actif sur les documents texte dans le parcours complet (étapes 1 à 4), désactivé sur les tableurs et plafonné au-delà de 400 Ko ou 1 500 paragraphes.

## Documentation

- [Déploiement Docker, variables d'environnement et sécurité](docs/deploiement.md)
- [Emballage bureautique Windows (.msi via Briefcase)](docs/emballage-desktop-briefcase.md)

## Licence

Distribué sous licence **PolyForm Noncommercial 1.0.0** ([LICENSE](LICENSE)) : usage, modification et partage libres pour tout usage non commercial ; exploitation commerciale interdite sans autorisation écrite de l'auteur.
