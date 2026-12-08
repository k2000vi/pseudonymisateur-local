# Pseudonymisateur local

Application web et bureautique pour masquer localement les données personnelles d'un document avant de le soumettre à une IA externe, puis restaurer les valeurs d'origine dans la réponse reçue.

Elle prend en charge le texte collé, les PDF (texte ou scannés par OCR), les documents Word et LibreOffice Writer ainsi que les classeurs Excel, LibreOffice Calc et CSV. Le parcours enchaîne détection automatique, revue humaine, chiffrement réversible de la table de correspondance et génération d'une fiche de traçabilité RGPD.

## Installation et lancement

Prérequis : Python 3.11+ (3.12 recommandé) et `uv`, ou Docker avec Compose.

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/Scripts/python.exe -e ".[ocr,dev]"

# Mode bureautique local (ouvre le navigateur sur 127.0.0.1)
.venv/Scripts/python.exe -m pseudonymisateur --desktop

# Ou en conteneur Docker (http://127.0.0.1:8000)
docker compose up --build -d
```

Sous Linux ou macOS, remplacer `.venv/Scripts/python.exe` par `.venv/bin/python`.

Pour générer un installeur Windows autonome `.msi`, suivre [docs/emballage-desktop-briefcase.md](docs/emballage-desktop-briefcase.md).

## Tests

```bash
.venv/Scripts/ruff.exe check src tests scripts
.venv/Scripts/pytest.exe -q
```

## Limites majeures

L'outil fonctionne sans base de données et sans appel externe pendant l'usage. Les modèles OCR sont déjà embarqués dans l'image Docker et dans l'installeur Windows ; en installation Python locale, un accès réseau est nécessaire au premier lancement de l'OCR.

Au sens de l'article 4(5) du RGPD, la pseudonymisation reste réversible et diffère d'une anonymisation. Une relecture humaine à l'étape de révision est obligatoire avant tout envoi vers un service tiers, notamment pour les scans dégradés ou les informations indirectement identifiantes.

L'aperçu comparatif des modifications en fin de parcours couvre les documents texte courants ; il est désactivé sur les tableurs et sur les documents très volumineux.

## Licence

Distribué sous licence PolyForm Noncommercial 1.0.0 ([LICENSE](LICENSE)). L'utilisation, la modification et le partage sont autorisés pour tout usage non commercial ; l'exploitation commerciale est interdite sans accord de l'auteur.
