# Pseudonymisateur Local

Application web et bureautique 100 % hors internet permettant de pseudonymiser des documents multi-formats avant de les soumettre à une IA externe, puis de restaurer localement les valeurs d'origine dans la réponse produite.

Conçue sans base de données, sans appel réseau externe et sans persistance de secrets, elle fonctionne aussi bien en conteneur Docker interne (multi-utilisateurs sur réseau local) qu'en application bureautique autonome Windows (mode `--desktop` / installeur `.msi`).

## Fonctionnalités

- **Formats pris en charge** : texte collé, PDF texte (`.pdf`), PDF scannés image (`.pdf` via OCR CPU local), Word (`.docx`), LibreOffice Writer (`.odt`), Excel (`.xlsx`), LibreOffice Calc (`.ods`) et CSV (`.csv`).
- **Détection française et validations mathématiques** : noms propres avec civilités et particules, emails, téléphones, adresses postales, NIR, IBAN (contrôle MOD-97 + tolérance OCR sur structures SEPA/FR), cartes bancaires (Luhn), SIREN/SIRET, montants, références internes, dates, clés API et URL internes.
- **Revue humaine interactive (parcours en 4 étapes)** : surlignage des entités dans le document source, exclusion ou réinclusion en un clic, ajout de termes manuels (ou par sélection de texte), sélection des colonnes sensibles sur tableurs et filtre renforcé optionnel.
- **Chiffrement réversible local** : table de correspondance chiffrée par Fernet (AES-128-CBC + HMAC-SHA256) avec dérivation `PBKDF2HMAC` (SHA-256, 480 000 itérations, sel aléatoire 16 octets). Deux modes au choix : aller-retour rapide en mémoire vive (clé éphémère générée par le navigateur) ou sauvegarde chiffrée (`.mapping.enc`) protégée par mot de passe.
- **Restauration, comparateur et surlignage** : réinjection des données d'origine en une passe, surlignage visuel des valeurs restaurées (retiré automatiquement lors de la copie vers Word / Outlook), export `.docx` neuf purgé de métadonnées, et onglet « Modifications » comparant localement le texte déposé et la réponse restaurée (paragraphe par paragraphe puis mot à mot, borné pour rester fluide sur les longs documents).
- **OCR 100 % hors-ligne** : rasterisation page par page (`pypdfium2`) et reconnaissance CPU latine (`rapidocr` + `onnxruntime`, modèle `PP-OCRv5 Latin`), détection automatique à l'étape 1 et onglet dédié de compilation multi-PDF vers texte/Markdown.
- **Traçabilité RGPD** : génération d'une attestation HTML / Markdown (Art. 4(5), 5(1)(c), 25 et 32 RGPD) basée uniquement sur les catégories et compteurs, sans jamais recevoir le mapping en clair.

## Prérequis et installation locale

Prérequis : Python 3.11+ (3.12 recommandé) et `uv` ou `pip`.

```bash
# Création de l'environnement virtuel
uv venv --python 3.12 .venv

# Installation complète (OCR hors-ligne + outils de développement)
uv pip install --python .venv/Scripts/python.exe -e ".[ocr,dev]"
```

Sous Linux / macOS, remplacer `.venv/Scripts/python.exe` par `.venv/bin/python`.

### Lancement

```bash
# Mode serveur local développeur (port 8000)
.venv/Scripts/python.exe -m pseudonymisateur --ouvrir-navigateur

# Mode Desktop autonome sécurisé (port libre sur 127.0.0.1, cookie HttpOnly; SameSite=Strict, bouton Quitter)
.venv/Scripts/python.exe -m pseudonymisateur --desktop
```

### Tests et qualité

```bash
.venv/Scripts/ruff.exe check src tests scripts
.venv/Scripts/pytest.exe -q
```

## Déploiement Docker (serveur interne)

L'image Docker est construite en multi-stage sans accès root (`appuser`, UID 10001) et embarque les 3 modèles ONNX français au moment du build afin de tourner ensuite avec le réseau coupé et le système de fichiers en lecture seule.

```bash
docker compose up --build -d
```

Vérification de santé : `GET http://127.0.0.1:8000/sante` retourne l'état, la version, le mode (`serveur` ou `desktop`) et la disponibilité de l'OCR.

Pour une exposition sur un réseau interne multi-utilisateurs, placer l'application derrière un reverse proxy HTTPS interne (relayer l'en-tête `Host` pour la protection anti-CSRF, régler `client_max_body_size` selon les lots PDF attendus et prévoir un timeout d'au moins `120 s` pour les gros documents OCR).

## Emballage bureautique Windows (`.msi`)

Le même code peut être empaqueté en installeur Windows autonome (sans Python préalable et sans droits administrateur grâce au mode `perUserOrMachine`) avec Briefcase. La procédure complète est décrite dans [docs/emballage-desktop-briefcase.md](docs/emballage-desktop-briefcase.md).

## Variables d'environnement optionnelles

| Variable | Défaut | Rôle |
|---|---|---|
| `PSEUDO_HOST` | `127.0.0.1` | Adresse d'écoute en mode serveur |
| `PSEUDO_PORT` | `8000` | Port TCP d'écoute (`0` pour choix dynamique) |
| `PSEUDO_MODE_DESKTOP` | `false` | Active le mode Desktop par défaut (`1`, `true`, `oui`) |
| `PSEUDO_TAILLE_MAX_MO` | `25` | Taille maximale d'un fichier uploadé (Mo) |
| `PSEUDO_OCR_DPI` | `200` | Résolution de rendu PDF vers image pour l'OCR |
| `PSEUDO_OCR_MAX_PAGES` | `150` | Nombre maximal de pages OCR par tâche |
| `PSEUDO_OCR_MAX_PDFS` | `20` | Nombre maximal de PDF dans un lot |
| `PSEUDO_OCR_MAX_LOT_MO` | `100` | Taille cumulée maximale d'un lot PDF (Mo) |
| `PSEUDO_OCR_WORKERS` | `2` | Nombre de threads dédiés aux tâches OCR |
| `PSEUDO_TTL_JOB_OCR` | `900` | Durée de rétention en mémoire d'un résultat OCR (secondes) |

## Architecture sécurité et RGPD

- **Zéro persistance de secrets** : ni les mots de passe ni les valeurs originales d'entités ne sont écrits sur disque ou dans les logs.
- **Validation des uploads** : contrôle de taille au streaming et par `Content-Length`, signatures binaires (magic bytes), validation structurelle OOXML/ODF, protection anti-zip-bomb (lecture bornée par blocs), protection anti-doublons ZIP, anti-symlinks et protection XXE (`defusedxml`).
- **Exports assainis** : les fichiers `.docx` et `.xlsx` téléchargés sont générés neufs, purgés des métadonnées d'auteur et protégés contre l'injection de formules tableur.
- **En-têtes HTTP durcis** : CSP stricte (`default-src 'none'`, zéro script/style inline, zéro CDN externe), protection anti-CSRF (`Sec-Fetch-Site` et `Origin`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`.
- **Cloisonnement Desktop** : écoute limitée à `127.0.0.1` sur socket pré-bindé, vérification anti-DNS Rebinding de l'en-tête `Host`, jeton de démarrage à usage unique (TTL 120 s) échangé contre un cookie `HttpOnly; SameSite=Strict`.
- **Nuance juridique RGPD** : la pseudonymisation (Art. 4(5) RGPD) est réversible et ne constitue pas une anonymisation irréversible. Une relecture humaine reste obligatoire avant tout envoi vers une IA externe, en particulier pour les quasi-identifiants.

## Limites connues

- La qualité de l'OCR dépend de la netteté et de la résolution du document scanné (les mentions manuscrites ou très dégradées nécessitent une relecture attentive).
- La détection automatique repose sur des règles françaises et des validations mathématiques : les noms rares ou informations indirectement identifiantes doivent être vérifiés à l'étape 2.
- Le comparateur de modifications à l'étape 4 est désactivé sur les tableurs et plafonné sur les très gros documents (> 400 Ko ou > 1 500 paragraphes) afin de préserver la réactivité du serveur.

## Licence

Ce projet est distribué sous licence **PolyForm Noncommercial 1.0.0** (voir [LICENSE](LICENSE)).

- Utilisation, consultation, modification et partage autorisés pour tout **usage non commercial** (usage personnel, recherche, enseignement, organismes publics et associations à but non lucratif).
- Toute exploitation commerciale, revente ou intégration dans une offre commerciale est interdite sans autorisation écrite préalable de l'auteur.
