# Déploiement Docker, configuration et sécurité

## Déploiement Docker (réseau interne)

L'image multi-stage tourne sans privilèges (`appuser`, UID 10001) et embarque les 3 modèles ONNX français au moment du build afin de fonctionner ensuite sans accès réseau et avec le système de fichiers en lecture seule (`read_only: true`, `tmpfs` `/tmp` 256 Mo).

```bash
docker compose up --build -d
```

Le endpoint `GET http://127.0.0.1:8000/sante` retourne l'état du service, la version, le mode (`serveur` ou `desktop`) et la disponibilité de l'OCR.

Pour une exposition multi-utilisateurs sur un réseau interne, placer l'application derrière un reverse proxy HTTPS :
- relayer l'en-tête `Host` (requis par la protection anti-CSRF) ;
- adapter `client_max_body_size` aux lots PDF attendus (ex. `30m` à `110m`) ;
- prévoir un timeout proxy d'au moins `120 s` pour les traitements OCR volumineux.

## Variables d'environnement optionnelles

| Variable | Défaut | Rôle |
|---|---|---|
| `PSEUDO_HOST` | `127.0.0.1` | Adresse d'écoute en mode serveur |
| `PSEUDO_PORT` | `8000` | Port TCP d'écoute (`0` pour choix dynamique) |
| `PSEUDO_MODE_DESKTOP` | `false` | Active le mode Desktop par défaut (`1`, `true`, `oui`) |
| `PSEUDO_TAILLE_MAX_UPLOAD_MO` | `25` | Taille maximale d'un fichier uploadé (Mo) |
| `PSEUDO_OCR_DPI` | `200` | Résolution de rendu PDF vers image pour l'OCR |
| `PSEUDO_OCR_MAX_PAGES` | `150` | Nombre maximal de pages OCR par tâche |
| `PSEUDO_OCR_MAX_PDFS` | `20` | Nombre maximal de PDF dans un lot |
| `PSEUDO_OCR_MAX_LOT_MO` | `100` | Taille cumulée maximale d'un lot PDF (Mo) |
| `PSEUDO_OCR_WORKERS` | `2` | Nombre de threads dédiés aux tâches OCR |
| `PSEUDO_TTL_JOB_OCR` | `900` | Durée de rétention en mémoire d'un résultat OCR (secondes) |

## Mesures de sécurité appliquées

- **Uploads** : contrôle `Content-Length`, lecture bornée par blocs, signatures binaires (magic bytes), validation OOXML/ODF, anti-zip-bomb, anti-doublons ZIP, anti-symlinks et protection XXE (`defusedxml`).
- **Exports** : fichiers `.docx` et `.xlsx` générés neufs, purgés de métadonnées d'auteur et protégés contre l'injection de formules tableur.
- **HTTP** : CSP stricte (`default-src 'none'`), anti-CSRF (`Sec-Fetch-Site` et `Origin`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`.
- **Mode Desktop** : socket pré-bindé sur `127.0.0.1`, vérification anti-DNS Rebinding sur `Host`, jeton de démarrage à usage unique (TTL 120 s) échangé contre un cookie `HttpOnly; SameSite=Strict`.
