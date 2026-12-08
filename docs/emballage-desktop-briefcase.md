# Emballage Desktop Windows (Briefcase `.msi`)

Ce guide décrit la construction de l'application bureautique autonome Windows (`.msi`) destinée aux postes isolés hors réseau ou aux utilisateurs ne disposant pas d'un serveur Docker interne.

## 1. Principe et garanties de sécurité du mode Desktop

Le code métier et l'interface sont identiques à la version serveur Docker. En mode Desktop (`--desktop`, ou automatiquement lors d'un lancement emballé Briefcase / sans console `pythonw.exe`) :

- **Écoute strictement locale** : `127.0.0.1` uniquement, sur un socket TCP dynamique pré-bindé avant le démarrage d'Uvicorn (aucun conflit de port ni fenêtre TOCTOU).
- **Protection anti-DNS Rebinding** : chaque requête vérifie que l'en-tête HTTP `Host` désigne la boucle locale (`127.0.0.1` ou `localhost`), y compris sur `/sante` et `/session/demarrer`.
- **Session locale protégée** : au démarrage, le lanceur génère un jeton aléatoire 256 bits à usage unique (durée de vie 120 s), ouvre le navigateur sur `/session/demarrer?jeton=...`, l'échange contre un cookie `HttpOnly; SameSite=Strict` (secret distinct du jeton URL) et redirige (`303`, `Referrer-Policy: no-referrer`) vers `/`. Toute requête locale sans ce cookie reçoit `403`.
- **Arrêt propre intégré** : un bouton « Quitter » apparaît dans la barre supérieure (absent en mode serveur Docker/LAN) pour purger la mémoire vive et arrêter proprement Uvicorn.
- **Compatibilité `pythonw.exe` et proxy d'entreprise** : les flux `stdout`/`stderr` sont sécurisés sans console et la sonde locale `/sante` contourne le proxy HTTP système.

## 2. Test rapide du mode Desktop en local (avant emballage)

```powershell
.venv\Scripts\python.exe -m pseudonymisateur --desktop
```

## 3. Construire l'installeur Windows `.msi` avec Briefcase

### Prérequis (machine de build Windows avec accès internet)

```powershell
uv pip install --python .venv\Scripts\python.exe -e ".[ocr,desktop,dev]"
```

### Étapes de construction (100 % hors-ligne à l'exécution)

1. Créer le squelette applicatif Windows (télécharge le runtime Python embarqué et les dépendances) :
   ```powershell
   .venv\Scripts\briefcase.exe create windows --no-input
   ```
2. Pré-embarquer les 3 modèles ONNX français (`PP-OCRv5 Latin`) dans le bundle afin que l'installeur fonctionne sans internet dès le premier lancement :
   ```powershell
   .venv\Scripts\python.exe scripts\preparer_modeles_desktop.py
   ```
3. Compiler le lanceur Windows :
   ```powershell
   .venv\Scripts\briefcase.exe build windows --no-input
   ```
4. Générer le paquet `.msi` (Briefcase télécharge WiX Toolset automatiquement si absent) :
   ```powershell
   .venv\Scripts\briefcase.exe package windows --no-input
   ```

Le fichier `.msi` généré se trouve dans `dist/` (exclu de Git). Il est configuré en portée `perUserOrMachine` (installation possible dans le profil utilisateur sans droits administrateur, ou pour tous les utilisateurs par un administrateur).

## 4. Validation sur un poste Windows vierge

Avant diffusion, tester le `.msi` sur une VM ou un poste Windows sans Python installé et coupé d'internet :

1. Installer le `.msi` et lancer « Pseudonymisateur Local » depuis le menu Démarrer.
2. Vérifier l'ouverture automatique du navigateur sans fenêtre console noire.
3. Tester un fichier `.docx` et un PDF scanné (vérifier la reconnaissance des accents et noms propres sans réseau).
4. Cliquer sur « Quitter » dans la barre supérieure et vérifier que le processus disparaît du Gestionnaire des tâches.

> **Note SmartScreen** : sur les postes gérés par Windows Defender SmartScreen, prévoir une signature Authenticode interne ou une autorisation par stratégie système avant diffusion large.
