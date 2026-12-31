# Plateforme CTI intelligente et décentralisée

Prototype académique du module **Intelligence Artificielle Avancée et Blockchain** (ENSA Marrakech, 2026–2027).
La plateforme analyse un rapport de cybermenace, l'enrichit, le partage dans MISP et le fait valider par
trois organisations simulées (A, B et C) sur une blockchain Ethereum locale.

```text
Rapport → NLP (IOC) → ML (catégorie) → MITRE ATT&CK → MISP → Ethereum (empreinte, votes) → score et corrélations
```

> Prototype non destiné à la production. La blockchain garantit l'intégrité d'un rapport, pas sa véracité.

- [1. Prérequis](#1-prérequis)
- [2. Installation](#2-installation)
- [3. Lancement](#3-lancement)
- [4. Tests et évaluation](#4-tests-et-évaluation)
- [5. Démonstration pour la soutenance](#5-démonstration-pour-la-soutenance)
- [6. MISP réel avec Docker (facultatif)](#6-misp-réel-avec-docker-facultatif)
- [7. Organisation du dépôt](#7-organisation-du-dépôt)
- [8. Sécurité](#8-sécurité)
- [9. Limites connues](#9-limites-connues)
- [10. Dépannage](#10-dépannage)

## 1. Prérequis

| Outil | Version | Vérification |
|---|---|---|
| Git | récente | `git --version` |
| Python | 3.11 à 3.13 | `python --version` |
| Node.js (avec npm) | 22 LTS | `node --version` |
| Docker et Compose | 25+ / 2.17+, **seulement pour un MISP réel** | `docker compose version` |

Compter environ 1,5 Go d'espace disque. Internet sert à l'installation ; ensuite, tout fonctionne hors ligne
avec le MISP simulé. Ports utilisés : 8545 (Hardhat), 8000 (API) et 8501 (interface).

## 2. Installation

Toutes les commandes partent de la racine du dépôt.

**Windows (PowerShell)**

```powershell
git clone https://github.com/eamalea/intelligent-decentralized-cti.git
cd intelligent-decentralized-cti
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
cd blockchain
npm ci
cd ..
python scripts/init_env.py
```

Si PowerShell refuse l'activation : `Set-ExecutionPolicy -Scope Process RemoteSigned`, puis recommencer.

**Linux ou macOS**

```bash
git clone https://github.com/eamalea/intelligent-decentralized-cti.git
cd intelligent-decentralized-cti
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt
(cd blockchain && npm ci)
python scripts/init_env.py
```

`init_env.py` crée le fichier `.env` à partir de `.env.example`, avec une clé d'API aléatoire par organisation.
Aucune autre configuration n'est nécessaire pour la démonstration : MISP est simulé et le nœud Hardhat signe avec
ses propres comptes de test. Le modèle de classification est déjà entraîné et versionné dans `p1_ai/models/`.

## 3. Lancement

### Tout en une commande

```bash
python scripts/start_all.py
```

Le script lance le nœud Hardhat, déploie le contrat, puis démarre l'API et l'interface. `Ctrl+C` arrête tout.
Les journaux sont dans `var/logs/`.

### Service par service

Un terminal par service, **dans cet ordre**. Activer `.venv` dans les terminaux 3 et 4.

| # | Service | Dossier | Commande |
|---|---|---|---|
| 1 | Blockchain locale (laisser ouvert) | `blockchain/` | `npm run node` |
| 2 | Déploiement du contrat (se termine seul) | `blockchain/` | `npm run deploy:local` |
| 3 | API FastAPI | racine | `uvicorn backend.main:app --port 8000` |
| 4 | Interface Streamlit | racine | `streamlit run frontend/app.py` |

| Adresse | Contenu |
|---|---|
| http://127.0.0.1:8501 | Interface |
| http://127.0.0.1:8000/docs | Documentation OpenAPI interactive |
| http://127.0.0.1:8000/health | État de l'API, de MISP et de la blockchain |

Le déploiement écrit l'adresse et l'ABI du contrat dans `blockchain/deployments/localhost.json`, que l'API lit
seule. **Le nœud Hardhat oublie tout quand il s'arrête** : après un redémarrage, relancer `npm run deploy:local`.
L'API détecte le nouveau contrat et demande de soumettre à nouveau les rapports concernés.

## 4. Tests et évaluation

| Vérification | Dossier | Commande |
|---|---|---|
| Contrat Solidity (20 tests) | `blockchain/` | `npm test` |
| Backend, MISP, Web3, API, interface et bout en bout | racine | `python -m pytest` |
| Module IA : NLP, ML, MITRE | `p1_ai/` | `python -m pytest` |
| Métriques : Precision, Recall, F1, matrices de confusion | racine | `python scripts/evaluate.py` |
| Même évaluation après réentraînement complet | racine | `python scripts/evaluate.py --retrain` |
| Scénario A/B/C sur les services lancés | racine | `python scripts/demo.py` |

`pytest` démarre lui-même un nœud Hardhat jetable : inutile de lancer les services. Un test est ignoré par défaut,
celui qui exige un MISP réel (section 6). Dans `p1_ai/`, les tests liés à PyTorch ou aux gros modèles non
versionnés sont aussi ignorés.

Résultats du modèle versionné (détail et matrices : [docs/evaluation/RESULTS.md](docs/evaluation/RESULTS.md)) :

| Module | Jeu de test | Precision | Recall | F1 |
|---|---|---|---|---|
| Classification | 197 extraits ATT&CK, groupes jamais vus | 0,955 | 0,943 | 0,949 (macro) |
| Classification | 40 avis CISA réels | 0,740 | 0,727 | 0,733 (macro) |
| Extraction d'IOC | 45 avis CISA réels | 0,895 | 0,975 | 0,933 |
| Corrélation | 40 paires annotées | 0,750 | 0,300 | 0,429 |

## 5. Démonstration pour la soutenance

### Avant de passer

1. `python scripts/reset_demo.py` (API arrêtée) efface les rapports des essais précédents.
2. `python scripts/start_all.py`, puis ouvrir http://127.0.0.1:8501.
3. Dans la barre latérale, vérifier que les trois services sont verts.
4. Prévoir un secours : `python scripts/demo.py` déroule tout le scénario en quelques secondes dans un terminal.
   Le lancer à la place de l'interface, ou refaire l'étape 1 ensuite.

### Scénario pas à pas

| # | Organisation | Action | À montrer |
|---|---|---|---|
| 1 | A | **Nouveau rapport** → exemple « Invoice phishing campaign… » → **Importer et analyser** | Import d'un rapport fictif, clairement étiqueté |
| 2 | A | Onglet **Analyse** | IOC normalisés : le domaine écrit de deux façons n'apparaît qu'une fois, avec « Vu 2 ». L'IP privée est signalée comme incohérente. Catégorie *phishing* et termes décisifs. Techniques MITRE avec la phrase qui les justifie |
| 3 | A | Refaire l'étape 1 avec le même exemple | Doublon refusé, avec un lien vers CTI-001 |
| 4 | A | Onglet **MISP** → **Créer l'événement MISP** | IOC, provenance et tags ATT&CK. L'IP douteuse a `to_ids` désactivé |
| 5 | A | Onglet **Validation** → **Soumettre à validation** | Seule l'empreinte SHA-256 est sur la chaîne. A ne peut pas voter |
| 6 | B | Choisir l'organisation B → **Tableau de bord** → **Examiner et voter** → **Validation** → **Approuver** | Vote attendu, motif facultatif, transaction dans le journal |
| 7 | C | Choisir l'organisation C → **Validation** → **Approuver** | Le statut devient *Validé* dès le second vote |
| 8 | C | **Vérifier les copies enregistrées**, puis **Tester une version modifiée** en changeant un caractère | Copies intactes, puis empreinte différente |
| 9 | C | Onglet **Fiabilité** | S = 0,30 R + 0,30 Q + 0,40 V, avec chaque facteur |
| 10 | B | **Nouveau rapport** → exemple « Credential harvesting… » → onglet **Corrélations** | Lien avec CTI-001 par le domaine commun. Le domaine est aussi marqué « déjà connu » |
| 11 | - | Page **Organisations** | A passe de 50 à 55, B et C à 52, avec le motif |
| 12 | - | Page **Évaluation** | Métriques et matrices de confusion |

Variante pour montrer un désaccord : importer « LockNova ransomware… », puis faire approuver B et rejeter C. Le
statut devient *Désaccord*, aucune réputation ne change et A peut relancer un second et dernier vote.

Le refus d'un double vote et d'une auto-validation est visible dans `python scripts/demo.py` (étape 8) et dans
`npm test` : l'interface, elle, ne propose pas les boutons interdits.

## 6. MISP réel avec Docker (facultatif)

Sans cette étape, la plateforme utilise un MISP simulé (`MISP_MODE=mock`) qui crée les mêmes objets PyMISP.

1. Installer l'image officielle, **en dehors de ce dépôt** :

   ```bash
   git clone https://github.com/MISP/misp-docker.git
   cd misp-docker
   cp template.env .env
   docker compose pull
   docker compose up -d
   ```

   Le premier démarrage prend plusieurs minutes. Suivre avec `docker compose logs -f misp-core`.
2. Ouvrir http://localhost, se connecter avec `admin@admin.test` / `admin` et changer le mot de passe.
3. Créer une clé d'API : menu *Administration* → *List Auth Keys* → *Add authentication key*. Elle ne s'affiche qu'une fois.
4. Modifier le fichier `.env` de **ce** dépôt, puis relancer l'API :

   ```dotenv
   MISP_MODE=real
   MISP_URL=http://localhost
   MISP_API_KEY=la-clé-créée
   ```

   Avec une adresse `https://` et un certificat auto-signé local, ajouter `MISP_VERIFY_SSL=false`.
5. Vérifier l'intégration. Le test crée un événement, le relit, puis le supprime :

   ```powershell
   # PowerShell
   $env:MISP_TEST_URL="http://localhost"; $env:MISP_TEST_KEY="la-clé-créée"
   python -m pytest -m misp_real
   ```

   ```bash
   # Linux ou macOS
   MISP_TEST_URL=http://localhost MISP_TEST_KEY=la-clé-créée python -m pytest -m misp_real
   ```

Repartir d'une base vide (`reset_demo.py`) en changeant de mode : les événements simulés n'existent pas dans le MISP réel.

## 7. Organisation du dépôt

```text
├── p1_ai/               Module IA : extraction d'IOC, classification, MITRE ATT&CK, corpus, modèles, tests
├── backend/             API et orchestration
│   ├── main.py          Routes FastAPI, authentification
│   ├── service.py       Parcours complet : import → analyse → MISP → Ethereum → votes
│   ├── analysis.py      Pont vers p1_ai
│   ├── scoring.py       Score S = 0,30 R + 0,30 Q + 0,40 V
│   ├── storage.py       Base SQLite et journal d'audit
│   ├── misp/            Adaptateurs PyMISP réel et simulé, correspondance rapport ↔ événement
│   ├── blockchain/      Empreinte canonique et client Web3.py
│   └── correlation/     Liens entre rapports
├── blockchain/          Contrat Solidity, tests Hardhat, déploiement
├── frontend/            Interface Streamlit
├── data/                Corpus annoté de 80 rapports, partitions, relations, exemples de démonstration
├── scripts/             Installation, lancement, démonstration, évaluation, construction du corpus
├── tests/               Tests unitaires et d'intégration
└── docs/                Architecture, résultats d'évaluation, journal des modifications
```

Pour aller plus loin :
[architecture et règles métier](docs/ARCHITECTURE.md) ·
[contrat et votes](blockchain/README.md) ·
[corpus](data/README.md) ·
[guide d'annotation](p1_ai/docs/ANNOTATION_GUIDE.md) ·
[module IA](p1_ai/README.md) ·
[modifications apportées](docs/CHANGEMENTS.md)

## 8. Sécurité

- `.env`, `var/` et `blockchain/deployments/` sont ignorés par Git. Seul `.env.example` est versionné, sans secret.
  Un test échoue si un fichier `.env`, une clé ou une base est suivi par Git.
- Chaque organisation s'authentifie par une clé d'API (`X-API-Key`). Les droits de vote sont contrôlés par le contrat,
  pas seulement par l'interface.
- Aucune clé privée n'est nécessaire en local. Si `ORG_x_PRIVATE_KEY` est renseignée, elle reste dans `.env`.
- Aucun contenu de rapport n'est écrit sur la chaîne : un test inspecte toutes les transactions.
- `DEMO_MODE=true` permet de changer d'organisation sans saisir de clé. Le passer à `false` hors démonstration.

## 9. Limites connues

- **Langue** : le modèle est entraîné sur des textes en anglais.
- **Classification** : le test CISA ne contient que 2 avis de phishing et 4 de malware, d'où un F1 macro plus faible. Les
  étiquettes viennent de MITRE ou d'un seul annotateur ; la double annotation humaine reste à faire.
- **MITRE** : règles et mots-clés donnent des suggestions à valider. Le modèle de phrases facultatif (217 Mo) n'est pas dans
  Git ; `python p1_ai/scripts/train_mitre.py --skip-eval` le reconstruit.
- **Corrélation** : elle repose surtout sur les IOC communs. Deux textes courts décrivant la même menace sans IOC commun ne
  sont pas reliés (0 sur 7 dans l'évaluation).
- **Réputation** : avec deux validateurs, une entente entre organisations reste possible. Les bornes la limitent sans l'empêcher.
- **Blockchain** : réseau local à trois organisations fixes, sans persistance après l'arrêt du nœud.

## 10. Dépannage

| Symptôme | Solution |
|---|---|
| « Clés d'API des organisations absentes » | `python scripts/init_env.py` |
| « Contrat non déployé » ou « Le nœud a été redémarré » | `npm run deploy:local` dans `blockchain/` |
| « Nœud Ethereum injoignable » | `npm run node` dans `blockchain/`, puis redéployer |
| « API injoignable » dans l'interface | Lancer l'API (section 3) et vérifier `API_URL` dans `.env` |
| Port déjà utilisé | Fermer l'ancien terminal. Windows : `netstat -ano \| findstr :8000` |
| La première analyse prend quelques secondes | Normal : le modèle se charge une seule fois |
| « MISP refuse la clé d'API » | Créer une nouvelle clé dans MISP et vérifier les droits de l'utilisateur |
