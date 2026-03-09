# Détecteur de mails de phishing

Application Python en **français** avec une interface **minimaliste** sous **Streamlit**.

Le but du projet est d'aider une secrétaire, un service administratif ou un utilisateur non technique à analyser rapidement un email et à savoir s'il ressemble à une tentative de phishing.

## Ce que fait le projet

- analyse un texte collé ou un fichier `.eml` / `.txt`
- détecte des indices concrets de phishing
- calcule un score de risque sur 100
- explique **pourquoi** le message est suspect
- combine :
  - des **règles métier** utiles en vrai
  - un **petit modèle local** de classification de texte

## Fonctionnalités détectées

- ton urgent ou menaçant
- demande d'identifiants
- demande de virement ou d'informations bancaires
- liens suspects
- liens raccourcis
- liens avec adresse IP
- domaine du lien différent du domaine expéditeur
- `Reply-To` différent
- pièces jointes risquées (`.zip`, `.html`, `.docm`, `.xlsm`, etc.)
- indices SPF / DKIM / DMARC si présents dans les en-têtes du mail

## Arborescence

```bash
phishing_email_detector_fr/
├── app.py
├── detector.py
├── training_data.py
├── requirements.txt
├── .gitignore
├── run_app.bat
├── examples/
│   ├── phishing_exemple.eml
│   └── mail_legitime.eml
└── README.md
```

## Installation

### 1) Créer le dossier du projet

Décompresse le projet puis ouvre un terminal dans le dossier.

### 2) Créer un environnement virtuel

```bash
python -m venv .venv
```

### 3) Activer l'environnement

#### Windows PowerShell

```powershell
.\.venv\Scripts\Activate
```

#### Windows CMD

```cmd
.venv\Scripts\activate
```

### 4) Installer les dépendances

```bash
pip install -r requirements.txt
```

### 5) Lancer l'application

```bash
streamlit run app.py
```

Sur Windows, tu peux aussi double-cliquer sur `run_app.bat` après avoir installé les dépendances.

## Utilisation

### Option 1
Coller directement le contenu d'un mail.

### Option 2
Importer un fichier `.eml` exporté depuis une messagerie.

L'application retourne :

- un verdict
- un score de risque
- les raisons principales
- quelques détails techniques

## Exemple de test rapide

Tu peux coller ce faux message dans l'application :

```text
From: Support Microsoft <support@office-alert-mail.com>
Reply-To: verify-account@proton.me
Subject: URGENT - votre boite mail sera suspendue

Bonjour,

Votre compte va être désactivé aujourd'hui.
Cliquez immédiatement ici pour vérifier votre compte : https://bit.ly/4test-link
Merci de confirmer votre mot de passe pour éviter la suspension.
```

## Pourquoi ce projet est intéressant pour GitHub

Ce n'est pas juste une page jolie. Le projet montre que tu sais faire :

- une interface utilisateur simple
- de l'analyse de texte
- du parsing d'email
- de la cybersécurité orientée utilisateur
- de la logique métier expliquée clairement

## Limites

- ce n'est pas un moteur professionnel de détection d'emails en production
- le modèle texte local est volontairement léger
- certains emails légitimes peuvent paraître suspects
- certains phishing très bien faits peuvent passer sous le radar

## Idées d'amélioration

- historique des analyses
- export PDF du rapport
- connexion à une boîte mail de test
- tableau de bord des mails suspects
- modèle entraîné sur un vrai dataset plus large
- analyse avancée des URLs et des pièces jointes

## Mise sur GitHub

```bash
git init
git add .
git commit -m "Ajout du projet détecteur de phishing"
git branch -M main
git remote add origin TON_URL_GITHUB
git push -u origin main
```

## Notes techniques

Streamlit propose un widget d'import de fichier avec `st.file_uploader()` et une zone de texte multi-ligne avec `st.text_area()`. La vectorisation TF-IDF est un mécanisme standard pour transformer du texte en variables numériques utilisables par un classifieur. citeturn0search0turn0search1turn0search2
