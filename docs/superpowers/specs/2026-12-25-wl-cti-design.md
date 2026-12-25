# WL CTI — Gestion de liste blanche IP/CIDR pour pare-feu

Date : 2026-12-25 · Statut : brouillon à valider

## 1. Intention

Une app web interne qui permet à des utilisateurs authentifiés d'ajouter des IP ou des CIDR à une liste blanche, lue par un pare-feu sous forme de fichier texte. Chaque action est tracée (qui, quoi, quand, pourquoi). Les entrées temporaires expirent d'elles-mêmes et les entrées permanentes sont revues régulièrement. Des mails accompagnent les événements importants.

Priorités, dans cet ordre :
1. **Le fichier lu par le pare-feu est toujours valide.**
2. **Disponibilité** : peu de pièces mobiles, redémarrage simple, et l'app peut tomber sans casser le fichier.
3. **Simplicité d'usage** : ajouter une entrée prend quelques secondes.
4. **Traçabilité complète** de toutes les actions.

## 2. Objectifs / non-objectifs / anti-objectifs

**Objectifs**
- Ajouter une ou plusieurs IP ou CIDR (IPv4 et IPv6) depuis l'interface, avec une durée (TTL) ou en permanent.
- Générer le fichier texte et l'écrire dans le dossier défini dans le `.env`.
- Gérer les utilisateurs (admin).
- Journaliser chaque action.
- Faire expirer les entrées temporaires automatiquement.
- Revoir périodiquement les entrées permanentes, avec escalade.
- Envoyer des notifications par mail.

**Non-objectifs (v1)**
- LDAP, AD ou SSO. On utilise des comptes locaux, avec une couche d'auth isolée pour ajouter un annuaire plus tard.
- Pousser le fichier par SFTP ou par API. L'app écrit dans un chemin local ou monté.
- Plusieurs listes ou plusieurs pare-feux. Il y a une seule liste et un seul fichier.
- Haute disponibilité multi-instance. On vise une instance unique robuste.

**Anti-objectifs (échec même si « ça marche »)**
- Un fichier à moitié écrit, ou contenant une ligne invalide, lu par le pare-feu.
- Une action non tracée, ou un log modifiable ou supprimable depuis l'interface.
- Un ajout qui demande plusieurs écrans ou des confirmations inutiles.
- Bloquer un utilisateur sur un avertissement. Seul le format invalide est refusé.

## 3. Contraintes

- Format du fichier : une entrée par ligne, sans en-tête ni commentaire.
  ```
  10.10.20.0/24
  10.23.23.2
  ```
- Une IP seule est écrite sans `/32` ni `/128`, comme dans l'exemple.
- Les lignes sont triées (IPv4 puis IPv6, ordre numérique) et le fichier se termine par un saut de ligne.
- Le dossier cible et le nom du fichier sont configurés dans le `.env`.
- Interface en français.

## 4. Approches envisagées

| Approche | Pour | Contre |
|---|---|---|
| **1. FastAPI + HTMX + SQLite, un seul conteneur Docker** ✅ | Un seul service, base dans un fichier, planificateur intégré, sauvegarde et redémarrage triviaux, interface réactive sans front séparé | Une seule instance (acceptable ici) |
| 2. React + API + PostgreSQL | Interface plus riche | 2 à 3 services, plus de points de panne et de maintenance, pas justifié |
| 3. Django + admin | Gestion des utilisateurs immédiate | Admin générique, contraire à l'objectif de simplicité, sinon tout est à refaire |

**Choix de l'utilisateur : approche 1.**

## 5. Décisions validées avec l'utilisateur

### 5.1 Validation, doublons, avertissements
- **Format invalide** (ex. `10.300.1.1`, texte libre) : **refusé**. C'est le seul cas bloquant.
- **Normalisation** : `10.10.20.5/24` devient `10.10.20.0/24`, avec un avertissement qui affiche la valeur retenue. Les espaces sont retirés.
- **Doublon exact** (une entrée active identique existe) : aucune deuxième ligne n'est créée. Le message indique « déjà présent, ajouté par X le … » et la tentative est journalisée.
- **Avertissements non bloquants** (l'ajout se fait quand même) :
  - l'IP ou le CIDR est déjà couvert par un CIDR existant ;
  - le CIDR englobe une ou plusieurs entrées existantes ;
  - la plage est large : préfixe plus court que `/16` en IPv4 ou `/48` en IPv6, seuils configurables ;
  - l'adresse est spéciale : `0.0.0.0/0`, `::/0`, loopback, multicast, link-local, réservée.

### 5.2 TTL et revue
- **Temporaire** : l'entrée est retirée automatiquement du fichier à expiration. L'auteur reçoit un mail N jours avant (N=3 par défaut), avec un lien vers l'entrée et un bouton « Prolonger » en un clic.
- **Permanente** : une revue a lieu tous les X jours (90 par défaut). L'auteur reçoit un mail et doit confirmer ou retirer l'entrée. Sans réponse après un délai de grâce de 14 jours, l'entrée est **signalée et escaladée aux admins**. Elle n'est **pas retirée**.

### 5.3 Fichier pour le pare-feu
- Il est regénéré entièrement à partir des entrées actives en base, jamais édité ligne par ligne.
- **Écriture atomique** : fichier temporaire dans le même dossier, puis `fsync`, puis `rename`.
- Le fichier n'est réécrit que si son contenu change (comparaison de hash).
- En cas d'échec d'écriture (dossier non monté, droits), le dernier fichier valide reste en place. L'app réessaie, affiche un bandeau d'alerte dans l'interface et envoie un mail aux admins.

### 5.4 Récupération par le pare-feu et mise en production
- **Le pare-feu vient récupérer le fichier lui-même.** L'app écrit le fichier dans `WL_OUTPUT_DIR`, et un serveur web existant peut servir ce dossier : le pare-feu continue alors de lire le dernier fichier valide même si l'app est arrêtée.
- **En option, l'app expose le fichier en HTTP** sur `GET /feed/<WL_OUTPUT_FILENAME>`, en lecture seule. L'accès est limité par `FEED_ALLOWED_IPS` (liste d'IP ou de CIDR) et, si on le souhaite, par un jeton `FEED_TOKEN`. L'endpoint sert le fichier sur disque, pas la base, pour que le contenu soit identique. Chaque récupération met à jour un « dernier accès du pare-feu » visible sur la page État ; elle n'est pas journalisée une par une. *(Mon choix.)*
- **Pas d'import automatique.** Les entrées existantes seront saisies à la main dans l'app, en collant plusieurs lignes à la fois, pendant que `WL_OUTPUT_DIR` pointe vers un **dossier de test**. Une fois les tests validés, on bascule en changeant `WL_OUTPUT_DIR` vers le dossier de production.
- **Garde-fou** : l'app refuse d'écraser un fichier cible non vide qui contient des entrées absentes de la base. C'est le cas d'une erreur de dossier ou d'une base vide. Elle passe alors en alerte (bandeau et mail aux admins) jusqu'à ce qu'un admin confirme l'écrasement depuis la page État, et cette confirmation est journalisée.
- **Fichier vide** : il est autorisé, puisqu'une liste vide est un état légitime. Un avertissement apparaît sur la page État. *(Mon choix.)*
- **IPv6** : acceptée et écrite dans le même fichier. `WL_INCLUDE_IPV6=false` permet de l'exclure du fichier si le pare-feu ne la supporte pas. *(Mon choix.)*

### 5.5 Contrôle d'accès : RBAC + ABAC
**RBAC**
- Des permissions fines, regroupées en rôles :
  - **entrées** : `entry.read`, `entry.add`, `entry.add_permanent`, `entry.manage_own`, `entry.manage_team`, `entry.manage_all` ;
  - **revues** : `review.entries`, `review.users` ;
  - **logs** : `log.read_own`, `log.read_team`, `log.read_all`, `log.export` ;
  - **utilisateurs, équipes, rôles** : `user.manage`, `team.manage`, `role.manage` ;
  - **système** : `system.status`, `system.force_overwrite`.
- Rôles fournis par défaut (modifiables, sauf Admin qui est verrouillé) :
  - **Lecteur** : `entry.read`.
  - **Contributeur** : Lecteur, plus `entry.add`, `entry.manage_own` et `log.read_own`.
  - **Responsable** : Contributeur, plus `entry.add_permanent`, `entry.manage_team`, `review.entries`, `review.users` (sur son équipe) et `log.read_team`.
  - **Auditeur** : `entry.read`, `log.read_all`, `log.export` et `system.status`, en lecture seule.
  - **Admin** : toutes les permissions.
- Un admin peut créer des rôles personnalisés en cochant des permissions.
- Un utilisateur a **un seul rôle**. *(Mon choix, pour la simplicité.)*
- Le dernier admin actif ne peut pas être rétrogradé ni suspendu.

**ABAC**
- **Équipes** : un utilisateur appartient à une ou plusieurs équipes. Une équipe porte des **périmètres réseau** (liste de CIDR) et, en option, un TTL max et un droit au permanent.
- **Attributs personnels** : des périmètres ajoutés à ceux de l'équipe, un TTL max personnel, une dérogation au permanent et une date de fin de validité du compte.
- **Périmètre effectif** = union des périmètres des équipes de l'utilisateur et de ses périmètres personnels.
  - Un périmètre effectif vide signifie aucun ajout possible.
  - Pour « tout autoriser », un admin saisit explicitement `0.0.0.0/0` ou `::/0`. *(Mon choix : sûr par défaut.)*
- **TTL max effectif** = le plus permissif entre l'équipe et la personne. Le **droit au permanent** = permission `entry.add_permanent` **et** attribut (équipe ou personne) à vrai.
- Chaque entrée porte une **équipe propriétaire**, choisie à l'ajout. Par défaut c'est la première équipe de l'auteur, et le sélecteur n'apparaît que s'il en a plusieurs.
  - `entry.manage_team` s'applique aux entrées de ses équipes.
- **Règles évaluées à chaque action** :
  - l'entrée doit être **entièrement incluse** dans le périmètre effectif ;
  - TTL ≤ TTL max ;
  - permanent seulement si autorisé ;
  - action sur une entrée seulement si son auteur (`manage_own`), son équipe (`manage_team`) ou `manage_all` le permet.
- **Un refus ABAC bloque** (contrairement aux avertissements), avec un message explicite, par exemple « 10.30.0.5 hors de vos périmètres (10.20.0.0/16) ». Le refus est journalisé.
- Toute modification de rôle, de permission, d'équipe, de périmètre ou d'attribut est journalisée avec l'avant et l'après.
- Un module unique `policy` centralise ces décisions. Les routes et les templates ne font jamais leurs propres vérifications.

### 5.6 Cycle de vie des comptes
- **États** : `actif`, `suspendu` (avec un motif : revue non faite, inactivité, expiration, verrouillage, manuel), `désactivé` (définitif, réactivable par un admin seulement). Un compte n'est jamais supprimé.
- **Revue imposée (recertification)** : tous les `USER_REVIEW_INTERVAL_DAYS` (90 par défaut), chaque compte doit être confirmé.
  - La revue est faite par un Responsable d'une de ses équipes, ou par un admin. Elle donne lieu à une page « Comptes à revoir » avec **Confirmer** ou **Suspendre** en un clic.
  - Un mail part à l'ouverture de la revue, puis une relance.
  - Sans revue après `USER_REVIEW_GRACE_DAYS` (14 par défaut), **le compte est suspendu automatiquement**.
  - On ne peut pas revoir son propre compte.
- **Suspensions automatiques** :
  - aucune connexion depuis `INACTIVITY_SUSPEND_DAYS` (90 par défaut) ;
  - date de fin de validité atteinte ;
  - `LOGIN_MAX_FAILURES` échecs consécutifs (verrouillage pendant `LOCKOUT_MINUTES`, ou déverrouillage par un admin).
- **Entrées d'un compte suspendu ou désactivé** : elles restent dans le fichier. Leurs revues et notifications passent aux Responsables de l'équipe propriétaire, ou aux admins à défaut.
- **Mots de passe** :
  - réinitialisation par un admin : un mot de passe temporaire est affiché une seule fois à l'écran, et le changement est imposé à la connexion suivante ;
  - **« Mot de passe oublié »** : un lien par mail, à usage unique, valable `RESET_TOKEN_MINUTES` (30 par défaut). La réponse est la même que l'email existe ou non ;
  - politique configurable (`PASSWORD_MIN_LENGTH=12`), avec refus des 5 derniers mots de passe ;
  - pas d'expiration périodique imposée par défaut (`PASSWORD_MAX_AGE_DAYS=0`), conformément aux recommandations ANSSI et NIST. Réglable si ta politique interne l'exige ;
  - un changement ou une réinitialisation de mot de passe invalide les autres sessions de l'utilisateur.
- L'utilisateur a une page **Mon compte** : changer son mot de passe, voir son rôle, ses équipes, ses périmètres effectifs et ses dernières connexions.

## 6. Conception (calls du concepteur, corrigeables)

### 6.1 Stack
- Python 3.12, FastAPI, Jinja2 + HTMX, SQLAlchemy et SQLite en mode WAL, APScheduler en mémoire.
- Uvicorn avec **un seul worker**, pour que les tâches planifiées ne tournent pas en double.
- Docker et docker-compose avec `restart: unless-stopped` et un healthcheck sur `/healthz`.
- Volumes : `data/` (base et sauvegardes), `logs/`, et le dossier cible du pare-feu.

### 6.2 Rôles
Voir 5.5 (RBAC + ABAC) et 5.6 (cycle de vie). Les escalades de revue d'entrée vont aux Responsables de l'équipe propriétaire, puis aux admins.

### 6.3 Authentification
- Login par email et mot de passe, hashé en argon2.
- Session par cookie signé, avec protection CSRF.
- Limitation des tentatives de connexion.
- Le premier admin est créé au démarrage à partir de `BOOTSTRAP_ADMIN_EMAIL` et `BOOTSTRAP_ADMIN_PASSWORD`, si aucun admin n'existe.
- Un compte créé par un admin reçoit un mot de passe temporaire et doit le changer à la première connexion.

### 6.4 Modèle de données
- `users` :
  - identité : id, email, nom, rôle_id ;
  - mot de passe : hash, doit_changer_mdp, mdp_changé_le ;
  - état : état, motif_suspension ;
  - validité et attributs : valide_jusqu_au, ttl_max_jours, peut_permanent ;
  - connexions : dernière_connexion, échecs_consécutifs, verrouillé_jusqu_au ;
  - revue : prochaine_revue, dernière_revue_le, dernière_revue_par ;
  - créé_le.
- `roles` : id, nom, verrouillé ; `role_permissions` : rôle_id, permission.
- `teams` : id, nom, ttl_max_jours, peut_permanent ; `team_members` : team_id, user_id.
- `scopes` : id, cidr, team_id **ou** user_id (périmètre d'équipe ou personnel).
- `password_history` : user_id, hash, créé_le ; `reset_tokens` : hash du jeton, user_id, expire_le, utilisé_le.
- `sessions` : id, user_id, créée_le, dernière_activité, ip, révoquée. Ce sont des sessions côté serveur, pour pouvoir les révoquer.
- `entries` :
  - identifiants et contenu : id, valeur normalisée, version IP, auteur, équipe_propriétaire, **justification (obligatoire, texte court ou n° de ticket)** ;
  - type et dates : type (`temp` ou `perm`), créé_le, expire_le (pour `temp`), prochaine_revue (pour `perm`), dernière_revue_le, dernière_revue_par ;
  - état : statut (`active`, `expirée`, `retirée`), retirée_le, retirée_par, motif_retrait, escaladée (booléen), notifiée_expiration (booléen).
- `audit_log`, **en ajout seul** : id, horodatage UTC, acteur (utilisateur ou `système`), action, cible, détails (JSON), IP source.
- Le log est aussi écrit, en double, dans `logs/audit.jsonl`, une ligne JSON par événement. Cette copie survit à une perte de la base et peut alimenter un SIEM.
- Aucune route ne permet de modifier ou de supprimer un log.

### 6.5 Actions journalisées
- Connexion, échec de connexion, déconnexion, changement de mot de passe.
- Création, modification et désactivation d'utilisateur.
- Ajout d'entrée, avec les avertissements affichés.
- Doublon refusé, saisie invalide refusée.
- Prolongation, confirmation de revue, retrait manuel.
- Expiration automatique, escalade.
- Écriture du fichier (succès avec hash et nombre de lignes, ou échec avec l'erreur).
- Mail envoyé ou en échec.
- Démarrage de l'app.

### 6.6 Écrans (UX)
1. **Accueil = ajout.** Une zone de texte qui accepte une ou plusieurs lignes (coller une liste), des puces de durée (`1 j`, `7 j`, `30 j`, `90 j`, `Permanent`, plus une date personnalisée), un champ justification et un bouton **Ajouter**.
   - La validation se fait en direct pendant la frappe (HTMX). Chaque ligne affiche ✅, ⚠️ avec le motif, ❌ invalide, ou ↺ déjà présent.
   - **Un seul clic** ajoute les lignes valides. Les invalides sont simplement ignorées et listées.
   - La durée par défaut est `7 j`. Aucun écran de confirmation.
2. **Liste** : toutes les entrées actives, avec recherche (IP, CIDR, auteur, justification) et filtres (temporaire ou permanente, mes entrées, expire bientôt). Les actions par ligne (Prolonger, Retirer) sont en un clic, et le retrait demande un motif court.
3. **À traiter** : badge dans le menu. Expirations proches et revues dues pour moi ; escalades en plus pour les admins. Boutons **Confirmer**, **Prolonger** et **Retirer** directement dans la liste.
4. **Journal** : liste filtrable par date, acteur, action et valeur, avec export CSV.
5. **Administration**, affichée selon les permissions :
   - **Utilisateurs** : créer, modifier les attributs, suspendre, réactiver, désactiver, déverrouiller, réinitialiser le mot de passe, voir et révoquer les sessions.
   - **Équipes et périmètres**, **Rôles et permissions** (grille à cocher).
   - **Comptes à revoir**.
5 bis. **Mon compte** : mot de passe, rôle, équipes, périmètres effectifs, dernières connexions. Plus **Mot de passe oublié** sur la page de connexion.
6. **État** (bandeau en haut et page dédiée) : dernière écriture du fichier (heure, nombre de lignes, hash), mail OK ou KO, prochaine exécution des tâches.

### 6.7 Tâches planifiées
- Toutes les 5 min :
  - passer les entrées temporaires échues en `expirée` ;
  - réconcilier le fichier : regénérer et réécrire s'il diffère, ce qui corrige aussi une modification manuelle ou un dossier remonté.
- Toutes les heures :
  - envoyer les avis d'expiration proche ;
  - marquer les revues dues et notifier ;
  - escalader les revues dépassées.
- Chaque jour : sauvegarde de la base SQLite dans `data/backups/` (API backup SQLite), avec 30 sauvegardes conservées.
- Chaque jour à 8 h : digest admin des ajouts, retraits et escalades des dernières 24 h.
- Au démarrage : réconciliation immédiate du fichier.

### 6.8 Mails
- Destinataires :
  - **Auteur** : expiration proche, revue à faire.
  - **Admins** : escalade, échec d'écriture du fichier (immédiat, avec répétition au plus une fois par heure), digest quotidien.
  - **Nouvel utilisateur** : création du compte, avec un lien. Le mot de passe temporaire est donné par l'admin à l'écran, jamais par mail.
- Les ajouts ne déclenchent pas de mail immédiat aux admins : ils passent par le digest, pour éviter le spam. C'est mon choix.
- Envoi via SMTP (`SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_TLS`, `MAIL_FROM`).
- Les mails en échec sont réessayés, et un échec d'envoi ne bloque jamais une action.

### 6.8 bis Liens dans les mails (mon choix)
- Les boutons « Prolonger » et « Confirmer » des mails ouvrent l'entrée dans l'app. **La connexion est obligatoire**, puis l'action se fait en un clic. Il n'y a pas de lien signé sans connexion : un scanner de liens de messagerie ou un mail transféré ne doit pas pouvoir prolonger une entrée.
- « Prolonger » rajoute **la durée d'origine de l'entrée**, comptée à partir de maintenant. Un menu permet de choisir une autre durée.

### 6.8 ter Réseau (mon choix)
- L'app écoute en HTTP dans le conteneur. TLS est assuré par un reverse proxy existant, ou par un Caddy optionnel dans le docker-compose.
- `TRUSTED_PROXIES` dit d'où accepter `X-Forwarded-For`, utilisé pour l'IP source dans les logs et pour la limitation des tentatives de connexion.
- `COOKIE_SECURE=true` par défaut.

### 6.9 Configuration `.env`
`WL_OUTPUT_DIR`, `WL_OUTPUT_FILENAME` (défaut `whitelist.txt`), `APP_BASE_URL`, `SECRET_KEY`, `BOOTSTRAP_ADMIN_EMAIL`, `BOOTSTRAP_ADMIN_PASSWORD`, `SMTP_*`, `MAIL_FROM`, `EXPIRY_NOTICE_DAYS=3`, `REVIEW_INTERVAL_DAYS=90`, `REVIEW_GRACE_DAYS=14`, `WARN_PREFIX_V4=16`, `WARN_PREFIX_V6=48`, `DEFAULT_TTL_DAYS=7`, `TZ=Europe/Paris`, `WL_INCLUDE_IPV6=true`, `FEED_ENABLED=false`, `FEED_ALLOWED_IPS`, `FEED_TOKEN`, `TRUSTED_PROXIES`, `COOKIE_SECURE=true`, `USER_REVIEW_INTERVAL_DAYS=90`, `USER_REVIEW_GRACE_DAYS=14`, `INACTIVITY_SUSPEND_DAYS=90`, `LOGIN_MAX_FAILURES=5`, `LOCKOUT_MINUTES=15`, `RESET_TOKEN_MINUTES=30`, `PASSWORD_MIN_LENGTH=12`, `PASSWORD_HISTORY=5`, `PASSWORD_MAX_AGE_DAYS=0`, `SESSION_IDLE_MINUTES=60`.

### 6.10 Disponibilité
- Un seul conteneur avec redémarrage automatique et healthcheck.
- SQLite en WAL, sauvegardes quotidiennes.
- Le fichier pare-feu est indépendant de la vie de l'app : écriture atomique, réconciliation périodique, dernier fichier valide conservé.
- Les erreurs de mail ou de dossier dégradent le service (bandeau, alerte) sans le faire tomber.

## 7. Laissé au builder
- Le style visuel précis, dans la limite d'une interface sobre et lisible.
- L'organisation du code, les migrations (Alembic ou création simple), la bibliothèque de tests.
- Le détail des templates de mail.
- La politique de mot de passe (longueur minimale raisonnable).
