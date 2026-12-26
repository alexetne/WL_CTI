# WL CTI

Gestion d'une liste blanche d'IP et de CIDR pour un pare-feu. L'application (FastAPI, Jinja2/HTMX, SQLite) tient la liste en base et regénère un fichier texte, une entrée par ligne, que le pare-feu vient lire.

## Démarrage

Prérequis : Docker et Docker Compose.

```sh
cp .env.example .env
python -c "import secrets;print(secrets.token_urlsafe(48))"   # à copier dans SECRET_KEY
mkdir -p wl-test data logs
$EDITOR .env
docker compose up -d --build
curl -fs http://localhost:8000/healthz     # {"status":"ok"}
```

À renseigner dans `.env` avant de démarrer :

- `SECRET_KEY` : 32 caractères minimum. **L'application refuse de démarrer** avec une valeur d'exemple (`change-me` ou celle de `.env.example`) ou une clé trop courte.
- `APP_BASE_URL` : l'URL publique de l'application (par exemple `https://wl.example.org`). Elle sert aux liens des mails et au contrôle d'origine des formulaires. Si elle garde sa valeur par défaut (`http://localhost:8000`), un avertissement est écrit au démarrage.
- `BOOTSTRAP_ADMIN_EMAIL` et `BOOTSTRAP_ADMIN_PASSWORD` (voir ci-dessous).
- `WL_HOST_OUTPUT_DIR` : dossier de l'hôte monté sur `/out` (`WL_OUTPUT_DIR=/out` dans le conteneur). Commencer par un dossier de test. Obligatoire : `docker compose` refuse de démarrer s'il n'est pas défini.
- `COOKIE_SECURE=true` impose HTTPS. Pour un essai en HTTP local uniquement, mettre `COOKIE_SECURE=false`.

Le conteneur tourne sous l'utilisateur `wl` (UID/GID 1000 par défaut). Pour que `./data`, `./logs` et le dossier de sortie soient inscriptibles, renseigner dans `.env` `WL_UID` et `WL_GID` avec `id -u` et `id -g` de l'hôte (propriétaire de ces dossiers), puis reconstruire : `docker compose up -d --build`. (`UID` et `GID` sont réservées par le shell : ne pas les utiliser.)

Les données sont dans `./data` (base `wl.db`, sauvegardes) et les journaux dans `./logs`.

## Premier admin

Au démarrage, si `BOOTSTRAP_ADMIN_EMAIL` et `BOOTSTRAP_ADMIN_PASSWORD` sont renseignés **et qu'aucun admin actif n'existe**, l'application crée ce compte avec le rôle Admin (le premier démarrage suffit). Dès qu'un admin actif existe, ces variables sont ignorées.

- Si le compte n'existe pas, il est créé avec ce mot de passe, sans changement forcé.
- Si un compte avec cet e-mail existe déjà (suspendu par exemple, ou sans rôle Admin), il est remis actif avec le rôle Admin, sa date de fin de validité est effacée et son mot de passe est remplacé par celui de la variable, avec changement obligatoire à la prochaine connexion.
- Un mot de passe qui ne respecte pas la politique (`PASSWORD_MIN_LENGTH`, etc.) est accepté, mais un avertissement est journalisé : le changer dès la première connexion.
- L'opération est inscrite au journal d'audit.

Une fois connecté, créez les équipes (avec leurs périmètres réseau) et les comptes depuis le menu d'administration, puis retirez le mot de passe du `.env`.

**Avant le premier ajout d'entrée.** Un ajout n'est accepté que dans un périmètre réseau de l'auteur, et une entrée est rattachée à une équipe. L'admin initial n'a ni équipe ni périmètre : sans préparation, tous ses ajouts sont refusés. Depuis l'administration :

1. **Équipes** : créer une équipe (par exemple `SOC`) et lui ajouter un ou plusieurs périmètres (par exemple `10.0.0.0/8`). Mettre « Entrées permanentes » sur « Autorisées » si l'équipe doit pouvoir en créer.
2. Ajouter l'admin (et les autres comptes) comme membres de cette équipe.
3. Variante : donner un périmètre personnel à un compte depuis sa fiche utilisateur (**Utilisateurs**, puis le compte). Le compte doit tout de même être membre d'une équipe, à laquelle ses entrées sont rattachées.

**Deux admins, deux dates de fin de validité.** Si tous les comptes admin ont une date de fin de validité, ils peuvent expirer ensemble et plus personne ne peut administrer. Gardez au moins un admin sans date de fin. En cas de blocage, l'admin initial (`BOOTSTRAP_ADMIN_EMAIL` et `BOOTSTRAP_ADMIN_PASSWORD` renseignés, puis redémarrage) recrée ou réactive un admin, puisqu'il n'existe alors plus d'admin actif.

## Mise en production : bascule test vers prod

Les entrées existantes ne sont pas importées automatiquement. On les saisit d'abord dans l'application pendant que le fichier est écrit dans un dossier de test, sans toucher au fichier réel du pare-feu.

1. Démarrer avec `WL_HOST_OUTPUT_DIR` pointant vers un **dossier de test** (par exemple `./wl-test`).
2. Saisir les entrées existantes à la main, en collant plusieurs lignes à la fois.
3. Valider : comparer `wl-test/whitelist.txt` avec le fichier de production actuel et vérifier la page **État**.
4. Changer `WL_HOST_OUTPUT_DIR` pour le dossier de production dans `.env`, puis redémarrer : `docker compose up -d` (la modification d'un volume recrée le conteneur).
5. Ouvrir **/status** : le fichier doit être indiqué comme écrit, sans alerte, avec le bon nombre de lignes.

**Garde-fou.** L'application refuse d'écraser un fichier cible **non vide** qui contient des lignes absentes de la base (mauvais dossier, base vide, fichier modifié à la main). Elle passe alors en alerte : bandeau dans l'interface et mail aux admins, et le fichier n'est **pas** réécrit. Après vérification, un admin qui a le droit `system.force_overwrite` peut forcer l'écriture depuis **/status**, en cochant « je confirme ». La confirmation est journalisée avec le nom de l'acteur. Un fichier vide est toujours remplaçable (une liste vide est un état légitime) et une liste vide produit un fichier de 0 octet, signalé par un avertissement sur la page État.

Format du fichier : une entrée par ligne, sans en-tête ni commentaire, une IP seule sans `/32` ni `/128`, IPv4 puis IPv6 triées numériquement, `\n` final. `WL_INCLUDE_IPV6=false` exclut l'IPv6. Les ajouts hors format canonique sont normalisés (`10.10.20.5/24` est stocké `10.10.20.0/24`).

Le fichier est écrit de façon atomique (fichier temporaire, `fsync`, renommage) et seulement s'il change. Si l'écriture échoue, le dernier fichier valide reste en place, l'application réessaie, affiche une alerte et prévient les admins. Il est réconcilié au démarrage, puis toutes les 5 minutes.

## Sauvegarde et restauration

- Chaque jour, l'application copie la base vers `data/backups/wl-AAAAMMJJ.db` (API de sauvegarde SQLite, cohérente en cours d'utilisation) et conserve les **30** plus récentes. L'opération est journalisée.
- Ces sauvegardes sont sur le même disque que la base : copiez régulièrement `data/` (ou au moins `data/backups/`) vers un autre support.

Restauration :

```sh
docker compose stop app
rm -f data/wl.db data/wl.db-wal data/wl.db-shm
cp data/backups/wl-AAAAMMJJ.db data/wl.db
docker compose start app
```

Au redémarrage, le fichier pare-feu est réconcilié avec la base restaurée. Si le fichier cible contient des lignes que la base restaurée ne connaît pas, le garde-fou s'applique (voir plus haut).

## Flux HTTP pour le pare-feu

Le pare-feu peut lire le fichier directement sur disque (par exemple via un serveur web qui sert le dossier de sortie : il continue alors à fonctionner si l'application est arrêtée) ou via l'application :

```
GET /feed/whitelist.txt
```

Le nom est `WL_OUTPUT_FILENAME`. Le flux sert le fichier **sur disque**, en lecture seule, sans session. Chaque lecture met à jour le « dernier accès du pare-feu » affiché sur /status.

| Variable | Rôle |
| --- | --- |
| `FEED_ENABLED` | `false` par défaut : le flux répond 404. |
| `FEED_ALLOWED_IPS` | IP ou CIDR autorisés, séparés par des virgules. **Vide : tout le monde est refusé** (403). |
| `FEED_TOKEN` | Jeton optionnel, exigé en plus de la liste d'IP. |

Exemple :

```sh
curl -H "Authorization: Bearer $FEED_TOKEN" https://wl.example.org/feed/whitelist.txt
```

- Préférez l'en-tête `Authorization: Bearer` à `?token=` : la chaîne de requête se retrouve dans les journaux d'accès (proxy, Caddy, etc.).
- **Derrière un reverse proxy, renseignez `TRUSTED_PROXIES`.** Sans cela, l'IP du client vue par l'application est celle du proxy : autoriser cette IP dans `FEED_ALLOWED_IPS` reviendrait à autoriser tout le monde. Avec `TRUSTED_PROXIES`, l'application lit `X-Forwarded-For` (seulement depuis ces proxys, en partant de la droite) pour retrouver l'IP réelle.
- Si le fichier n'existe pas (dossier non monté, première écriture pas encore faite), le flux répond **503**.

## Reverse proxy et TLS

Les cookies de session sont `Secure` par défaut : l'application doit être servie en HTTPS. Deux possibilités.

**Votre propre proxy.** Il doit transmettre `X-Forwarded-For`, et son adresse doit figurer dans `TRUSTED_PROXIES`. Uvicorn est lancé avec `--no-proxy-headers` : c'est l'application qui résout l'IP cliente, sans faire confiance à l'en-tête venant d'ailleurs.

**Caddy fourni (profil `tls`).** Dans `.env`, ajoutez `WL_DOMAIN=wl.example.org` (nom public, pour que Caddy obtienne un certificat ; `localhost` par défaut, avec un certificat interne), puis :

```sh
docker compose --profile tls up -d
```

Caddy écoute sur 80 et 443 et relaie vers `app:8000`. Le réseau Compose est fixé à `172.28.0.0/24` et Caddy y a l'adresse fixe `172.28.0.10` : mettez `TRUSTED_PROXIES=172.28.0.10/32` (cette seule adresse, **pas** tout le sous-réseau) pour que les IP clientes (journal, flux, verrouillage de connexion) soient les bonnes. Ne faites pas confiance à `172.28.0.1` ni au sous-réseau entier : la passerelle du réseau est l'adresse d'où arrivent les connexions directes au port publié, et un client pourrait alors falsifier `X-Forwarded-For`. N'oubliez pas `APP_BASE_URL=https://...`.

Si `172.28.0.0/24` est déjà utilisé sur l'hôte ou le réseau (VPN, autre réseau Docker), `docker compose up` échoue ou des routes entrent en conflit. Choisissez alors un autre sous-réseau dans `docker-compose.yml` (`networks.wl.ipam.config.subnet`, par exemple `172.29.5.0/24`), donnez à Caddy une adresse de ce sous-réseau (`ipv4_address`, par exemple `172.29.5.10`) et reportez cette même adresse dans `TRUSTED_PROXIES` (`172.29.5.10/32`).

Par défaut, le port 8000 de l'application n'est publié que sur `127.0.0.1` : seuls l'hôte et Caddy y accèdent.

**Sans Caddy, port 8000 exposé** (par exemple pour que le pare-feu lise le flux directement) : remplacez `"127.0.0.1:8000:8000"` par `"8000:8000"` dans `docker-compose.yml` (ou par `"<IP de l'hôte>:8000:8000"` pour une seule interface), laissez `TRUSTED_PROXIES` **vide** et utilisez `FEED_ALLOWED_IPS` avec l'IP réelle du pare-feu. N'exposez jamais le port 8000 en direct tout en renseignant `TRUSTED_PROXIES` avec une adresse que ce trafic direct peut avoir.

## Un seul worker

Uvicorn est lancé avec `--workers 1`, et il ne faut pas le changer : le planificateur (expirations, mails, sauvegarde, revues) vit dans le processus, donc plusieurs workers exécuteraient chaque tâche en double, et SQLite n'admet qu'un seul écrivain. Pour la même raison, ne lancez qu'une instance de l'application par base.

## Mails

Renseignez `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD`, `SMTP_TLS` (`starttls`, `ssl` ou `none`) et `MAIL_FROM`. Les mails servent à la réinitialisation des mots de passe, aux avis d'expiration, aux revues, aux alertes sur le fichier et au digest quotidien des admins (8 h). Les liens qu'ils contiennent sont construits à partir de `APP_BASE_URL`.

Sans `SMTP_HOST`, aucun mail n'est envoyé : la page État indique « SMTP non configuré ». Une panne SMTP ne bloque pas l'application, les mails restent en file d'attente.

## Développement

```sh
uv sync
uv run pytest
```
