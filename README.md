# GLPI OIDC SSO

Plugin GLPI 11 d'authentification unique (**SSO**) par **OpenID Connect**. GLPI joue le rôle de
_Relying Party_ (RP) et délègue l'authentification à un fournisseur d'identité OpenID (_OpenID Provider_, OP) conforme à la
spécification. La clé du plugin est `oidcsso`.

Le dépôt contient aussi l'environnement Docker de développement (GLPI + MariaDB), le build d'une archive `tar.gz`
versionnée et la CI GitHub Actions.

> **État d'avancement** : le dépôt contient pour l'instant le socle du plugin ([plugin/setup.php](plugin/setup.php),
> [plugin/hook.php](plugin/hook.php)) ; le flux OIDC décrit ci-dessous est l'objectif de conformité, il reste à implémenter.

## Objectif et conformité OIDC

Le plugin vise la conformité avec les spécifications de l'OpenID Foundation :

- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html), en tant que RP ;
- [OpenID Connect Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html) : configuration à partir de
  l'URL de l'émetteur (`<issuer>/.well-known/openid-configuration`) ;
- [OAuth 2.0 (RFC 6749)](https://datatracker.ietf.org/doc/html/rfc6749), [PKCE (RFC 7636)](https://datatracker.ietf.org/doc/html/rfc7636)
  et [JWT / JWS (RFC 7519 / 7515)](https://datatracker.ietf.org/doc/html/rfc7519) pour la validation des jetons.

Comportement attendu :

| Domaine                | Exigence                                                                                                                              |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| Flux                   | _Authorization Code Flow_ (`response_type=code`) avec PKCE (`S256`) ; pas de flux implicite                                           |
| Requête d'autorisation | `scope` contenant `openid` (plus `profile`, `email`), `state` et `nonce` aléatoires liés à la session, `redirect_uri` exacte           |
| Échange du code        | Appel au _token endpoint_ côté serveur, authentification client (`client_secret_basic` / `client_secret_post`)                         |
| Validation de l'ID token | `iss`, `aud`, `exp`, `iat`, `nonce` toujours contrôlés. Signature vérifiée via le JWKS de l'OP (rotation des clés prise en charge, algorithme RS256 imposé, jamais `none`) si l'option « Validate Signatures » du fournisseur est activée (**désactivée par défaut** : le jeton est alors reçu directement du endpoint token en TLS, OIDC Core §3.1.3.7) |
| Identité               | Identifiant stable = couple `iss` + `sub` ; attributs complétés par l'endpoint _UserInfo_ ou les claims de l'ID token                 |
| Correspondance GLPI    | Rapprochement avec un utilisateur existant (claim configurable, ex. `email` ou `preferred_username`), création optionnelle            |
| Déconnexion            | Déconnexion GLPI, et _RP-Initiated Logout_ (`id_token_hint`, `client_id`, `post_logout_redirect_uri`) si l'option « Se déconnecter aussi du fournisseur » est activée (désactivée par défaut) et que l'OP expose `end_session_endpoint` ; l'URI `<url_base>/index.php` est à enregistrer chez l'OP |

URL de retour (`redirect_uri`) à déclarer côté OP : `<url_base GLPI>/plugins/oidcsso/front/callback.php` (provisoire,
à confirmer à l'implémentation).

| Élément                 | Contenu                                                                                        |
| ----------------------- | ---------------------------------------------------------------------------------------------- |
| [plugin/](plugin/)      | Code du plugin (`setup.php`, `hook.php`, …), monté dans GLPI et embarqué dans l'archive        |
| `docker-compose.yml`    | Stack de développement : GLPI (image officielle) + MariaDB                                     |
| `Makefile`              | Build de l'archive `tar.gz` versionnée par tag git (voir [Build](#build-et-versions))          |
| `scripts/`              | `version.sh` (version déduite des tags git) et `changelog.sh` (génération du `CHANGELOG.md`)   |
| `.github/workflows/`    | CI GitHub Actions : lint, tests PHPUnit, package et release (voir [CI/CD](#cicd-github-actions)) |
| `CHANGELOG.md`          | Historique des versions, généré par `make tag`                                                 |
| `.docker/`              | Données persistantes de la stack (non versionné)                                               |

## Prérequis

- Un fournisseur d'identité OpenID Connect (client enregistré : `client_id`, `client_secret`, `redirect_uri` ci-dessus)

- Docker et Docker Compose v2
- `make` et `git` pour le build

## Configuration

Créer un fichier `.env` à la racine (ignoré par git) :

```dotenv
GLPI_VERSION=11.0.12
GLPI_PORT=8080
PLUGIN_KEY=oidcsso
```

| Variable       | Rôle                                                   |
| -------------- | ------------------------------------------------------ |
| `GLPI_VERSION` | Tag de l'image `glpi/glpi`                             |
| `GLPI_PORT`    | Port local exposé pour GLPI                            |
| `PLUGIN_KEY`   | Nom du dossier du plugin dans `/var/www/glpi/plugins/` |

## Démarrage

```bash
mkdir -p .docker/glpi && sudo chown 33:33 .docker/glpi   # une seule fois, voir ci-dessous
docker compose up -d
docker compose logs -f glpi                              # attendre la fin de l'installation automatique
```

GLPI : http://localhost:8080 (selon `GLPI_PORT`) — login `glpi` / `glpi` (installation automatique au premier démarrage).

> **Permissions** : le conteneur GLPI tourne en `www-data` (uid 33). Si `.docker/glpi` n'existe pas, Docker le crée
> en `root` et le démarrage échoue avec `mkdir: cannot create directory '/var/glpi/config': Permission denied`.
> Sans `sudo` : `docker run --rm -u 0 -v "$PWD/.docker/glpi:/d" --entrypoint chown glpi/glpi:<GLPI_VERSION> 33:33 /d`

## Services

| Service   | Conteneur | Détails                                                                                   |
| --------- | --------- | ----------------------------------------------------------------------------------------- |
| `glpi`    | `glpi`    | `glpi/glpi:${GLPI_VERSION}`, port `${GLPI_PORT}` → 80                                     |
| `mariadb` | `mariadb` | `mariadb:11` — base, utilisateur, mot de passe : `glpi` / `glpi` / `glpi` (root : `root`) |

Volumes : `.docker/glpi` → `/var/glpi`, `.docker/mariadb/data` → `/var/lib/mysql`,
`./plugin` → `/var/www/glpi/plugins/$PLUGIN_KEY` (monté à chaud, aucun rebuild).

Ces identifiants sont **réservés au développement local**.

## Network, session and HTTP settings

- Both stacks of `docker-compose.yml` publish their ports on `127.0.0.1` only: they cannot be reached from another
  machine.
- `SESSION_COOKIE_SAMESITE` sets `session.cookie_samesite` in the GLPI containers: `Strict` (default, as in the official
  image) or `Lax`. Set it in `.env` or in the shell, then start the containers again.
- An issuer or endpoint using plain HTTP is refused, `localhost` included, unless the server defines the constant
  `PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP` to `true` (for instance in the GLPI file `config/local_define.php`). This is for
  development and test stacks only: never define it in production. The development stack does not define it; the test
  stack does.

## Test stack

The disposable test stack (profile `e2e`: GLPI 11, GLPI 12 and Keycloak, with dummy credentials) must be driven through
`docker/e2e.sh` only, not with `docker compose` directly: the script uses its own compose project and volumes, separate
from the development data.

```bash
docker/e2e.sh up 11                            # or: up 12, up (everything, Keycloak included)
docker/e2e.sh install 11                       # install and activate the plugin
docker/e2e.sh test 11 --colors=never           # PHPUnit; PHPUNIT_PHAR selects a local phar
docker/e2e.sh lifecycle 11                     # destructive schema tests (install, upgrade, uninstall)
docker/e2e.sh down                             # remove the containers and volumes of the test stack
```

The options are described at the top of [docker/e2e.sh](docker/e2e.sh).

## Développer le plugin

Placer le code dans [plugin/](plugin/) (au minimum `setup.php` et `hook.php`). Le dossier est monté à chaud : les modifications
PHP, Twig, JS et CSS sont prises en compte sans redémarrer. Installer et activer le plugin :

```bash
docker compose exec glpi bin/console plugin:install --username=glpi oidcsso
docker compose exec glpi bin/console plugin:activate oidcsso
docker compose exec glpi bin/console config:set url_base http://localhost:8080
```

Si l'ancien rendu persiste après un changement de gabarit Twig, vider le cache :

```bash
docker compose exec glpi bin/console cache:clear
```

Documentation : [développer un plugin GLPI](https://glpi-developer-documentation.readthedocs.io/en/master/plugins/index.html).

### Convention de version

`setup.php` doit définir la constante de version à la valeur `dev` ; le build la remplace dans l'archive :

```php
define('PLUGIN_OIDCSSO_VERSION', 'dev');
```

Les sources ne sont jamais modifiées.

## Internationalisation

Le plugin est disponible en **anglais** (`en_GB`, langue des sources) et en **français** (`fr_FR`), ainsi qu'en espagnol (`es_ES`),
allemand (`de_DE`), portugais du Brésil (`pt_BR`), italien (`it_IT`), néerlandais (`nl_NL`), russe (`ru_RU`), chinois simplifié
(`zh_CN`) et japonais (`ja_JP`). Les traductions autres que l'anglais et le français sont à faire relire par un locuteur natif.
La langue suit la
configuration de GLPI, sans réglage propre au plugin : langue de l'utilisateur connecté, sinon langue par défaut de GLPI
(_Configuration > Générale > Langue par défaut_). Sur la page de connexion, c'est la langue par défaut de GLPI, ce qui vaut aussi
pour le bouton « Se connecter avec … ». Une langue sans traduction retombe sur l'anglais.

| Fichier                                | Rôle                                                              |
| -------------------------------------- | ----------------------------------------------------------------- |
| `plugin/locales/oidcsso.pot`       | Modèle : chaînes extraites des sources (généré)                   |
| `plugin/locales/<langue>.po`           | Traductions à éditer (une par langue)                             |
| `plugin/locales/<langue>.mo`           | Fichiers lus par GLPI (compilés, **à versionner**)                |
| [scripts/locales.py](scripts/locales.py) | Extraction, compilation et contrôle, sans dépendance à `gettext`  |

Dans le code, les textes visibles utilisent le domaine du plugin : `__('Texte', 'oidcsso')` (PHP et Twig), `__s()` pour le
HTML et `_n()` pour les pluriels. Les messages techniques des logs restent en anglais. Après avoir ajouté ou modifié un texte :

```bash
make locales    # met à jour le .pot, compile les .mo, signale les chaînes non traduites
```

Ajouter une langue : copier `oidcsso.pot` en `<code>.po` (par exemple `es_ES.po`, code GLPI), renseigner l'en-tête
`Language` et `Plural-Forms`, traduire, puis `make locales`. Si le texte d'un formulaire ne change pas après une mise à jour,
vider le cache : `docker compose exec glpi bin/console cache:clear`.

## Build et versions

L'archive du plugin est construite avec `make` à partir de l'**état courant** de `plugin/`, commité ou non : fichiers suivis
(modifications non commitées comprises) et fichiers non suivis non ignorés par `.gitignore`. `docs/` est exclu. Le
`CHANGELOG.md` de la racine est ajouté.

| Commande                 | Effet                                                                                                   |
| ------------------------ | ------------------------------------------------------------------------------------------------------- |
| `make version`           | Affiche la version déduite de git                                                                       |
| `make package`           | Construit `dist/oidcsso-<version>.tar.gz` (avec `CHANGELOG.md`) et son `.sha256`                    |
| `make tag VERSION=1.2.3` | Met à jour `CHANGELOG.md`, le commite, puis crée le tag annoté `v1.2.3` (arbre de travail propre exigé) |
| `make locales`           | Régénère `oidcsso.pot` et compile les `.po` en `.mo` (voir [Internationalisation](#internationalisation))              |
| `make clean`             | Supprime `build/` et `dist/`                                                                            |

La version vient de `git describe --tags` (préfixe `v` retiré). `make package VERSION=…` impose une version :

| Situation                | Version   |
| ------------------------ | --------- |
| HEAD sur le tag `v1.2.3` | `1.2.3`   |
| 3 commits après `v1.2.3` | `1.2.3-3` |
| aucun tag                | `dev`     |

Publier une version :

```bash
make tag VERSION=1.0.0           # génère CHANGELOG.md, commite « Changelog v1.0.0 », crée le tag
git push origin main v1.0.0
make package                     # -> dist/oidcsso-1.0.0.tar.gz (en local)
```

La CI construit le paquet et crée la release GitHub dès le push du tag (voir ci-dessous).

Le `CHANGELOG.md` liste, pour chaque version, les messages de commit depuis le tag précédent (les commits
« Changelog v… » sont ignorés) : soignez les messages de commit, ils deviennent les notes de version.

Installation de l'archive sur un GLPI : décompresser dans `<glpi>/plugins/` (le dossier doit s'appeler `oidcsso`), puis installer et activer
le plugin avec les commandes `bin/console` ci-dessus ou depuis _Configuration > Plugins_.

## CI/CD GitHub Actions

The workflow [.github/workflows/ci.yml](.github/workflows/ci.yml) runs on every pull request, every push to `main` and
every `v*` tag.

| Job            | Content                                                                                                     |
| -------------- | ----------------------------------------------------------------------------------------------------------- |
| `lint`         | `php -l` on all of `plugin/` with PHP 8.2, 8.3, 8.4 and 8.5, outside the GLPI containers                      |
| `translations` | `make locales` must leave `plugin/locales/` unchanged                                                       |
| `test-glpi11`  | GLPI 11.0.12 and 11.0.13: installation and activation of the plugin, PHPUnit, schema lifecycle tests           |
| `test-glpi12`  | GLPI 12.0.2: only the suites that need no installed plugin; not blocking for now                              |
| `package`      | `make package` after the jobs above; the `tar.gz` and its `.sha256` are kept as an artifact of the run        |
| `release`      | `vX.Y.Z` tags only: GitHub release with those files and generated notes                                       |

- The official GLPI images ship a single recent PHP version: PHPUnit does not run on PHP 8.2 or 8.3, which are only
  covered by the syntax check.
- The plugin does not declare GLPI 12 yet, so it is neither installed nor activated there.
- Actions are pinned to commit SHAs. PHPUnit is pinned by version and SHA-256 checksum.
- The default permission is `contents: read`; only `release` has `contents: write`. No secret has to be configured.
- A push to `main` produces `oidcsso-main.tar.gz` (version `main`).

## Gérer les fournisseurs d'identité (administrateur)

Les utilisateurs ayant le droit GLPI « Configuration » (lecture pour consulter, mise à jour pour créer/modifier) accèdent à
la liste depuis _Configuration > Fournisseurs d'identité OIDC_ (`/plugins/oidcsso/front/provider.php`) et ajoutent un
fournisseur avec le bouton **+**.

| Champ         | Rôle                                                                                                         |
| ------------- | ------------------------------------------------------------------------------------------------------------ |
| Nom           | Libellé affiché                                                                                              |
| Actif         | Active ou suspend le fournisseur                                                                             |
| Issuer        | URL de l'OP (`iss`) : HTTPS required, `localhost` included (see [HTTP settings](#network-session-and-http-settings)); no query or fragment |
| Client ID     | Identifiant du client enregistré sur l'OP ; le couple (issuer, client ID) est unique                         |
| Client secret | Chiffré en base avec la clé GLPI ; jamais réaffiché, laissé vide en modification il est conservé            |
| Scopes        | `openid` est toujours présent (ajouté s'il manque) ; défaut `openid profile email`                           |

**Mapping des attributs** : le formulaire associe chaque attribut GLPI à un claim OIDC (ID token, complété par UserInfo).
Seul le **nom d'utilisateur** (`name`) est obligatoire : il sert à retrouver l'utilisateur GLPI, créé s'il n'existe pas avec
le profil GLPI par défaut. Un champ laissé vide n'est pas renseigné.

| Attribut GLPI         | Claim par défaut  | Obligatoire |
| --------------------- | ----------------- | ----------- |
| Username (`name`)     | `login`           | oui         |
| Last name             | `family_name`     | non         |
| First name            | `given_name`      | non         |
| Email                 | `email`           | non         |
| Phone                 | `phone_number`    | non         |
| Mobile phone          | _(vide)_          | non         |
| Registration number   | `employee_number` | non         |
| Phone 2               | _(vide)_          | non         |
| Nickname              | _(vide)_          | non         |
| Language              | _(vide)_          | non         |
| Time zone             | _(vide)_          | non         |
| Valid from / until    | _(vide)_          | non         |

Conversions : **Language** accepte `fr`, `fr-FR` ou `fr_FR` (code de langue GLPI), **Time zone** un identifiant IANA
(`Indian/Reunion`), **Valid from / until** une date ISO 8601 ou un horodatage Unix (après la date de fin, l'utilisateur ne peut
plus se connecter). Une valeur invalide est ignorée : elle n'efface jamais l'attribut existant.

**Rôles vers profils** : le claim des rôles (nom saisi par l'administrateur, sans valeur par défaut ; texte ou tableau) et une liste de règles « rôle → profil GLPI
dans une entité » (avec la case « entités enfants » ; entité racine, récursif par défaut). Un même rôle peut avoir
plusieurs règles ; une règle dont l'entité n'existe plus est ignorée et journalisée.
Les affectations issues des rôles sont attribuées à la création et marquées _dynamiques_ ; sans rôle
correspondant, le profil par défaut de GLPI est donné. Avec la case **« Synchronize the profiles on each login »** (désactivée par défaut, indépendante de la
synchronisation des attributs), les profils dynamiques dont le rôle a disparu sont retirés et les nouveaux ajoutés à chaque
connexion ; les profils attribués à la main ne sont jamais modifiés.

**Valeurs de claim vers groupes** : un claim des groupes (nom saisi par l'administrateur, texte ou tableau) et une liste de
règles « valeur → un ou plusieurs groupes GLPI ». Les appartenances sont attribuées à la création et marquées _dynamiques_ ;
avec la case **« Synchronize the groups on each login »** (désactivée par défaut), elles sont recalculées à chaque connexion
(retrait quand la valeur disparaît). Les appartenances ajoutées à la main ne sont jamais modifiées.

Les deux tableaux de règles (rôles et groupes) sont **paginés** (10, 25, 50 ou 100 par page) et disposent d'une **recherche
par valeur** ; toutes les règles, y compris celles des autres pages, sont enregistrées avec le formulaire. Les listes
(profils, entités, groupes) ne sont chargées qu'à l'affichage d'une ligne, ce qui garde la page légère avec plusieurs centaines
de règles.

Par défaut, les attributs ne sont utilisés qu'à la **création** du compte. La case **« Synchronize the user on each login »**
(désactivée par défaut) met aussi à jour les attributs mappés d'un compte existant à chaque connexion ; un claim absent ou
vide n'efface jamais une valeur GLPI, et l'identifiant n'est pas modifié.

La migration de la table (`user_claim` devient `map_name`, colonnes `map_*` ajoutées) est idempotente, dans
`Provider::install()`. En développement, si le formulaire ne montre pas les nouveaux champs, vider le cache Twig :
`docker compose exec glpi bin/console cache:clear`.

Le formulaire affiche la `redirect_uri` à enregistrer côté OP. Cette étape ne fait que déclarer le fournisseur : le flux de
connexion (découverte, redirection, callback) reste à implémenter.

## Tests

Les tests PHPUnit sont dans `plugin/tests/` (exclus de l'archive) :

- `Unit/` : validation de l'ID token (iss, aud/azp, exp, nbf, nonce, signature RS256), lecture des règles et mappage des claims ;
- `Integration/` : `findOrCreateUser`, synchronisation des profils et des groupes (affectations dynamiques vs manuelles).
  Chaque test tourne dans une transaction annulée : la base GLPI n'est pas modifiée.

Ils s'exécutent dans le conteneur `glpi` (le noyau GLPI est démarré par `tests/bootstrap.php`). Il faut y déposer un PHPUnit
(11 ou 12), par exemple le phar officiel. Depuis la racine du dépôt :

```bash
curl -fsSL -o phpunit.phar https://phar.phpunit.de/phpunit-12.phar   # derrière un proxy : ajouter -x <proxy>
docker compose cp phpunit.phar glpi:/tmp/phpunit.phar
make test                    # tout
make test ARGS="--testsuite unit"
```

Notes :

- `phpunit.phar` est ignoré par git (`.gitignore`).
- Le phar est copié dans `/tmp` du conteneur : après une recréation du conteneur, refaire le `docker compose cp`.
- Pour un phar ailleurs : `make test PHPUNIT=/chemin/phpunit.phar`.
- Erreur `Could not open input file: /tmp/phpunit.phar` : le phar n'a pas été copié dans le conteneur.

## Points à finaliser

- Le nom (`Plugin Template`) et la description de [plugin/setup.php](plugin/setup.php) et de
  [plugin/README.md](plugin/README.md) sont ceux du gabarit initial : à renommer en « OIDC SSO ».
- Le [CHANGELOG.md](CHANGELOG.md) est vide et sera alimenté par `make tag`.

## Commandes utiles

```bash
docker compose logs -f glpi                                     # logs Apache / entrypoint
docker compose exec glpi tail -f /var/glpi/logs/php-errors.log  # erreurs PHP
docker compose exec glpi tail -f /var/glpi/logs/event.log       # journal GLPI
docker compose exec glpi bash                                   # shell dans le conteneur
docker compose down                                             # arrêt (données conservées)
```

### Réinitialisation complète

Supprime la base et la configuration GLPI ; l'installation automatique repart de zéro.
Ensuite, réinstaller et activer le plugin et redéfinir `url_base` (section [Développer le plugin](#développer-le-plugin)).

```bash
docker compose down
sudo rm -rf .docker/glpi .docker/mariadb
mkdir -p .docker/glpi && sudo chown 33:33 .docker/glpi
docker compose up -d
```

## Licence

Usage **interne** à l'organisation, non destiné à être publié.
