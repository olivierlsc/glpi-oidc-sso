<p align="center"><img src="docs/logo.png" alt="OIDC SSO for GLPI" width="128" height="128"></p>

# OIDC SSO for GLPI

Single sign-on for [GLPI](https://glpi-project.org) through **OpenID Connect**. GLPI acts as the Relying Party and
delegates the authentication of its users to one or more OpenID Providers (Keycloak, Microsoft Entra ID, Authentik,
LemonLDAP::NG and so on). The plugin key is `oidcsso`.

<table>
  <tr>
    <td width="50%" align="center" valign="top">
      <a href="docs/screenshots/login.png"><img src="docs/screenshots/readme-login.png" alt="GLPI login page with the sign-in button of a provider" width="100%"></a>
      <br><sub><b>Sign-in</b>: one button per active provider on the GLPI login page</sub>
    </td>
    <td width="50%" align="center" valign="top">
      <a href="docs/screenshots/provider.png"><img src="docs/screenshots/readme-provider.png" alt="Configuration screen of an OpenID Connect provider" width="100%"></a>
      <br><sub><b>Configuration</b>: provider, token validation and attribute mapping</sub>
    </td>
  </tr>
</table>

| Item    | Value                                                    |
| ------- | -------------------------------------------------------- |
| GLPI    | 11.0 and 12.0 (tested on 11.0.12, 11.0.13 and 12.0.2)    |
| PHP     | 8.2 or later (as required by the GLPI version)           |
| License | GPL-3.0-or-later                                         |

This repository also holds the Docker development stack, the end-to-end test stack, the packaging scripts and the
GitHub Actions workflow. Design documents are in [docs/design/](docs/design/).

## Features

- Authorization Code flow with PKCE (`S256`). No implicit flow, no password grant.
- Several providers, each with its own sign-in link on the GLPI login page; optional automatic redirection to one of
  them, with the local login form always reachable.
- ID token always verified: signature against the provider keys (JWKS, key rotation handled), allowed algorithms
  (`RS256` by default; `RS384`, `RS512`, `ES256`, `ES384`; never `none` nor `HS*`), `iss`, `aud`, `azp`, `exp`, `iat`,
  `nonce`. Issuer of the authorization response checked (RFC 9207). UserInfo `sub` must match.
- Accounts identified by the provider identity (`iss` + `sub`), with an optional first link to an existing GLPI account
  and an optional creation of unknown users.
- Profiles, entities and groups from the native GLPI **authorization assignment rules**, with OpenID Connect claims as
  rule criteria.
- GLPI second factor (TOTP) asked after the provider sign-in, unless the provider is trusted for it.
- Logout at the provider (RP-Initiated Logout) and logout initiated by the provider (Back-Channel Logout).
- Client secret encrypted with the GLPI key; nothing secret in the logs.

## Installation

1. Download `oidcsso-<version>.tar.gz` from the [releases](https://github.com/olivierlsc/glpi-oidc-sso/releases) and check
   it against its `.sha256` file.
2. Extract it in `<glpi>/plugins/` (or `<glpi>/marketplace/`): the folder must be named `oidcsso`.
3. Install and activate the plugin from _Setup > Plugins_, or:

   ```bash
   php bin/console plugin:install --username=<admin> oidcsso
   php bin/console plugin:activate oidcsso
   ```

4. Check that the GLPI URL (_Setup > General > URL of the application_, `url_base`) is the public HTTPS URL users type:
   every URL registered at the provider is built from it.

Before going further, **keep at least one local GLPI account with a password and an administration profile**, protected
by the GLPI two-factor authentication. It is the way in when the provider is down (see [Local fallback](#local-fallback)).

## Configuring a provider

Users with the GLPI "Setup" right open _Setup > OIDC identity providers_ and add a provider with **+**. Managing
providers needs the update right on "Setup"; on GLPI 12 it also asks for a re-authentication.

### At the provider

Register a **confidential** client (with a client secret), Authorization Code flow, PKCE `S256` allowed, and the
following URLs. The provider screen in GLPI shows them, ready to copy.

| URL                       | Value                                                          | When                                  |
| ------------------------- | -------------------------------------------------------------- | ------------------------------------- |
| Redirect URI              | `<url_base>/plugins/oidcsso/front/callback.php`                | always                                |
| Post-logout redirect URI  | `<url_base>/plugins/oidcsso/logout/complete`                   | "Sign out from the provider" is on    |
| Back-channel logout URI   | `<url_base>/plugins/oidcsso/backchannel-logout/<provider id>`  | "Back-Channel Logout" is on           |

The client must be allowed the `openid` scope, and usually `profile` and `email`.

### In GLPI

| Section | Setting | Default | Notes |
| --- | --- | --- | --- |
| Identity provider | Name, Active | | The name is shown on the sign-in link. |
| | Issuer | | Exactly the `issuer` of the provider discovery document, trailing `/` included. HTTPS only. |
| | Client ID, Client secret | | The secret is encrypted and never shown again; leave it empty to keep it. |
| | Scopes | `openid profile email` | `openid` is always added. |
| Token validation | Allowed signing algorithms | `RS256` | Use the algorithm the provider signs ID tokens with. |
| | Clock skew | 60 s | 0 to 300 seconds. |
| Attribute mapping | Username | `login` | Claim holding the GLPI login, often `preferred_username`. Mandatory. |
| | Other attributes | `family_name`, `given_name`, `email`, `phone_number`, `employee_number` | Language (`fr`, `fr-FR`), time zone (IANA), validity dates (ISO 8601 or Unix time) are converted. An invalid or missing value never erases a GLPI value. |
| | Synchronize the user on each login | off | Otherwise attributes are only set when the account is created. |
| Authorization management | Claims usable in rules | | Claims offered as criteria of the authorization rules (see below). |
| | Apply the authorization rules on each login | off | Otherwise the rules only apply when the account is created. |
| | Withdraw obsolete groups on each login | off | Dynamic groups only. |
| User accounts | Create unknown users | on | Refused when another account already has the name. |
| | First link by username | on | See [Account linking](#account-linking). |
| | First link by verified e-mail | off | |
| | Allow linking privileged accounts | off | |
| Sign-in | Second factor policy | GLPI TOTP | "Trust the provider" skips the GLPI second factor for this provider. |
| | Automatic redirection | off | At most one active provider. |
| Logout | Sign out from the provider | off | Needs the post-logout redirect URI at the provider. |
| | Back-Channel Logout | off | Needs the back-channel logout URI at the provider. |

The **Test** button of the "Registration on the provider" section reads the provider configuration and reports what
does not fit (issuer mismatch, missing PKCE, unusable algorithms, network or TLS errors).

### Account linking

Each GLPI account is linked to one provider identity (`iss` + `sub`). Once linked, the username and e-mail sent by the
provider are no longer used to find the account: renaming a user at the provider does not move them to another account.

At the first sign-in of an identity:

1. **First link by verified e-mail** (off by default): the account owning the `email` claim, only when the provider
   declares it verified (`email_verified: true`).
2. **First link by username** (on by default): the account whose name is **exactly** the username claim (same case,
   same accents).
3. Otherwise, **Create unknown users** (on by default) creates the account, with the GLPI default profile unless a rule
   grants other rights.

A link is refused when the match is ambiguous, when the account is already linked to another identity of the same
provider, when the account is deleted, inactive or outside its validity dates, and when the account is **privileged**
(a profile with the update right on Setup, Profiles, Users or Authorization rules), unless "Allow linking privileged
accounts" is on. Nothing is written for a refused sign-in.

> **Warning.** First link by username trusts the provider for usernames. Keep it on only when users cannot choose or
> change their username at the provider, and when the provider and GLPI use the same names for the same people.

### Authorization rules

Profiles, entities and groups come from _Administration > Rules > Authorization assignment rules_. The plugin adds the
criteria "OIDC provider" and "OIDC claim: `<name>`" for every claim declared in "Claims usable in rules". A rule can also
deny the sign-in (`_deny_login`). The core e-mail criterion only receives an address that the provider declared verified
(standard `email` claim with `email_verified: true`); to use another address, declare its claim in "Claims usable in
rules".

Without any matching rule, a new account gets the GLPI default profile. With "Apply the authorization rules on each
login", dynamic profiles and groups follow the rules at every sign-in; assignments made by hand are never touched.

### Second factor

With the policy "GLPI TOTP", a user who enabled the GLPI two-factor authentication types their code after the provider
sign-in; a user for whom it is mandatory but not set up is refused. With "Trust the provider", the provider is assumed to
enforce its own second factor; such sign-ins are marked in the GLPI events.

### Sensitive actions on GLPI 12

Before sensitive actions (Setup, the provider screens), GLPI 12 asks for a re-authentication. The plugin does not send the
user back to the provider: for a session opened through it, GLPI asks for the GLPI second factor when the account has
one, for the directory or mail server password when the account comes from LDAP or a mail server, and otherwise for a
simple confirmation. In that last case, **a stolen session is enough to perform these actions**, for instance changing
the issuer or the secret of a provider. Enable the GLPI two-factor authentication for every account that manages the
configuration.

### Logout

The GLPI logout always ends the GLPI session. With "Sign out from the provider", the browser is then sent to the provider
logout page with `id_token_hint`, and comes back to a "You are signed out" page. The ID token travels in that URL, as the
specification requires, and may appear in the provider access logs.

With "Back-Channel Logout", the provider notifies GLPI when the user signs out elsewhere: on GLPI 12 the GLPI session
ends at once; on GLPI 11 at the next request of that browser.

## Local fallback

`<glpi>/index.php?noAUTO=1` always shows the GLPI login form, even with automatic redirection. The error pages of the
plugin link to it.

When the provider is down, users signed in through it cannot sign in again until it is back: use the local
administrator account.

## Upgrading from an earlier version

The upgrade keeps the providers and changes behaviour as follows:

- The ID token signature is always verified. Check that "Allowed signing algorithms" matches the provider (`RS256` by
  default). Providers signing with `HS256` are no longer supported.
- Existing providers keep finding their users by username until each user is linked, through the **transitional
  username link** shown on the provider screen with the number of users not linked yet. Turn it off once they all signed
  in; it cannot be turned back on. Only the accounts created by the former plugin, recorded during the upgrade, may be
  linked this way without the privilege check; none when GLPI also uses server-variable or x509 authentication.
- Users who enabled the GLPI two-factor authentication are asked for their code after the provider sign-in.
- Only the claims declared in "Claims usable in rules" reach the authorization rules.
- The redirect URI does not change. Register the new post-logout redirect URI if "Sign out from the provider" is on.
- Former columns (`verify_signature` and the earlier role and group mappings) are dropped.

## Troubleshooting

The plugin writes to `files/_log/oidcsso.log` (never tokens, codes or secrets); sign-ins and refusals also appear in the
GLPI events (_Administration > Logs_). The error page shows a reference code:

| Reference | Meaning |
| --- | --- |
| `state_unknown`, `state_expired` | The sign-in was started in another browser or took more than 10 minutes. Start again. |
| `iss_mismatch`, `issuer_mismatch_discovery` | The issuer differs from the provider one: copy it from the discovery document. |
| `connect_failed`, `timeout`, `tls` | GLPI cannot reach the provider: network, proxy (GLPI settings) or certificate. |
| `alg`, `alg_unsupported` | The provider signs with an algorithm that is not allowed for it. |
| `not_linked`, `provisioning_disabled` | No account matches and account creation is off. |
| `privileged_link_refused` | The matching account is privileged: link it with "Allow linking privileged accounts", then turn it off. |
| `username_taken` | Another account (possibly deleted) already has that name. |
| `inactive`, `deleted`, `out_of_validity`, `denied_by_rule` | The GLPI account cannot sign in. |
| `no_profile` | The account has no profile: check the authorization rules or the GLPI default profile. |
| `mfa_setup_required` | GLPI requires a second factor the user has not set up. |

Known limitations: an administrator who impersonates a user loses the link with the provider session for that browser
(no provider logout, no back-channel logout); signed or encrypted UserInfo
responses and `private_key_jwt` client authentication are not supported.

## Development

### Development stack

Create `.env` at the root (ignored by git):

```dotenv
GLPI_VERSION=11.0.12
GLPI_PORT=8080
PLUGIN_KEY=oidcsso
```

```bash
mkdir -p .docker/glpi && sudo chown 33:33 .docker/glpi   # once: the GLPI container runs as www-data (uid 33)
docker compose up -d
docker compose logs -f glpi                              # wait for the automatic installation
docker compose exec glpi bin/console plugin:install --username=glpi oidcsso
docker compose exec glpi bin/console plugin:activate oidcsso
docker compose exec glpi bin/console config:set url_base http://localhost:8080
```

GLPI answers on `http://localhost:8080` (login `glpi` / `glpi`). `plugin/` is mounted live; clear the cache after a
template change with `docker compose exec glpi bin/console cache:clear`. These credentials are for local development
only.

- `SESSION_COOKIE_SAMESITE` sets `session.cookie_samesite` in the GLPI containers: `Strict` (default) or `Lax`.
- A plain HTTP issuer or endpoint is refused, `localhost` included, unless the server defines
  `PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP` to `true` (for instance in `config/local_define.php`). Test stacks only, never in
  production.

### Tests

PHPUnit tests are in `plugin/tests/` and run inside the GLPI container:

```bash
curl -fsSL -o phpunit.phar https://phar.phpunit.de/phpunit-12.phar
docker compose cp phpunit.phar glpi:/tmp/phpunit.phar      # again after the container is recreated
make test                                                   # or: make test ARGS="--testsuite unit"
```

Integration tests run in a rolled-back transaction. The disposable test stack (GLPI 11, GLPI 12 and Keycloak, dummy
credentials) is driven by [docker/e2e.sh](docker/e2e.sh), never by `docker compose` directly:

```bash
docker/e2e.sh up                    # GLPI 11, GLPI 12 and Keycloak
docker/e2e.sh install 11            # then: install 12
docker/e2e.sh test 11               # PHPUnit
docker/e2e.sh lifecycle 11          # destructive install, upgrade and uninstall tests
for v in 11 12; do
  docker/e2e.sh compose exec -T glpi$v php -- provider glpi$v oidcsso-test-secret-glpi$v \
    logout_enabled=1 backchannel_logout_enabled=1 < docker/e2e/glpi.php
done
node docker/e2e/browser.mjs 11      # browser scenarios in headless Chrome (then: 12)
docker/e2e.sh down
```

### Translations

Sources are in English; `fr_FR` is maintained, other languages (`de_DE`, `en_GB`, `es_ES`, `it_IT`, `ja_JP`, `nl_NL`,
`pt_BR`, `ru_RU`, `zh_CN`) need a review by native speakers. After changing a string, run `make locales` (extraction,
compilation of the `.mo` files, which are committed, and check); [scripts/locales.py](scripts/locales.py) needs no
`gettext`.

### Packaging and releases

| Command | Effect |
| --- | --- |
| `make package` | `dist/oidcsso-<version>.tar.gz` and its `.sha256`, from the current state of `plugin/` plus `CHANGELOG.md` and `LICENSE`; tests and development files excluded |
| `make tag VERSION=1.2.3` | Updates `CHANGELOG.md` from the commit messages since the previous tag, grouped by [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) type (a non-conforming message stops it), commits it as `chore(release): 1.2.3` and creates the tag `v1.2.3` |
| `make tools`, then `make quality` | PHP-CS-Fixer, Rector, PHPStan (level 8, against GLPI 11 and GLPI 12) and twigcs, in the official GLPI images; `make cs-fix` and `make rector-fix` apply the first two. See [tools/README.md](tools/README.md) |
| `make version`, `make clean`, `make locales`, `make test` | |

The version comes from the last `vX.Y.Z` tag (`git describe`); `setup.php` keeps `dev` and the package replaces it.
Pushing a `vX.Y.Z` tag makes the CI build the package and publish a GitHub release.

Every push to `main` also refreshes the pre-release **`main-latest`**, a fixed URL for the current build of `main`
(version `main`, for tests only):

- https://github.com/olivierlsc/glpi-oidc-sso/releases/download/main-latest/oidcsso-main.tar.gz
- https://github.com/olivierlsc/glpi-oidc-sso/releases/download/main-latest/oidcsso-main.tar.gz.sha256

Its tag moves to the last commit of `main`; never use it as a version.

The [CI workflow](.github/workflows/ci.yml) runs the syntax check (PHP 8.2 to 8.5), the quality tools, the translation
check, PHPUnit and the schema lifecycle tests on GLPI 11.0.12, 11.0.13 and 12.0.2, the browser end-to-end scenarios and
the packaging; the package is built only when all of them pass. Actions are pinned to commit SHAs and PHPUnit by checksum.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability.

## License

[GPL-3.0-or-later](LICENSE). Copyright 2026 Olivier LIN-SI-CHENG.
