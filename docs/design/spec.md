# OIDC SSO for GLPI: functional specification (version 1)

Status: draft; all decisions settled, see [section 9](#9-decisions).
Companion documents: [architecture.md](architecture.md), [plan.md](plan.md), [decisions/](decisions/).

## 1. Purpose

GLPI acts as an OpenID Connect Relying Party. Users sign in at an OpenID Provider (OP) and
get a GLPI session. Local GLPI login stays available as a fallback.

Targets: GLPI 11.0 and later (11.x and 12.x verified on tags 11.0.13 and 12.0.2), PHP 8.2+,
one code base. Plugin key `oidcsso`, namespace `GlpiPlugin\Oidcsso\`, tables `glpi_plugin_oidcsso_*`.

## 2. Terms

| Term | Meaning |
|---|---|
| Provider | An OP declared by a GLPI administrator (row of `glpi_plugin_oidcsso_providers`). |
| Identity | The pair (`iss`, `sub`) of a verified ID token (OIDC Core 1.0 §5.7). |
| Link | Persistent association between an identity and one GLPI user. |
| Provisioning | Creation of a GLPI user at the first SSO login of an unknown identity. |
| OIDC session | A GLPI session opened by this plugin. |

## 3. In scope (version 1)

- Several providers, each with its own button on the login page.
- Authorization Code flow with PKCE `S256`, `response_mode=query`, `state` and `nonce`.
- OpenID Connect Discovery; JWKS with key rotation; UserInfo when the OP exposes it.
- ID token signature always verified; asymmetric algorithms from a per-provider allowlist.
- RFC 9207 `iss` authorization response parameter.
- Client authentication `client_secret_basic` or `client_secret_post`, chosen from the OP metadata.
- Account link on (`iss`, `sub`); first link of an existing account by username (on by
  default for new providers) or by verified e-mail (off by default), never ambiguous, privileged
  accounts protected; transitional username link for providers migrated from earlier versions.
- Just-in-time provisioning (can be disabled per provider); attribute mapping; profiles,
  entities and groups through the native GLPI authorization rules (`RuleRight`), as today.
- GLPI second factor (TOTP) policy for SSO logins (see ADR 006).
- Optional automatic redirection to one provider; local login reachable with `noAUTO=1`.
- Logout: local GLPI logout always; optional RP-Initiated Logout; optional Back-Channel Logout.
- GLPI 12 re-authentication through the OP (`prompt=login`, `max_age=0`).
- Administration screen with a discovery test and the URLs to register at the OP.
- Upgrade path from the current plugin (table and settings kept, users migrated to links).

## 4. Out of scope (version 1)

Implicit and hybrid flows, password grant, `form_post`, front-channel logout, session
management iframe, PAR, JAR, DPoP, encrypted ID tokens (JWE), `private_key_jwt` and mTLS client
authentication, symmetric ID token signatures (`HS*`), refresh tokens and offline access,
dynamic client registration, SCIM or background user synchronisation, OIDC login for the GLPI
APIs, hiding the local login form, more than one auto-redirect provider.

## 5. Journeys

### J1. Sign in with a provider button

1. The login page shows "Sign in with {provider}" for each active provider, inside the core
   login form (`display_login` hook: links only, no nested form). The `redirect` parameter is kept.
2. `GET /plugins/oidcsso/login/{id}`: the plugin creates `state`, `nonce` and a PKCE verifier,
   stores them in the PHP session (single use, 10 minutes) and redirects to the OP.
3. The OP redirects to the registered redirect URI. The plugin answers with a minimal page that
   immediately continues to `/plugins/oidcsso/callback/continue` with the same query string
   (same-site navigation, so the session cookie is sent even with `SameSite=Strict`; ADR 010).
4. The plugin checks `state`, then `iss`, exchanges the code, validates the ID token, reads
   UserInfo, resolves the GLPI account (J3), applies the second factor policy (J4), opens the
   GLPI session with a new session id, and redirects to the internal target or the home page.

### J2. Automatic redirection

When one provider is marked "automatic" and the request is the login page without `noAUTO`
and without an error, the user goes straight to J1 step 2. After a logout GLPI adds
`noAUTO=1` for externally authenticated sessions, so no loop occurs. The callback error
page never auto-redirects.

### J3. Account resolution

1. Linked identity: the linked user is used.
2. Otherwise, if enabled: first link by verified e-mail (`email_verified === true`), or by
   username (enabled by default for new providers, ADR 004 addendum). Exactly one candidate, not
   linked to another identity of the same issuer, not privileged unless explicitly allowed.
   Ambiguity or conflict refuses the login. The username serves only for this first link; the
   link (`iss`, `sub`) is fixed afterwards.
3. Otherwise, if provisioning is enabled and no GLPI user has that username: create the user,
   then apply the authorization rules (or the GLPI default profile, as today). The rules
   receive the e-mail only when it comes from the standard `email` claim with
   `email_verified === true` (ADR 015, U1).
4. Otherwise: refusal with a generic message.
5. Refused in all cases: deleted, inactive, outside validity dates, denied by a rule, no profile.

### J4. Second factor

Per provider policy, default "GLPI TOTP when the account has it" (ADR 006): after J3 and before
the session is opened, a TOTP prompt (plugin page, core `TOTPManager`) is shown to users with
GLPI 2FA enabled. Users for whom 2FA is mandatory but not configured are refused with an
explanation. Policy "trust the provider" skips GLPI TOTP and is logged.

### J5. Failure

Any failure ends on a plugin error page with a generic message, a short reference code, a link
to retry and a link to the local login (`/index.php?noAUTO=1`). Details go to the plugin log
file without secrets; a GLPI event is recorded. Cases: OP error response, unknown, expired or
replayed `state`, issuer mismatch, token endpoint failure, invalid ID token, UserInfo `sub`
mismatch, OP unreachable, account refused (J3/J4).

### J6. Logout

1. The user clicks the core logout link (`/front/logout.php?noAUTO=1`).
2. Always: GLPI session destroyed, remember-me token removed (core `Session::cleanOnLogout`),
   plugin session record closed.
3. If the provider has RP-Initiated Logout enabled and the OP exposes `end_session_endpoint`:
   redirect to it with `id_token_hint`, `client_id` and `post_logout_redirect_uri`; the OP
   sends the user back to the plugin "signed out" page (ADR 009). Otherwise: core login page.

Known limitation (version 1, ADR 015 U2): impersonation, its start and its end recreate the GLPI
session without the plugin data. In that browser the RP-Initiated Logout (J6 step 3), the
back-channel logout (J7) and the OIDC re-authentication (J8) no longer apply; the local logout
does. Documented in the README.

### J7. Back-channel logout

`POST /plugins/oidcsso/backchannel-logout/{id}` with a `logout_token`. The token is validated
(Back-Channel Logout 1.0 §2.6), the matching OIDC sessions (by `sid`, else by `sub`) are
revoked, the next request of those browsers is logged out. Response 200, or 400 on any error,
`Cache-Control: no-store`.

### J8. Re-authentication (GLPI 12 only)

When GLPI 12 asks for re-authentication in an OIDC session, the plugin strategy sends the user
to the same provider with `prompt=login` and `max_age=0`. Success requires the same `sub` and a
fresh `auth_time`. Users with GLPI TOTP keep the core TOTP prompt (higher priority). GLPI 11 has
no re-authentication: nothing to do.

### J9. Local fallback

`/index.php?noAUTO=1` always shows the core login form, whatever the plugin state, so an
administrator with a local password can sign in when the OP is down or misconfigured. The plugin
never disables local authentication.

### J10. Administration

Users with the `config` right manage providers (Setup menu). The form shows the redirect URI,
the post-logout URI and the back-channel URI to register at the OP. The client secret is
write-only ("leave empty to keep"). "Test discovery" fetches the OP metadata and reports issuer,
endpoints, supported algorithms and RFC 9207 support. On GLPI 12 the screen requires
re-authentication like core authentication settings.

### J11. Upgrade

Existing providers, mappings and rule claims are kept. Users created or matched by the former
username-based logic are linked to their identity at their next login through the transitional
username link (ADR 004). The signature-verification switch disappears: signatures are always verified.

## 6. Provider settings (defaults for new / migrated providers)

| Setting | New | Migrated | Notes |
|---|---|---|---|
| Name, issuer, client id, secret, scopes | required | kept | Issuer stored exactly as entered (trailing slash kept). |
| Active | yes | kept | |
| Allowed signing algorithms | `RS256` | `RS256` | Asymmetric only. |
| Clock skew (s) | 60 | 60 | 0 to 300. |
| Attribute mapping (`map_*`) | standard claims | kept | Username mapping required. |
| Rule claims | empty | kept | Criteria of the authorization rules. |
| Sync attributes / profiles / groups at login | off | kept | |
| Provisioning | on | on | ADR 005. |
| First link by verified e-mail | off | off | ADR 004. |
| First link by username | **on** | off | ADR 004 addendum (2026-11-30). Unsafe if users can choose their username at the OP: the form warns. |
| Transitional username link | off | on | ADR 004. |
| Allow linking privileged accounts | off | off | ADR 004. |
| Second factor policy | `glpi_totp` | `glpi_totp` | ADR 006. |
| Automatic redirection | off | off | At most one provider. |
| RP-Initiated Logout | off | kept | |
| Back-Channel Logout | off | off | |
| Re-authentication (GLPI 12) | on | on | |

## 7. Security requirements (summary)

Normative details are in [ADR 012](decisions/012-token-validation-policy.md) and
[architecture.md](architecture.md).

- `state`, `nonce`, PKCE verifier from `random_bytes`, bound to the browser session and the
  provider, single use even on failure, 10 minutes lifetime.
- Redirect URI built from `url_base`, never from the `Host` header.
- HTTPS required for the issuer and every endpoint, unless the server constant
  `PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP` is set to `true` (development only).
- No secret, code, token or verifier in logs, URLs built by the plugin (except `id_token_hint`
  sent to the OP), error messages or item history.
- Post-login redirection only to GLPI-internal targets (`Toolbox::computeRedirect`).
- Claims are untrusted input: type, length and value checks before use.

## 8. Logging

- GLPI events (`Glpi\Event::log`, service `login`): success with user, provider and IP; failure
  with provider, reason code and IP.
- Plugin log file `files/_log/oidcsso.log` (`Toolbox::logInFile`): technical cause, no secrets.

## 9. Decisions

Status of each item on 2026-11-30. "User" means explicitly accepted by the user. "Default"
means the recommendation was presented to the user as applied unless objected to, and was not
contested.

| Item | Value | Status | ADR |
|---|---|---|---|
| Account link and migration policy | (`iss`,`sub`); transitional username link for migrated providers, limited as in ADR 004 | user | 004 |
| Provisioning default for new providers | on | user | 005 |
| Second factor policy | GLPI TOTP when enabled on the account | user | 006 |
| JOSE library | `firebase/php-jwt` shipped by GLPI, no bundled copy | user | 001 |
| Several providers | yes | default | 003 |
| Re-authentication strategy priority | 60 (below core TOTP) | default | 007 |
| Automatic redirection | off by default, one provider at most, `noAUTO=1` bypass | default | 008 |
| Remember me for SSO | never set; existing cookie cleared at SSO login | default | 009 |
| Logout mechanism and post-logout URI | in-request override of the core SSO logout URL; new "signed out" page, to be registered at the OP | default | 009 |
| Redirect URI | keep `/plugins/oidcsso/front/callback.php` | default | 011 |
| Symmetric algorithms | not supported in version 1 (signature mandatory, no `HS*`) | default | 012 |
| Minimum GLPI version | keep 11.0.0 with feature detection | default | 013 |
| First link by username for new providers | on; `link_privileged` and `link_by_email` off; migrated providers unchanged | user (2026-11-30) | 004 |
| E-mail given to the authorization rules | only standard `email` claim with `email_verified === true` | user (2026-11-30) | 015 (U1) |
| OIDC data lost on impersonation | accepted limitation in version 1, documented in the README | user (2026-11-30) | 015 (U2) |
| Copyright holder and licence | Olivier LIN-SI-CHENG, `GPL-3.0-or-later` | user | |
