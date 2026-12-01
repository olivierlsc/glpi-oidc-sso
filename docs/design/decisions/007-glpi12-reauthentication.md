# 007. GLPI 12 re-authentication for accounts without a password

Status: superseded by [ADR 016](016-withdraw-glpi12-reauthentication.md) (2026-12-01). Previously accepted by default (2026-11-27): the recommendation was presented to the user as applied unless objected to, and was not contested.

## Context

GLPI 12 asks for re-authentication before sensitive actions (`ReAuthManager`, 15 minutes). The
highest-priority available strategy wins: TOTP 100, password, LDAP, mail, CAS 50, fallback 0. The
password strategy needs `glpiauthtype === Auth::DB_GLPI` and a password; for an OIDC session the
only available strategy would be the fallback, a simple confirmation (12.0.2
`src/Glpi/Security/ReAuth/*.php`). Plugins can add one with `registerStrategy()`. The core CAS
strategy is the model: out of band, `verify()` returns false, a start route and a callback.

## Decision

- `Compat\OidcReAuthStrategy`, registered in `plugin_init` on 12 only:
  `isAvailable()` when the session has `plugin_oidcsso` data, the provider is active with
  `reauth_enabled`, and the user is linked to that identity.
- Start (`/reauth/start`, AUTHENTICATED, only if this strategy is selected): authorization request
  to the same provider with `prompt=login`, `max_age=0`, flow purpose `reauth`, current user id
  and linked `sub`.
- Completion (on `/callback/continue`): same user in session, `sub` equal to the linked one,
  `auth_time` present and not older than the flow start minus the clock skew (OIDC Core §2,
  §3.1.2.1: `max_age=0` is equivalent to `prompt=login`, `auth_time` required with `max_age`),
  then `ReAuthManager::authenticate()` and the core replay page. Failure: `/ReAuth/Prompt?failed=1`.
- Recommended priority 60: above the confirmation fallback, below core TOTP so that users with
  GLPI 2FA keep the in-place TOTP prompt (consistent with ADR 006).

## Consequences

- OIDC users get a real re-authentication instead of a confirmation.
- An OP that ignores `prompt=login` and returns an old `auth_time` makes re-authentication fail
  (visible in the log); the administrator can disable `reauth_enabled`, which falls back to the
  core confirmation.
- Nothing on GLPI 11.
