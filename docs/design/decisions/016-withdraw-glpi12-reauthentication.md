# 016. Withdrawal of the GLPI 12 re-authentication strategy

Status: accepted (user decision, 2026-12-01). Supersedes [ADR 007](007-glpi12-reauthentication.md).

## Context

ADR 007 added a GLPI 12 re-authentication strategy (`Compat\OidcReAuthStrategy`, priority 60)
that sent the user back to the provider with `prompt=login` and `max_age=0`, controlled by the
provider setting `reauth_enabled` (on by default). The user decided to remove the feature
entirely before the first release, not only its setting.

Verified in GLPI 12.0.2 (`src/Glpi/Security/ReAuth/`):

- `FallbackReAuthStrategy`: always available (`isAvailable()` returns `true`), priority 0,
  `verify()` returns `true`: a confirmation without new authentication.
- `PasswordReAuthStrategy` (priority 50) requires `$_SESSION['glpiauthtype'] === Auth::DB_GLPI`:
  never available in an SSO session, whose type is `Auth::EXTERNAL` (`Glpi12Compat::createExternalAuth()`).
- `TOTPReAuthStrategy` (priority 100) applies when the account has the GLPI second factor.

## Options

- A. Keep the strategy, only remove the setting (always on).
- B. Remove the strategy and everything that only served it. **Chosen.**

## Decision

- No strategy is registered; `/reauth/start` and `reauth_prompt.html.twig` are removed.
- The protocol layer drops what only re-authentication used: `FlowPurpose`, the `prompt` and
  `max_age` request parameters, the `usersId` / `expectedSubject` flow fields, the `auth_time`
  freshness check and the `subject_changed` reason. `auth_time` is still read into
  `VerifiedIdentity` when present.
- `SessionRegistry::updateSessionId()` (new `sid` after a re-authentication) is removed.
- Column `reauth_enabled` is dropped by the upgrade (obsolete provider columns).
- Kept: `Compat::checkReAuthentication()` and `Provider::itemTypeRequiresReauthentication()`:
  GLPI 12 still asks for its own re-authentication before the provider screens, like the core
  authentication settings.

## Consequences

- On GLPI 12, a user signed in through the provider who has no GLPI second factor confirms
  sensitive actions with the core confirmation only: a stolen session is enough to perform them.
  Users with the GLPI second factor get the TOTP prompt.
- Nothing changes on GLPI 11.
- A flow started before the upgrade, with the former keys, is still read (unknown keys ignored).
- No released version carried the feature (the v1.0.0 release was deleted before this change);
  only builds of `main` did, hence the column drop in the upgrade.
