# 009. Remember me and logout

Status: accepted by default (2026-11-27): the recommendation was presented to the user as applied unless objected to, and was not contested.

## Context

- Remember-me is set by `Auth::login()` only; `Auth::setRememberMeCookie()` is public in 11 and
  private in 12. On 12 `Session::init()` reuses the login session UID found in an existing
  remember-me cookie (12.0.2 `src/Session.php:163-168`).
- Core logout is `/front/logout.php`; it calls `Session::cleanOnLogout()` (session, remember-me
  token and cookie, tracked session on 12). There is no logout hook. When `ssovariables_id > 0` and
  `ssologout_url` is set, it calls `cleanOnLogout()` then redirects to that URL; same code in
  11.0.0, 11.0.13 and 12.0.2 (`front/logout.php:44-49`).
- `plugin_init` runs on that request after the session start and before the script.
- RP-Initiated Logout 1.0 §2-3: `id_token_hint` recommended, `post_logout_redirect_uri` must be
  registered and match exactly. Back-Channel Logout 1.0 §2.6-2.8.
- GLPI 11 cannot destroy another browser's session; GLPI 12 can (`SessionTracker::revokeSession`).

## Decision

Remember me (recommended): never set for SSO logins; any remember-me cookie present at SSO login
is cleared first. The OP session plays that role.

Logout (recommended):

1. Always local: core logout, plugin session row closed.
2. RP-Initiated Logout when `logout_enabled` and the OP has `end_session_endpoint`: in
   `plugin_init` on `/front/logout.php`, `LogoutService` builds the end-session URL and
   `Compat::overrideCoreLogoutRedirect()` sets `$CFG_GLPI['ssovariables_id']` and
   `$CFG_GLPI['ssologout_url']` in memory for this request only; the core script then cleans the
   session and redirects. Nothing is persisted. Any error: plain local logout.
3. Post-logout URI: new page `/plugins/oidcsso/logout/complete` ("you are signed out", link to sign
   in, no auto-redirect). Alternative: keep the current `<url_base>/index.php` (no re-registration
   at the OP, but with auto-redirect the user lands on the OP login page at once).
4. Back-channel logout when `backchannel_logout_enabled`: validated logout token, matching plugin
   session rows marked revoked (by `sid`, else by `sub` of that issuer); on 12 the core session is
   revoked at once; on both versions `plugin_init` logs out a revoked session at its next request.

Rejected: `header()` plus `exit` in `plugin_init` (current code): forbidden by the project rules
and skips the remember-me cleanup.

## Consequences

- The logout override relies on core internals; Compat owns it and each GLPI version of the CI
  matrix runs a logout test.
- Back-channel logout on 11 takes effect at the next request of the browser, not immediately.
