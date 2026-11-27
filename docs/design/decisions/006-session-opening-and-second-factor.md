# 006. Opening the GLPI session and the GLPI second factor

Status: accepted (user decision, 2026-11-27).

## Context

- `Auth::login()` validates a password or a core alternate system (CAS, x509, SSO variable, API,
  cookie); there is no hook for a plugin-provided identity. It also triggers the core MFA redirect,
  the remember-me cookie, event logging and the user time zone (11.0.13 `src/Auth.php:1127-1240`).
- Calling `Session::init()` directly skips MFA (`/MFA/Prompt`, `/MFA/Setup`).
- Handing over to the core MFA pages means writing the private `$_SESSION['mfa_pre_auth']`
  structure and going through `/front/login.php`, which re-runs `Session::init()` and wipes the
  plugin session data; fragile and undocumented.
- `TOTPManager` exposes `is2FAEnabled`, `get2FAEnforcement`, `verifyCodeForUser`,
  `verifyBackupCodeForUser`, identical in 11.0.13 and 12.0.2; `checkMFARateLimit` only since 11.0.9.

## Decision

Session opening (`Identity\LoginService`, through `Compat`):

1. Refuse deleted, inactive, out-of-validity users before and verify `Session::getLoginUserID()`
   after `Session::init()`.
2. Clear any remember-me cookie (ADR 009), build `Auth` with `user`, `auth_succeded = true`,
   `extauth = 1`, `user_present = true`, and `setAuthType(Auth::EXTERNAL)` on 12.
3. `Session::init()` (new session id, core session record on 12), then write `plugin_oidcsso`
   session data, register the plugin session row, update `last_login`, `setTimezoneForUser`,
   log the GLPI event, redirect with `Auth::redirectIfAuthenticated($returnTo)`.

Second factor, per provider `mfa_policy` (recommended default `glpi_totp`):

- `glpi_totp`: users with GLPI 2FA enabled get a plugin TOTP page (TOTP or backup code, core
  rate limit when available) before step 3. Users with mandatory 2FA not configured: refused
  (`mfa_setup_required`) with a message; during the core grace period they are let in and shown
  the core warning.
- `trust_provider`: no GLPI TOTP; the OP is responsible for MFA. Logged in the GLPI event.

Rejected: no MFA at all without a setting (silent bypass); core MFA hand-over (private API).
Option for version 2: require `acr`/`amr` values from the OP.

## Consequences

- No implicit bypass: the bypass exists only as an explicit, logged provider setting.
- SSO-only users with mandatory GLPI 2FA must set it up from their preferences after a login
  with `trust_provider`, or the administrator exempts them; documented.
