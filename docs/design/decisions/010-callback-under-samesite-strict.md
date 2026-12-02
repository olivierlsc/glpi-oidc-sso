# 010. Callback transport with SameSite session cookies

Status: accepted.

## Context

- GLPI accepts `session.cookie_samesite` `Lax`, `Strict` or empty
  (`src/Glpi/System/Requirement/SessionsSecurityConfiguration.php:84`). With `Strict`, the OP
  redirect to the callback is a cross-site navigation: the session cookie is not sent.
- A stateful callback route would then start a new PHP session and send a new session cookie,
  replacing the browser's one: the flow kept in the original session is lost.
- The current plugin works around it with a server cache entry, a separate `Lax` binding cookie
  and a meta-refresh page after `Session::init()`.
- `response_mode=form_post` would be a cross-site POST: blocked by CSRF checks and `SameSite`.

## Decision

- Flows (`state` hash, `nonce`, PKCE verifier, purpose, return target) are kept in the PHP session
  (`Storage\SessionFlowStore`), at most 5, 10 minutes, deleted when taken.
- The redirect URI route is **stateless** (`registerPluginStatelessPath`): no session, no cookie.
  It returns a minimal page (`Cache-Control: no-store`, `Referrer-Policy: no-referrer`, no
  third-party resource, no inline script) whose meta refresh goes to `/callback/continue` with the
  allowed parameters only (`code`, `state`, `iss`, `error`, `error_description`). Never
  `redirect`: `Auth::redirectIfAuthenticated()` falls back to the request `redirect` parameter
  when given an empty target (architecture §6).
- `/callback/continue` is a same-site navigation: the session cookie is sent in `Lax` and `Strict`;
  all protocol and session work happens there.

## Consequences

- One extra browser hop; no extra table or cookie; the flow is bound to the browser session.
- The code transits twice in a URL of the GLPI origin (it is single-use and PKCE-bound).
- Assumption to verify by e2e tests on both GLPI versions and with `Strict` and `Lax`.

## Addendum (2026-12-02): transition page

At the user's request, the page looks like a GLPI transition screen (logo, spinner, "Signing in…")
and shows its "Continue" link only after 2 seconds, through a CSS animation: the meta refresh
usually replaces the page before. Its only resources are first-party static files, the plugin
stylesheet `public/css/callback.css` and the core GLPI logo. GLPI serves static files without
starting a session (`SessionManager::isResourceStateless()`, first check, 11.0.13 and 12.0.2), so
loading them does not set a cookie and the route stays stateless. Still no script, no inline
style, `Referrer-Policy: no-referrer`.
