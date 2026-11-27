# 013. One code base for GLPI 11 and 12: compatibility layer and supported versions

Status: accepted for the layer; minimum version (11.0.0) accepted by default (2026-11-27): the recommendation was presented to the user as applied unless objected to, and was not contested.

## Context

Differences verified between 11.0.13 and 12.0.2 (architecture §13): HTTP client, CSRF
(`_glpi_csrf_token` vs `Sec-Fetch-Site`/`Origin`), re-authentication, `Session::init()` signature
and auth type source, `Auth::setAuthType()`, typed `Auth` properties, remember-me cookie API,
`isSlave()`/`isReplica()`, session tracking, `csrf_compliant` hook constant removed in 12,
`CommonGLPI::$rightname` untyped in 11 and typed `string` in 12 (11.0.13 `src/CommonGLPI.php:111`,
12.0.2 `:109`; handled by `Compat\ProviderBase`, a `class_alias` chosen by reflection).
Differences also exist inside 11.x: `TOTPManager::checkMFARateLimit()` missing before 11.0.9,
`Auth::getRememberMeCookieName()` missing up to 11.0.12 included (absent from the 11.0.12
container, present in 11.0.13 `src/Auth.php:1840`), `firebase/php-jwt` 6.x in 11.0.0.

## Decision

- `src/Compat/` is the only place aware of these differences (architecture §6). Selection by
  feature detection (`interface_exists`, `method_exists`, `class_exists`), so intermediate 11.x
  releases work without version tables.
- Classes that implement GLPI 12-only interfaces live in `src/Compat/` and are referenced only
  after `interface_exists()`; they are never autoloaded on 11.
- PHP 8.2 syntax only (no typed class constants, no `#[\Override]`), although GLPI 12 runs 8.3+.
- `requirements.glpi.max`: the last minor actually tested (for example `12.0.99` once the CI runs
  12.0.x).
- Minimum (recommended): keep `11.0.0` as stated in the project rules, with feature detection.
  Alternative: raise it to the oldest 11.0.x run in CI (today 11.0.12), which removes untested
  paths and older security behaviour (MFA rate limit, logout URL sanitising).

## Consequences

- Every Compat method has a test on each GLPI version of the CI matrix.
- Reading the code of a new GLPI release starts with `src/Compat/` and the facts table of
  architecture.md.
