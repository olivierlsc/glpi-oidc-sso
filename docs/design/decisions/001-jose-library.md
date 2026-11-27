# 001. JOSE library: use the `firebase/php-jwt` shipped by GLPI

Status: accepted (user decision, 2026-11-27).

## Context

The plugin must verify JWS signatures (ID token, logout token) with keys from a JWKS, without
hand-written cryptography. GLPI loads its own `vendor/autoload.php`; a second copy of a package
loaded by the plugin would compete with it at autoload time (first loaded class wins).

Verified in `composer.lock`:

| Package | 11.0.0 | 11.0.12 / 11.0.13 | 12.0.2 | How GLPI gets it |
|---|---|---|---|---|
| `firebase/php-jwt` | 6.11.1 | 7.1.0 | 7.2.1 | transitive, `thenetworg/oauth2-azure` requires `~3.0 \|\| … \|\| ~7.0` |
| `lcobucci/jwt` | 5.5.0 | 5.5.0 | 5.6.0 | transitive, `league/oauth2-server` |
| `league/oauth2-client` | 2.8.1 | 2.9.1 | 2.9.1 | direct |
| `guzzlehttp/guzzle` | 7.10.0 | 7.15.x | 7.15.6 | direct in 11, transitive in 12 |

`firebase/php-jwt` 7.0.0 added key size validation (breaking for undersized keys); 7.1.0 added
PS256 (upstream CHANGELOG).

## Options

1. `firebase/php-jwt` from GLPI. Has `JWK::parseKeySet()` (RSA, EC, OKP), `Key` objects bound to
   one algorithm (prevents algorithm confusion), leeway, injectable timestamp.
2. A copy bundled under a prefixed namespace (php-scoper). No conflict, independent of GLPI, but
   a build step and security updates to follow.
3. `lcobucci/jwt` from GLPI. No JWK parsing: JWK to PEM conversion would have to be written.
4. `league/oauth2-client`: OAuth 2.0 only, no ID token validation; adds nothing over the HTTP port.

## Decision

Option 1, behind the `Oidc\Jose\JwtVerifier` interface (architecture §4.3):

- No runtime `require` in `plugin/composer.json`; no `vendor/` shipped for runtime.
- Supported constraint `^6.10 || ^7.0`, checked with `Composer\InstalledVersions` in
  `plugin_oidcsso_check_prerequisites()` and before each verification; login fails closed with
  an administrator-visible message when absent or out of range.
- PS256 offered only when the installed version supports it (capability check, not version).
- `JWT::$leeway` and `JWT::$timestamp` are global: set for the call, restored in `finally`.
- `league/oauth2-client` is not used.

## Consequences

- No autoload conflict, no bundled cryptography to maintain.
- Risk: GLPI may drop `thenetworg/oauth2-azure` and with it `firebase/php-jwt`. The prerequisite
  check makes this visible; the fallback is option 2 behind the same interface.
- CI must run the JOSE tests on every GLPI version of the matrix (6.x on 11.0.0 if kept as
  minimum, 7.x elsewhere).
