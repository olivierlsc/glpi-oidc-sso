# Work plan

Each lot ends with the plugin installable on GLPI 11 (`bin/console plugin:install` and
`plugin:activate`) and `make test` green. A lot is merged only when its tests pass; a lot that
removes code lands together with the removal of the matching tests.

## Lot 0. Decisions (user)

Done on 2026-11-27 (see spec §9).

- Accepted by the user: ADR 001 (JOSE library), 004 (account linking and migration),
  005 (just-in-time provisioning, on by default), 006 (second factor). Copyright holder:
  Olivier LIN-SI-CHENG, licence `GPL-3.0-or-later`.
- Accepted by the user on 2026-11-30: ADR 004 addendum (first link by username on by default
  for new providers), ADR 015 U1 (option A) and U2 (see lot 5c).
- Accepted by default (presented as applied unless objected to, not contested): ADR 003, 007,
  008, 009, 011, 012 (symmetric algorithms), 013 (minimum version 11.0.0).

## Lot 1. Contracts as code (no behaviour change)

| Area | Work |
|---|---|
| protocol | `src/Oidc/`: value objects, `Port\*` interfaces, `Jose\JwtVerifier` interface, exceptions, `OidcClient` signatures throwing `LogicException('not implemented')`. |
| identity | `src/Identity/`: enums, value objects, exceptions, service signatures. |
| tests | Unit tests for `toArray()`/`fromArray()` round trips and exception reason codes. |

Gate: `php -l` on PHP 8.2, existing 41 tests green on 11.0.12.

## Lot 1b. Contract amendments (ADR 014)

| Area | Change |
|---|---|
| protocol | `Jose\JwtVerifier::verify()`: signature `(string $jwt, array $jwks, array $allowedAlgorithms, int $clockSkew, int $now, ?string $expectedTyp = null)`, `@throws ConfigurationException`; `supportedAlgorithms()` doc: `[]` when the library is unusable. `ConfigurationException`: add `DISCOVERY_HTTP_ERROR`, `DISCOVERY_INVALID_JSON`, `DISCOVERY_INVALID_METADATA`, `JWKS_HTTP_ERROR`, `JWKS_INVALID`, `ALG_UNSUPPORTED`, `JOSE_UNAVAILABLE`. `TransportException`: add `CONNECT_FAILED`; docblock of `HTTP_REDIRECT` as architecture §4.2. `TokenEndpointException`: add `TOKEN_TYPE_INVALID`; document `token_http_invalid`. `InvalidTokenException`: add `MALFORMED`. `UserinfoException`: add `USERINFO_HTTP_ERROR`. `InvalidLogoutTokenException`: add `JTI_MISSING`. New `Exception\AuthorizationResponseException` (`CODE_MISSING`). `OidcClient::completeAuthorization()` `@throws` adds it. `Port\HttpClient` docblocks as architecture §4.2. `ProviderConfig` docblock unchanged (already `supportedAlgorithms()`). `InvalidTokenException`, `UnknownKeyIdException`, `ProviderErrorException`: no change. |
| identity | Move `AccountRefusedException` and `MfaFailedException` to `Identity\Exception\`. Add `AccountRefusedException::REASON_SESSION_FAILED` and `MfaFailedException::REASON_NO_PENDING_LOGIN` (in `REASONS`). Rename `RuleCriteria` to `OidcRuleCriteria` (file and class; drop the homonym warning). `ProviderPolicy`: add last parameter `bool $backchannelLogout`. New `PendingLogin`, `Port\PolicyResolver`, `Port\SecondFactor` (architecture §5.1, §5.2). Constructors of `AccountResolver`, `SessionRegistry`, `LoginService`, `LogoutService`, `ReAuthService` as §5.3. Docblocks: `LoginOutcome` (§5.1), `LoginService` (§5.5), `handleBackchannel()` precondition. |
| core | Lot 2: `GlpiCompat` without `checkMfaRateLimit()` / `clearMfaFailures()`; `Compat\CoreSecondFactor`; HTTP adapters as §6. Lot 3: `ProviderRepository` implements `PolicyResolver`, `Provider::toPolicy()` fills `backchannelLogout`; `SessionFlowStore::take()` as §7; `Storage\FileLogger`; `src/Services.php`. Lot 6: `hook.php` and `Provider` call `Identity\OidcRuleCriteria`; `BackchannelLogoutController` order of §9; exception mapping of §9. |
| protocol (lot 5a) | `completeAuthorization()` removes `nonce` from the ID token claims after the check and ignores a UserInfo `nonce`; `VerifiedIdentity` docblock of `$claims` as architecture §4.1. No change for `OidcException::UNSPECIFIED`. |
| core (lot 6) | `Bootstrap::onInit()` calls `registerReAuthStrategy()` only once it is implemented; controllers follow the `redirectAfterLogin()` rule of architecture §6 (no `redirect` forwarded). |
| core (lot 3 follow-up) | `SessionFlowStore::take()` returns expired flows (no expiry filter; pruning stays in `save()`). `Provider::prepareInputForAdd()` forces `legacy_username_link = 0`; `prepareInputForUpdate()` ignores 0 -> 1 (with a message); the form shows the field only while it is 1. `Services::jwtVerifier()` passes the logger. Docblock of `ProviderRepository` (one port only) already correct. |
| protocol (lot 5a) | `OidcClient::completeAuthorization()`: after `take()`, `expiresAt <= now` -> `InvalidStateException::STATE_EXPIRED`. `FirebaseJwtVerifier::__construct(?LoggerInterface $logger = null)`, lazy library checks. `Port\FlowStore::take()` docblock as architecture §4.2. |
| tests | Test stacks define `PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP` for an `http://` Keycloak; tests: expired flow gives `state_expired`; `legacy_username_link` cannot be set to 1 by `add()` nor `update()`. |
| tests | Tests for every reason constant (closed lists §4.5, §5.4); `PendingLogin` round trip and malformed input; `JwtVerifier` with an explicit `$now` (expired token refused when `$now` is current); every reason constant matches `^[a-z0-9_]{1,64}$`; `print_r()` of an `AuthenticationResult` contains no `nonce` (lot 5a). |

## Lot 2. Hygiene and compatibility layer

| Area | Work |
|---|---|
| core | English comments and headers (SPDX `GPL-3.0-or-later`, copyright Olivier LIN-SI-CHENG); real plugin name and licence in `plugin_version_oidcsso()`; `plugin_oidcsso_boot()`; hooks only when the plugin is active; `secured_fields`; prerequisites (PHP 8.2, `firebase/php-jwt ^6.10 \|\| ^7.0`); remove `include inc/includes.php` from `front/*.php`; `src/Compat/` (interface, factory, 11 and 12 implementations, HTTP adapters); current `src/Oidc.php` switches to `Compat::httpClient()`; `plugin/composer.json` (dev tools only). `max` stays `11.9.99`. |
| UI | English comments in `templates/`; no string change. |
| release | English comments in `Makefile`, `scripts/`, `.github/`; `.gitignore` additions if needed. |
| tests | Compat tests (feature detection, HTTP limits with a local test server or mocked transport). |

Gate: install, activate, existing tests green on 11.0.12; `php -l` of the whole plugin on PHP 8.2.

## Lot 3. Schema, storage, provider model

| Area | Work |
|---|---|
| core | `src/Install/Schema.php` with `Migration`: new provider columns and flags for existing rows, tables `identities`, `sessions`, `logout_tokens`, idempotent; uninstall (tables dropped, plugin rules deactivated). `Provider`: validation of the new fields, issuer stored as entered, `toConfig()`, `toPolicy()`, `itemTypeRequiresReauthentication()`. `src/Storage/`: `SessionFlowStore`, `DbReplayStore`, `ProviderRepository`, clock. `verify_signature` still read by the old code: not dropped yet. |
| tests | Install on empty DB, upgrade from a dump of the current schema (with `user_claim` and legacy columns), re-run of the upgrade, uninstall; storage tests. |

## Lot 4. Test environment and CI matrix (can run in parallel with lot 3)

| Area | Work |
|---|---|
| tests | `docker-compose.yml`: GLPI 11 and GLPI 12 services (or profile), Keycloak with an imported realm (dummy secrets, ports on `127.0.0.1`), `session.cookie_samesite` switchable `Lax`/`Strict`. Location of the realm file to be assigned (see report). |
| release | CI matrix 11.x (PHP 8.2 and 8.3) and 12.x (PHP 8.3+), pinned actions, minimal permissions. On 12, only the new suites run until lot 6. |

## Lot 5. Implementation (parallel, contracts frozen)

| Area | Work |
|---|---|
| 5a protocol | `OidcClient`, discovery and JWKS caches, `FirebaseJwtVerifier`, authorization request, response and token validation (ADR 012), UserInfo, end-session URL, logout token. |
| 5b identity | `AccountResolver` (ADR 004/005, rules moved from `Rights`), `LoginService` and MFA gate (ADR 006), `SessionRegistry`, `LogoutService` (ADR 009), `ReAuthService` (ADR 007), `RuleCriteria`. |
| 5c UI | Templates of architecture §12, provider form fields, `public/` files, source strings, `fr_FR.po`, `make locales`. |
| tests | Unit tests for 5a with generated keys, mocked HTTP and clock; integration tests for 5b (`DbTestCase`-style, transactions). Mandatory negative cases: `state` missing, wrong or replayed; `iss` mismatch and missing when advertised; `nonce` wrong; `iss`, `aud`, `azp` wrong; expired or future token; `iat` before flow start; `alg=none`; HS256 signed with the public key; altered signature; unknown `kid` (one refresh only); UserInfo `sub` different; `email_verified` absent or false; ambiguous e-mail or username; privileged account; already linked account; username taken; deleted, inactive, out-of-validity user; rule denial; TOTP wrong and rate limited; logout token without `events`, with `nonce`, replayed `jti`; OP down, invalid JSON, oversized body. |

The new code is not wired yet: the old flow keeps the existing tests green.

## Lot 5b. Amendments after the lot 5 reports (ADR 015)

Before the lot 5 tests (contracts the tests depend on):

| Area | Change |
|---|---|
| protocol | `TokenEndpointException::NO_ACCESS_TOKEN` and its use instead of `token_invalid_json` for a missing `access_token`. Logout token `typ`: accept `JWT` besides `logout+jwt` (absent still accepted). Docblocks: `buildEndSessionUrl()` `@throws ConfigurationException|TransportException`; `startAuthorization()` `@throws \InvalidArgumentException` (already there). |
| identity | `SessionRegistry::revokeMatching()` key `session_ref_hash` (and its use in `LogoutService`); `updateSessionId()` kept as is. `LoginService` constructor gains `Port\PolicyResolver $policies` after `$secondFactor`; `completeMfa()` uses it instead of the direct providers query. `ReAuthService::start()` docblock (`\LogicException`) kept. U1 (option A): done in `AccountResolver::ruleEmail()`. |
| core | `Services`: pass `ProviderPolicyRepository` to `LoginService`. |
| tests | Cases: no `access_token` -> `no_access_token`; logout token `typ` `JWT` accepted, `at+jwt` refused; `crit` -> `malformed`; ambiguous keys -> `kid` after one refresh; several audiences with `azp === client_id` accepted, without `azp` refused; replica -> `session_failed`; unknown session reference -> revoked; orphan link; invalid rule claim -> `invalid_claim`; only `ruleClaims` reach the rules. |

Lot 6 (with the switch):

| Area | Change |
|---|---|
| core | `GlpiCompat::checkReAuthentication(string $itemtype)` (12: `checkReAuthenticationOrRedirect()`, 11: no-op), called first in `front/provider.php`, `front/provider.form.php` and `ProviderTestController` (may be done earlier: the GLPI 12 job is not blocking yet). `ProviderTestController`: 200 + `discovery_result.html.twig` fragment with the §12 variables. `Provider::showForm()`: add `backchannel_logout_uri`, `supported_algorithms`, `selected_algorithms`, `unlinked_users_count`, `discovery_test_url`, `csrf_token`; `post_logout_redirect_uri` switches to `getSignedOutUri()`. Recommended: `item_purge` hook on `User` removing its identities and sessions rows (the lazy orphan removal stays as a fallback). Controllers: `\InvalidArgumentException` and `\LogicException` are not caught (500). |
| UI | Nothing new beyond §12; the provider form reads `selected_algorithms`. |
| release (lot 9) | CHANGELOG: rule claims per provider (ADR 015, 12), SSO refused on a read-only replica, impersonation limitation (U2), e-mail given to the rules only when verified from the standard `email` claim (U1), first link by username on by default for new providers (ADR 004 addendum). |

## Lot 5c. User decisions of 2026-11-30 (ADR 004 addendum, ADR 015 U1 and U2)

Done in the code: `link_by_username` default 1 for new providers, 0 kept for existing rows
(`Install\Schema`), form default and warning (`provider.html.twig`), `ruleEmail()` (U1).

| Area | Remaining work |
|---|---|
| tests | `SchemaLifecycleTest` fresh install: expected default of `link_by_username` becomes `1` (currently asserts `'0'`, `plugin/tests/Lifecycle/SchemaLifecycleTest.php:192`); upgrade test keeps 0 for existing rows (already asserted, `:268`) and checks the column default is 1 afterwards, including after an interrupted upgrade (column present with default 0). Provider added through `add()` without the field gets 1. Resolver: first login with an existing non-privileged user of the same name and default settings links it (`LinkMethod::Username`), privileged one refused (`privileged_link_refused`), second login with a changed username claim keeps the same user. U1: rules get the e-mail with `email` + `email_verified: true`; nothing with `email_verified` absent, `false` or `"true"`; nothing when the e-mail is mapped to another claim even with `email_verified: true`; the stored contact e-mail is kept when `email_verified` is absent and dropped when `false`. U2: one integration test documenting that `$_SESSION['plugin_oidcsso']` is absent after `Session::startImpersonating()` and that `ReAuthService::isAvailable()` is then false (GLPI 12). |
| release (lot 9) | README: (1) "First link by username" is on by default for new providers; the username is used once, then the (`iss`, `sub`) link is fixed; privileged accounts are not linked unless "Allow linking privileged accounts"; turn it off when users can choose or change their username at the OP (account takeover); existing providers keep it off. (2) Authorization rules: the e-mail criterion receives only a verified address from the standard `email` claim; use a rule claim (`oidc_claim_email`) otherwise. (3) Known limitation: after impersonation (start or end) the session has no OIDC data: no RP-Initiated Logout, no back-channel logout, no OIDC re-authentication on GLPI 12; local logout works. |

No pending user decision for ADR 015.

## Lot 6. Switch to the new flow

| Area | Work |
|---|---|
| core | `src/Controller/*` and routes (architecture §9), stateless paths, `Bootstrap::onInit()`, `Compat\OidcReAuthStrategy`, hook wiring, `display_login` through the template; delete `front/login.php`, `front/callback.php`, `src/Oidc.php`, `src/Rights.php`, identity and logout code in `Provider`; drop `verify_signature` and legacy columns; `max` raised to the tested 12.x minor. |
| tests | Same change set: delete or port `ValidateIdTokenTest`, `MappingTest`, `FindOrCreateUserTest`; adapt `GlpiRulesTest` to the moved classes; controller tests (anonymous access to admin routes refused, open redirect refused (including a `redirect` parameter added to `/callback/continue`), stateless routes start no session). |
| release | 12 job becomes blocking. |

Gate: full suite green on 11 and 12.

## Lot 7. End-to-end

Browser tests, on GLPI 11 and 12, with `Lax` and `Strict`: login, first login with
provisioning, linking, inactive account, TOTP, auto-redirect and `noAUTO`, local fallback with the
OP stopped, RP logout, back-channel logout (immediate on 12, next request on 11), re-authentication
on 12, install / upgrade / uninstall.

## Lot 8. Security review

A security review reads the code; each finding is fixed in its area; new review until no
open finding of high or critical severity.

## Lot 9. Release

| Area | Work |
|---|---|
| release | `README.md` (English: requirements, install, OP registration URLs, fallback, troubleshooting, upgrade notes from ADR 004/009/012), `plugin/README.md`, `SECURITY.md`, `CHANGELOG.md`, `oidcsso.xml`, `make package` content check (no tests, no development configuration, `.mo` compiled). |
| UI | Final `make locales`. |
| design | Statuses of the ADRs, facts table refreshed on the released GLPI tags. |

## Lot 10. Withdrawal of the GLPI 12 re-authentication (ADR 016)

| Area | Work |
|---|---|
| core | Remove `Compat\OidcReAuthStrategy`, `ReAuthController` (`/reauth/start`), the `Compat` re-authentication methods except `checkReAuthentication()`, the callback branch and the `Bootstrap::onInit()` registration. `reauth_enabled` added to the dropped provider columns. |
| protocol | Remove `FlowPurpose`, the `prompt`, `maxAge`, `usersId` and `expectedSubject` options and flow fields, the `auth_time` and `subject_changed` checks. Flows stored by an earlier version stay readable (unknown keys ignored). |
| identity | Remove `ReAuthService`, `ProviderPolicy::$reauthEnabled`, `SessionRegistry::updateSessionId()`. |
| UI | Remove the form setting and `reauth_prompt.html.twig`; `make locales` and obsolete entries pruned from the `.po` files. |
| tests | Remove the re-authentication tests; lifecycle test of the column drop; e2e scenario checking that GLPI 12 shows its own confirmation. |
| release | README and `oidcsso.xml` without the feature. |

## Status (2026-12-01)

| Lot | State |
| --- | --- |
| 0 to 6 | Done: decisions recorded, contracts, compatibility layer, schema, test stacks, implementation, switch to the new flow (GLPI 11 and 12 suites green). |
| 7 | Done: browser scenarios of [docker/e2e/browser.mjs](../../docker/e2e/browser.mjs) green on GLPI 11.0.13 and 12.0.2, SameSite Strict and Lax. |
| 8 | Done: security review without critical or high finding; M1 (exact username) and M2 (recorded legacy accounts) fixed (ADR 004 addendum); F1 and F3 documented in the README; F2 and F4 accepted. |
| 9 | Done: README, SECURITY.md, CHANGELOG header, plugin README, `oidcsso.xml`, package content checked. Not done: first tag and release, CI never run on GitHub, review of the non-French translations by native speakers. |
| 10 | Done in code, tests and documents. The v1.0.0 tag and release were deleted before this change; a new v1.0.0 is to be tagged afterwards. |
