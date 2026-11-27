# 014. Contract clarifications after lot 1

Status: accepted (architect, 2026-11-27). Technical clarifications inside already accepted
decisions; no user choice involved.

## Context

The lot 1 contracts (`plugin/src/Oidc/`, `plugin/src/Identity/`) raised questions from
oidc-protocol-dev and glpi-identity-dev. Facts read in the GLPI sources (11.0.13 and 12.0.2):

- `Session::init()` can fail after our own pre-checks in four ways: user not reloadable, user
  deleted, inactive or out of validity (race), no interface after the profile change, and on 12
  `SessionTracker::recordNewSession()` returning `false` (no client IP, or a read-only replica with
  no existing record). Only the last one destroys the session; after "no interface" the session
  keeps `glpiID` (11.0.13 `src/Session.php:229-231`; 12.0.2 `src/Session.php:256-267`,
  `src/Glpi/Security/SessionTracker.php:141-171`).
- `Auth::getErr()` exists in 11.0.13 (`src/Auth.php:732`), not in 12.0.2; `Auth::getErrors()`
  exists in both (11.0.13 `:745`, 12.0.2 `:747`).
- `Glpi\Security\TOTPManager` is `final` in both versions (`src/Glpi/Security/TOTPManager.php:62`):
  it cannot be mocked.
- The plugin DI container registers only `src/Controller/` (11.0.13
  `src/Glpi/DependencyInjection/PluginContainer.php:182-185`, 12.0.2 `:191-194`): services under
  `Oidc` and `Identity` are not autowired.
- GLPI 12 `Glpi\Toolbox\HttpClient::request()` throws on 3xx, 4xx and 5xx responses
  (12.0.2 `src/Glpi/Toolbox/HttpClient.php`, `request()`).
- Back-Channel Logout 1.0 §2.4: `jti` and `exp` are REQUIRED; §2.6: any failure gives 400.
- RFC 6749 §4.1.2.1: `error` uses `%x20-21 / %x23-5B / %x5D-7E`, wider than our sanitising
  pattern; §4.2.2 and §5.1: `token_type` is case insensitive.

## Decisions

1. **Exception namespaces.** Identity exceptions move to `GlpiPlugin\Oidcsso\Identity\Exception\`,
   like `Oidc\Exception\`. Cheap now (no consumer yet), uniform for controllers.
2. **Rule criteria class.** `Identity\RuleCriteria` is renamed `Identity\OidcRuleCriteria`: the
   class works with the core `\RuleCriteria` table, a homonym invites a wrong import.
3. **Non-final exception.** `Oidc\Exception\InvalidTokenException` is the only non-final concrete
   class (base of `UnknownKeyIdException`). `OidcClient` catches `UnknownKeyIdException` first,
   refreshes the JWKS once, and lets a second `UnknownKeyIdException` propagate unchanged
   (reason `kid`); callers catch `InvalidTokenException`.
4. **Clock in `JwtVerifier::verify()`.** `$now` becomes a required parameter placed before
   `$expectedTyp`. A default `0` would set the library clock to 1970 and accept every expired
   token; "0 means now" would bypass the injected clock.
5. **Frozen reason codes.** The list of architecture §4.5 and §5.4 is closed. A new code is a
   contract change made by the architect. One new class, `AuthorizationResponseException`
   (`code_missing`), because no existing class fits a response without `code`.
6. **Malformed serialised data.** `fromArray()` throws `\UnexpectedValueException`; it never
   reaches a controller: `SessionFlowStore::take()` treats it as an unknown flow, `LoginService`
   as no pending login.
7. **Session opening failure.** New refusal reason `session_failed` for any `Session::init()`
   failure that is not "no interface" (`no_profile`). On any failure `LoginService` calls
   `Session::destroy()` before throwing, so no partial session (with `glpiID`) survives.
8. **Pending login.** A value object `Identity\PendingLogin` (`toArray()`/`fromArray()`), stored
   under `$_SESSION['plugin_oidcsso_pending']`, at most 5 code attempts, 300 s lifetime. The
   5-attempt cap covers GLPI 11.0.0 to 11.0.8, where the core rate limiter is absent.
9. **Second factor port.** `Identity\Port\SecondFactor`, implemented by `Compat\CoreSecondFactor`
   (wraps `TOTPManager`, rate limit by feature detection). Replaces `GlpiCompat::checkMfaRateLimit()`
   and `clearMfaFailures()`.
10. **Provider policy lookup.** `Identity\Port\PolicyResolver`, implemented by
    `Storage\ProviderPolicyRepository`. Amended after lot 3: one class cannot implement both
    ports (same `get(int)`, different return types), so `Storage\ProviderRepository` keeps
    `Oidc\Port\ProviderResolver` only.
11. **Back-channel gate.** `ProviderPolicy` gains `bool $backchannelLogout`
    (`backchannel_logout_enabled`). `BackchannelLogoutController` checks it **before**
    `validateLogoutToken()`: no JWKS fetch and no `jti` write for a disabled provider; answer
    400 like any other failure. `LogoutService::handleBackchannel()` assumes the gate passed.
12. **Wiring.** A core-owned `GlpiPlugin\Oidcsso\Services` builds the object graph once per
    request; controllers and hooks get services from it. Constructors are in architecture §5.3.
13. **`LoginOutcome::$returnTo` with `MfaRequired`.** It is the final post-login target, copied
    into the pending login. The controller ignores it and redirects to `/mfa`; `completeMfa()`
    returns `Done` with the same value.
14. **`ProviderErrorException`.** Confirmed: an `error` value outside `[A-Za-z0-9_.-]{1,64}`
    becomes `unrecognized`; `error_description` and `error_uri` are never read, logged nor shown.
15. **`http_redirect`.** A 3xx is never returned by `HttpClient`. `get()`: more than 3 redirects,
    a redirect that changes the scheme, or a missing or invalid `Location`. `postForm()`: any
    3xx response.

16. **`unspecified`.** `OidcException::UNSPECIFIED` stays and is part of the closed list, as the
    fallback of an invalid reason (no exception thrown from an exception constructor). No code
    change.
17. **`nonce` out of the claims.** `VerifiedIdentity::$claims` never contains `nonce`:
    `OidcClient` removes it after the `hash_equals` check (lot 5a), and ignores a `nonce` coming
    from UserInfo. `__debugInfo()` of `AuthenticationResult` therefore exposes no flow secret;
    the flow itself is already redacted by `AuthorizationFlow::__debugInfo()`.

18. **`state_expired`.** `FlowStore::take()` returns an expired flow (after deleting it);
    `OidcClient` compares `expiresAt` with its clock and raises `state_expired`. Otherwise the
    code is dead and an expired login is reported as an unknown state.
19. **`FirebaseJwtVerifier` constructor.** `__construct(?LoggerInterface $logger = null)`, no
    I/O, never throws; library checks are lazy (architecture §4.3).
20. **`legacy_username_link` is one-way** (ADR 004 addendum). Set only by the upgrade on
    providers that existed before it; the form and the API can turn it off, never on.
21. **HTTP issuers.** Refusing `http://` (localhost included) without
    `PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP === true` is what spec §7 requires. Test stacks define
    the constant.
22. **Post-logout URI during the transition.** `toConfig()` already gives
    `/plugins/oidcsso/logout/complete` (ADR 009); the former flow keeps `/index.php` until lot 6,
    which deletes `Provider::getPostLogoutRedirectUri()` with the former code. The provider form
    shows the URI of the flow actually in use; from lot 6 on, the new one, with the upgrade note
    of §11 step 6.

## Consequences

- Lot 1 code is amended before lot 3 (list in plan.md, "Lot 1b").
- `GlpiCompat` loses two methods; `Compat\CoreSecondFactor` is added in lot 2.
- Every reason code has a unit test that constructs it; new codes need an architect change.
