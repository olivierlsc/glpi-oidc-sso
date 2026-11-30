# 015. Arbitration of the lot 5 implementation reports

Status: accepted (architect, 2026-11-27). Items U1 and U2: accepted by the user on 2026-11-30
(U1 option A with the interpretation below, U2 recommendation).

## Context

Lot 5 (`plugin/src/Oidc/`, `plugin/src/Identity/`, `plugin/templates/`, `plugin/public/`) left
questions in its reports. Read in the code and in the sources:

- `OidcClient` throws `TokenEndpointException` `token_invalid_json` when `access_token` is absent
  (`OidcClient.php`, token response parsing); RFC 6749 §5.1: `access_token` and `token_type` are
  REQUIRED.
- `buildEndSessionUrl()` calls `discover()` and can throw `ConfigurationException` and
  `TransportException`.
- `startAuthorization()` throws `\InvalidArgumentException` for an unknown `prompt` value or a
  negative `maxAge`.
- `FirebaseJwtVerifier`: `crit` present -> `malformed` (RFC 7515 §4.1.11); `kid` not a non-empty
  string -> `malformed`; several keys match -> `UnknownKeyIdException` (`kid`).
- OIDC Core §3.1.3.7: step 3 rejects a token "if it contains additional audiences not trusted by
  the Client"; steps 4 and 5 (azp) are SHOULD.
- Back-Channel Logout 1.0 §2.4: explicit typing `logout+jwt` is RECOMMENDED; §4.1: "requiring
  explicitly typed Logout Tokens will break most existing deployments"; §2.6 has no `typ` step.
- `Session::startImpersonating()` and `stopImpersonating()` call `Session::init()`, which keeps
  only `glpi_plugins`, `glpicookietest`, `phpCAS`, `glpiskipMaintenance`, `glpi_remote_user`
  (11.0.13 `src/Session.php:2089-2132,2156-2173`; 12.0.2 `src/Session.php:2107-2152,2180-2198`,
  `:139-143`): `$_SESSION['plugin_oidcsso']` is lost.
- GLPI 12 `CommonGLPI::can()` reports a missing re-authentication as a refused right; core
  controllers call `checkReAuthenticationOrRedirect()` first (12.0.2 `src/CommonGLPI.php:218-223`,
  `src/Glpi/Controller/GenericFormController.php:72`). The plugin legacy scripts do not.
- `AccountResolver` passes `email` to the rules unless `email_verified === false`, and only the
  provider `ruleClaims` as `oidc_claims`.

## Decisions

Protocol (oidc-protocol-dev):

1. New reason `TokenEndpointException::NO_ACCESS_TOKEN` (`no_access_token`).
2. `buildEndSessionUrl()` may throw `ConfigurationException|TransportException`: contract updated;
   `LogoutService::prepareCoreLogout()` catches everything and falls back to the local logout.
3. `\InvalidArgumentException` from `startAuthorization()` is accepted as a programming error,
   outside `OidcException`; controllers do not catch it (500). Callers only pass `prompt=login`
   and `maxAge=0`.
4. Several audiences: ADR 012 stays. `aud` contains `client_id`; with several audiences `azp` is
   required and equal to `client_id`; additional audiences are then accepted. Reading: `azp ===
   client_id` makes the client the party the token was issued to, which is what step 3 protects.
   Rejecting every extra audience would break OPs that add an API audience.
5. Logout token `typ`: accepted when absent, `JWT` or `logout+jwt` (case-insensitive, optional
   `application/` prefix); any other value -> `typ`. Cross-token confusion with an ID token is
   already stopped by the required `events` claim and the forbidden `nonce`. ID token `typ`
   stays: absent or `JWT`.
6. Reasons for header defects confirmed: `crit` and non-string `kid` -> `malformed`; ambiguous
   key -> `kid` (one JWKS refresh, then failure).

Identity (glpi-identity-dev):

7. `SessionRegistry::updateSessionId(string $sessionRef, ?string $sessionId): void` added to the
   contract (re-authentication may bring a new `sid`).
8. `revokeMatching()` returns the stored digest, the clear reference does not exist server side:
   array key renamed `session_ref_hash`.
9. `ReAuthService::start()` throws `\LogicException` when `isAvailable()` is false; the lot 6
   controller calls `isAvailable()` first, so the exception means a race or a bug (500).
10. `LoginService` gets `Port\PolicyResolver` (constructor, after `$secondFactor`); `completeMfa()`
    reloads the policy through it instead of reading the providers table (provider inactive or
    removed -> `session_failed`).
11. Accepted as implemented: SSO login refused on a read-only replica (`session_failed`), since
    the plugin must write links and sessions and GLPI 12 cannot record a new session there;
    `isRevoked()` closed by default (unknown, closed or malformed reference => revoked); orphan
    link (user purged) removed and the identity handled as new; `not_linked` when a first-link
    method was enabled, `provisioning_disabled` otherwise; an invalid declared rule claim refuses
    the login (`invalid_claim`).
12. Only the provider's `ruleClaims` reach the rules. Former behaviour: every declared claim of
    every provider. A criterion `oidc_claim_x` now matches only for providers that declare `x`.
    Behaviour change for the CHANGELOG.
13. ADR 005 consequence extended: with `sync_profiles`, the core removes every dynamic profile
    not granted by the rules, including dynamic profiles from LDAP rules, as for groups.

Core and UI:

14. `discovery_result.html.twig` and the response of `ProviderTestController`: as proposed, HTTP
    200 with an HTML fragment for success and protocol failures; variables `success` (bool),
    `reason` (?string), `metadata` (?`ProviderMetadata`), `usable_algorithms` (list). 403 and
    CSRF failures are the core ones. Architecture §12.
15. GLPI 12 provider screens: `front/provider.php`, `front/provider.form.php` and the discovery
    test call `Compat::checkReAuthentication(Provider::class)` before any right check
    (12: `Provider::checkReAuthenticationOrRedirect()`; 11: no-op).
16. `Provider::showForm()` supplies all variables of architecture §12.

## Points for the user (decided 2026-11-30, see below)

- **U1. E-mail given to the authorization rules.** Today `email` reaches the rules unless
  `email_verified` is `false` (absent counts as verified there). A rule such as "e-mail ends with
  @example.com -> profile X" can then be satisfied by an address the OP never verified.
  Recommendation: give `email` to the rules only when `email_verified === true`; an administrator
  who needs another behaviour declares `email` as a rule claim and uses `oidc_claim_email`, an
  explicit choice visible on the provider screen. Alternative: keep the current behaviour
  (compatible with the former plugin and with OPs that never send `email_verified`) and document
  the risk.
- **U2. Impersonation.** After "impersonate" (and after its end) the OIDC data of the session is
  lost: no RP-Initiated Logout, back-channel logout no longer reaches that browser, and on GLPI 12
  the OIDC re-authentication is not offered. Recommendation for version 1: accept and document
  (impersonation requires the `impersonate` right; the impersonator can still log out locally);
  carrying the data across `Session::init()` relies on core internals and is a version 2 item.
  Alternative: restore the data in `plugin_init` from a copy taken earlier in the same request,
  limited to the impersonation requests.

## User decisions (2026-11-30)

- **U1: option A, accepted.** The e-mail reaches the core e-mail criterion of the authorization
  rules only when both conditions hold:
  1. `email_verified` is the boolean `true` (`VerifiedIdentity::$emailVerified`; absent, string or
     `false` give nothing);
  2. the e-mail attribute of the provider is mapped to the standard claim `email`.

  Condition 2 is the interpretation retained during the implementation (glpi-identity-dev):
  `email_verified` qualifies only the standard `email` claim (OIDC Core §5.1), so an address read
  from another claim has no verification flag and is never treated as verified. Otherwise the
  rules get an empty e-mail. An administrator who wants an unverified or non-standard address in
  the rules declares the claim as a rule claim and uses `oidc_claim_<name>`.
  Unchanged: the contact e-mail stored on the account is refused only when the mapped claim is
  `email` and `email_verified === false` (former behaviour; absent counts as usable there).
  Implemented in `plugin/src/Identity/AccountResolver.php`, `ruleEmail()` and `contactEmail()`.
- **U2: recommendation accepted.** Version 1 accepts the impersonation limitation: after
  "impersonate" and after its end, `Session::init()` has dropped `$_SESSION['plugin_oidcsso']`,
  so for that browser there is no RP-Initiated Logout, no back-channel logout, and on GLPI 12 no
  OIDC re-authentication (the core falls back to another strategy, `ReAuthService` docblock).
  The local logout still works. Documented in the README (lot 9); carrying the data across
  `Session::init()` is a version 2 candidate.

## Consequences

Code changes per owner are in plan.md, "Lot 5b". U1 and U2 need no further code change; tests and
documentation are listed in plan.md.
