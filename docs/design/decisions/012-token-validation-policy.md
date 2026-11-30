# 012. Authorization response and token validation policy

Status: accepted by default (2026-11-27): the recommendation was presented to the user as applied unless objected to, and was not contested. The symmetric-algorithm exclusion was the open point; the rest was already accepted.

## Context

The current code does not verify the ID token signature by default (`verify_signature = 0`),
ignores a UserInfo response with another `sub` silently, does not check RFC 9207 `iss`, treats a
missing `email_verified` as verified, and strips the trailing `/` of issuers (Auth0-style issuers
end with `/`, Discovery §4.3 requires exact identity).

## Decision

Authorization response (in this order):

1. `state` present and matching a flow (taken, so single use even on failure).
2. `iss` (RFC 9207 §2.4): if present it must equal the provider issuer (`===`); if the OP advertises
   `authorization_response_iss_parameter_supported: true` it must be present. Present but not
   advertised and equal: accepted (local policy allowed by §2.4).
3. `error`: rejected with the sanitised code; never shown raw.
4. `code` present.

Token request: PKCE `code_verifier`; `client_secret_basic` if advertised (default when omitted),
else `client_secret_post`, else configuration error. Response: HTTP 200, JSON object,
`token_type` `Bearer` (case-insensitive), `id_token` present.

ID token (OIDC Core §3.1.3.7):

- Signature always verified (switch removed). Header `alg` in the provider allowlist and in
  `JwtVerifier::supportedAlgorithms()`; `none` and `HS*` refused; `jku`, `x5u`, `jwk`, `x5c` ignored;
  key by `kid`, or the single compatible key when there is no `kid`.
- JWKS cached 1 hour; unknown `kid` triggers one refresh at most every 60 s per provider.
- `iss === provider issuer`; `aud` contains `client_id`; several audiences require `azp`;
  `azp`, when present, equals `client_id`; with `azp === client_id` additional audiences are
  accepted (ADR 015, 4).
- `exp` required and in the future; `nbf` respected; `iat` required, not in the future and not
  before the flow start (both with the clock skew, 60 s default, 300 s max).
- `nonce` present and equal (`hash_equals`).
- `sub` non-empty string, at most 255 characters.
- `typ`, when present, is `JWT` (case-insensitive); `logout+jwt` refused.
- `max_age` requested: `auth_time` required and recent enough.

UserInfo (Core §5.3.2): JSON only in version 1; `sub` must equal the ID token `sub`, otherwise the
login fails (`userinfo_sub_mismatch`). ID token claims win over UserInfo claims.

`email_verified` is true only when the claim is the boolean `true`.

Logout token (Back-Channel Logout 1.0 §2.6): same signature, `alg`, `iss`, `aud`, `iat`, `exp`
checks; `typ`, when present, is `logout+jwt` or `JWT` (ADR 015, 5: explicit typing is only
RECOMMENDED, §2.4 and §4.1); `events` contains
`http://schemas.openid.net/event/backchannel-logout`; `sub` or `sid` present; no `nonce`; `jti`
required and not seen before (`ReplayStore`, kept until `exp` plus skew).

Symmetric algorithms (recommended): not supported in version 1. Alternative: `HS256` with the
client secret, only when explicitly selected, never mixed with JWKS keys.

## Consequences

- Providers that sign with `HS*` or with keys below the library minimum size stop working after
  the upgrade; the discovery test reports `id_token_signing_alg_values_supported` so administrators
  can check before upgrading.
- Each rule has a negative test (list in plan.md, lot 4).
