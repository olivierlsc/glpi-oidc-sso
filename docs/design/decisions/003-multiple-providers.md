# 003. Several identity providers

Status: accepted by default (2026-11-27): the recommendation was presented to the user as applied unless objected to, and was not contested.

## Context

The current plugin already stores several providers (unique `issuer` + `client_id`) and its rule
criterion `oidc_provider` distinguishes them. RFC 9700 §2.1 requires a mix-up defence for clients
using more than one authorization server, preferably RFC 9207 `iss` (§4.4.2.1); distinct redirect
URIs are a fallback (§4.4.2.2).

## Options

1. One provider only: simpler UI, no mix-up surface, but drops existing data and behaviour.
2. Several providers (current behaviour).

## Decision (recommended)

Option 2, with these defences:

- The flow is bound to the provider id at start; the callback resolves the provider from the flow,
  never from the request.
- RFC 9207 `iss` compared with the provider issuer when present; required when the OP advertises
  `authorization_response_iss_parameter_supported` (ADR 012).
- ID token `iss` compared with `===` to the configured issuer; the code is redeemed only at the
  token endpoint of the flow provider.
- Links are keyed on (`iss`, `sub`), so two providers with different issuers never share a link;
  two clients of the same issuer do.
- One redirect URI for all providers (ADR 011). Providers are created by administrators only.

## Consequences

- No data migration; one button per active provider.
- For OPs without RFC 9207 the mix-up defence relies on the flow binding and the ID token checks;
  acceptable because every provider is administrator-configured.
