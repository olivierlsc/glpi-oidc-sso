# 002. Outbound HTTP through a Compat adapter

Status: accepted.

## Context

GLPI 11 provides `Toolbox::getGuzzleClient()` (proxy settings applied). GLPI 12 removed it and
provides `Glpi\Toolbox\HttpClient`, a Symfony HttpClient wrapper that applies the proxy unless the
context class is in `proxy_exclusions`, and blocks private networks unless the context is listed in
`GLPI_SERVERSIDE_URL_ALLOWED_PRIVATE_NETWORKS_CONTEXTS` (default `Agent::class`, `Auth::class`).
It throws on 3xx/4xx/5xx (12.0.2 `src/Glpi/Toolbox/HttpClient.php:64-140`). Guzzle is only a
transitive dependency in 12.0.2.

## Decision

- `Oidc\Port\HttpClient` (architecture §4.2) is the only HTTP entry point of `Oidc`.
- `Compat` implements it with Guzzle on GLPI 11 and `Glpi\Toolbox\HttpClient` on GLPI 12.
- Context `Auth::class` on 12, and `proxy_excluded` on 11 when `Auth::class` is in
  `proxy_exclusions`: an OP is a remote authentication endpoint configured by an administrator,
  as the core CAS re-authentication does (12.0.2 `CasReAuthStrategy`).
- Limits in both adapters: TLS verification on, connect 5 s, total 10 s, body 1 MiB, GET at most
  3 redirects on the same scheme, POST no redirect. Non-2xx responses are returned to `Oidc`
  (the 12 adapter catches the Symfony client exceptions) so that token error bodies can be read.
- HTTPS required for issuer and endpoints unless `PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP === true`
  (constant defined by the server administrator, for test stacks only).

## Consequences

- On GLPI 12 private-network OPs work by default (same policy as core authentication); an
  administrator can still remove `Auth::class` from the allowed contexts.
- On GLPI 11 there is no private-network protection in core; the issuer is admin-configured,
  which bounds the SSRF risk to administrators.
