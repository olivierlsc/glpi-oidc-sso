# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through
[GitHub private vulnerability reporting](https://github.com/olivierlsc/glpi-oidc-sso/security/advisories/new),
with the affected version, the GLPI version and the steps to reproduce. You should get an answer within a week.

## Scope and hardening notes

- The plugin trusts the configured OpenID Providers for the identity of the users. Only administrators with the update
  right on GLPI "Setup" can declare or change a provider.
- "First link by username" is on by default for new providers: keep it only when users cannot choose their username at
  the provider (see the README, "Account linking").
- Keep a local GLPI administrator with a password and two-factor authentication for when the provider is down.
- Never define `PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP` outside a test stack.
