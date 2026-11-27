# 008. Automatic redirection to a provider and local fallback

Status: accepted by default (2026-11-27): the recommendation was presented to the user as applied unless objected to, and was not contested.

## Context

- The core login page renders `display_login` inside its form; the hook cannot redirect. Exceptions
  raised in `plugin_init` happen during the kernel boot, outside the HTTP error handling, so the
  plugin cannot redirect from there either (12.0.2 `src/Glpi/Kernel/Kernel.php:193`).
- The core honours `noAUTO` for its own alternate systems and adds `noAUTO=1` to the logout link of
  externally authenticated sessions (`user_header.html.twig`).
- Plugins can add scripts to anonymous pages (`add_javascript_anonymous_page`).

## Decision (recommended)

- Off by default; at most one active provider has `is_auto_redirect`.
- The server decides: the `display_login` output carries an "auto" marker on the link of that
  provider only when the request has no `noAUTO`, no `error` and no plugin error flag. A static
  script from `plugin/public/js/` follows the marked link. No inline script.
- Local fallback: `/index.php?noAUTO=1` always shows the core form. The plugin never disables local
  authentication, and the plugin error pages link to it.
- The README tells administrators to keep at least one local account with a password and a
  privileged profile (break-glass), and to protect it (GLPI 2FA).

## Consequences

- Without JavaScript the user simply clicks the button.
- The fallback depends on a local password: SSO-only administrators cannot use it.
