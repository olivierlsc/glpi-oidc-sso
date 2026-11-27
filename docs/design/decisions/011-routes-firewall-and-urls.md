# 011. Routes, firewall strategies and URLs registered at the OP

Status: accepted by default (2026-11-27): the recommendation was presented to the user as applied unless objected to, and was not contested.

## Context

- The current plugin uses legacy scripts with `include inc/includes.php` and `exit`, forbidden by
  the project rules; anonymous access is granted by `addPluginStrategyForLegacyScripts()`.
- Plugin controllers in `src/Controller/` are routed under `/plugins/<key>/` (and
  `/marketplace/<key>/`); without attribute, modern controllers fall back to `CENTRAL_ACCESS`,
  legacy scripts to `AUTHENTICATED` (`src/Glpi/Http/Firewall.php:86-91`).
- The core legacy router runs before the plugin router; a route can take the path of a legacy
  file once the file is gone.
- Administrators registered `<url_base>/plugins/oidcsso/front/callback.php` at their OP.

## Decision

- Public endpoints are controllers with an explicit `#[SecurityStrategy]` (architecture §9).
- Recommended: keep the registered redirect URI. `CallbackController::bounce` gets the route
  `/front/callback.php`, after `plugin/front/callback.php` is deleted. No action at the OPs.
  Alternative: a cleaner `/callback` path with a per-provider "legacy redirect URI" switch.
- Admin list and form stay legacy scripts (`front/provider*.php`, without include or exit),
  protected by the fallback `AUTHENTICATED` strategy and `Session::checkRight('config', ...)`.
- URLs sent to the OP come from `$CFG_GLPI['url_base']`; browser links from `root_doc`;
  `Plugin::getWebDir()` and `/marketplace` are never hard-coded.
- Back-channel URI per provider: `<url_base>/plugins/oidcsso/backchannel-logout/{id}` (stateless).

## Consequences

- Upgrades need no change at the OP for login; RP logout and back-channel URIs are shown on the
  provider screen.
