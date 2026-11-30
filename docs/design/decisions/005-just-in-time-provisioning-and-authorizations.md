# 005. Just-in-time provisioning and authorizations through GLPI rules

Status: accepted (user decision, 2026-11-27): provisioning on by default for new providers.

## Context

The current plugin always creates unknown users, evaluates the native authorization rules
(`RuleRightCollection`) with OIDC criteria (`use_rules` hook, `oidc_provider`, `oidc_claim_*`),
applies their result through `User::update(['_ldap_rules' => ...])`, and falls back to the GLPI
default profile (dynamic, not recursive). This is covered by 16 integration tests
(`plugin/tests/Integration/GlpiRulesTest.php`) and must be preserved.

## Decision

- Keep the rule-based model unchanged (moved from `src/Rights.php` to `src/Identity/`).
  Rule hooks stay in `hook.php`; the criteria and input contracts do not change.
- Provisioning is a per-provider switch `provision_users`. Default: on for new
  providers (the default GLPI profile is the least-privileged option and rules decide the rest);
  forced on for migrated providers.
- Creation uses `User::add()` with `authtype = Auth::EXTERNAL`, `auths_id = 0`, no password,
  `is_active = 1`; name from the username mapping, checked with `Auth::isValidLogin()`.
- Refused when any user (any `authtype`, deleted included) already has that name
  (`username_taken`): no silent duplicate and no reuse of a trashed account.
- Rules are evaluated before creation; `_deny_login` / `_stop_import` refuse without creating.
- Claims are validated before use: scalars or lists of scalars, strings at most 255 characters,
  lists at most 100 items; dates, language and time zone converted as today or ignored.
- Synchronisation (`sync_on_login`, `sync_profiles`, `sync_groups`) unchanged: only dynamic
  assignments are removed; manual ones never.
- Account resolution comes before provisioning: with `link_by_username` on (default for new
  providers since 2026-11-30, ADR 004 addendum), an existing non-privileged user with the same
  name is linked instead of being refused with `username_taken`; a privileged one is refused
  (`privileged_link_refused`), never duplicated.
- E-mail given to the rules (core e-mail criterion): only an address from the standard `email`
  claim with `email_verified === true`, otherwise empty (ADR 015, U1, user decision 2026-11-30).
- Concurrent first logins: the unique identity index decides; the losing request re-reads the link.

## Consequences

- Behaviour of existing installations is unchanged apart from linking (ADR 004).
- Known limitation (profiles too, ADR 015): with `sync_profiles` the core removes every dynamic
  profile the rules no longer grant, LDAP-granted ones included.
- Known limitation: GLPI marks LDAP and OIDC rule assignments with the same `is_dynamic` flag;
  `sync_groups` may remove a dynamic group added by another source. Documented in the README.
