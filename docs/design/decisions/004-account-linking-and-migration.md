# 004. Account linking on (iss, sub) and migration of username-matched accounts

Status: accepted (user decision, 2026-11-27).

## Context

- The current code finds the GLPI user with `User::getFromDBbyName(<username claim>)`
  (`plugin/src/Provider.php:395`): any OP user able to assert a chosen username takes over the GLPI
  account of that name, including local administrators.
- OIDC Core §5.7: only (`iss`, `sub`) is stable and unique; `email`, `preferred_username` MUST NOT be
  used as unique identifiers; e-mail addresses can be reassigned.
- `glpi_users` is unique on (`name`, `authtype`, `auths_id`): one name can exist several times.
- Existing installations have users created or matched by name, with no recorded `sub`.

## Options for new providers

1. Link on (`iss`, `sub`) only; existing accounts are never matched (admins link by hand: out of scope v1).
2. Option 1 plus an optional first link by verified e-mail and/or by username, off by default.

## Options for migrated providers

A. No transition: every existing user becomes "not linked"; with provisioning on, a duplicate
   name is refused, so existing users are locked out of SSO.
B. Transitional username link with the former trust model, for every account.
C. Transitional username link limited to accounts that the former plugin most likely created
   (`authtype = Auth::EXTERNAL`, `auths_id = 0`, empty password), any privilege; other accounts
   (local, LDAP, mail) only if not privileged, unless `link_privileged` is on.

## Decision (recommended)

Option 2 for new providers, option C for migrated providers:

- First link by e-mail: `email_verified === true` (absent means not verified); exactly one
  non-deleted user owning that address in `glpi_useremails`; that user not already linked to
  another identity of the same issuer; not privileged unless `link_privileged`.
- First link by username: same rules, candidates are all non-deleted users with that `name`.
- Privileged: any assigned profile with UPDATE on `config`, `profile`, `user` or `rule_ldap`.
- Every link is a row of `glpi_plugin_oidcsso_identities` (unique identity hash, unique
  `users_id` per issuer), logged as a GLPI event and in the user history.
- A linked user is never re-assigned to another identity; a conflict refuses the login
  (`already_linked`).
- `legacy_username_link` is set on providers that exist at upgrade time; the administrator turns
  it off once users have logged in. The provider screen shows how many users are still unlinked
  (users with `authtype = EXTERNAL` and no link).

## Addendum (architect, after lot 3)

`legacy_username_link` is one-way, as the decision above implies ("set on providers that exist
at upgrade time; the administrator turns it off"): `Provider::prepareInputForAdd()` forces 0,
`prepareInputForUpdate()` drops any value other than 0 when the stored value is 0 (form, API,
mass update). Only the upgrade (`Install\Schema`) sets 1. Otherwise any administrator, or an API
client with `config` UPDATE, could reopen username takeover on any provider. Consequence: an
administrator who turns it off too early cannot turn it back on from GLPI (open point for the
user, see the lot 3 report).

## Consequences

- Account takeover through a chosen username is closed for new providers; for migrated ones it
  stays possible only for SSO-created accounts until the transition is switched off, which keeps
  SSO-only administrators (no local password) from being locked out.
- Admin-side manual linking and unlinking is a candidate for version 2.
