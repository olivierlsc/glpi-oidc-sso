# 004. Account linking on (iss, sub) and migration of username-matched accounts

Status: accepted (user decision, 2026-11-27); default of the first link by username for new
providers changed by the user on 2026-11-30 (see the last addendum).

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

## Addendum (user decision, 2026-11-30): first link by username on by default

The user wants GLPI users identified by their username. After the risks were explained, the user
chose option "A":

| Setting | New provider | Provider existing at upgrade |
|---|---|---|
| `link_by_username` | **1** (was 0) | 0, unchanged |
| `link_privileged` | 0 | 0 |
| `link_by_email` | 0 | 0 |
| `legacy_username_link` | 0 (forced by `prepareInputForAdd()`) | 1 (transitional) |

- The username is used once, at the first login of an identity that has no link; the rules of
  the decision above apply (one non-deleted candidate, not linked to another identity of the
  issuer, not privileged). From then on the link (`iss`, `sub`) is fixed: a later change of the
  username claim does not move the identity to another account.
- Privileged accounts are never linked automatically (`privileged_link_refused`): their owners
  link through another way (out of scope v1) or the administrator enables `link_privileged`.
- Existing providers keep their behaviour: the upgrade adds `link_by_username` with default 0
  for the existing rows, then sets the column default to 1 for providers created afterwards.
- Accepted risk, shown on the provider form and to be written in the README: if users can choose
  or change their username at the OP (self-registration, editable `preferred_username`), anyone
  can claim the name of an existing unlinked GLPI account and take it over at the first login.
  The administrator must turn the option off for such an OP, or map the username to a claim the
  OP controls. This is the reason OIDC Core §5.7 forbids `preferred_username` as an identifier;
  the option keeps it as a one-time matching key only.

Implemented (verified 2026-11-30): `plugin/src/Install/Schema.php` (`PROVIDER_COLUMNS`
`link_by_username` default 1, `UPGRADE_DEFINITIONS` default 0 for added columns, then default
repaired to 1), `plugin/templates/provider.html.twig` (new item value 1, warning hint).

## Consequences

- Account takeover through a chosen username is closed for privileged accounts and for every
  account already linked; for new providers it stays possible for unlinked non-privileged
  accounts while `link_by_username` is on (addendum 2026-11-30); for migrated ones it stays possible only for SSO-created accounts until the transition is switched off, which keeps
  SSO-only administrators (no local password) from being locked out.
- Admin-side manual linking and unlinking is a candidate for version 2.
- New providers link existing non-privileged accounts by username at the first login; the
  account takeover risk above is accepted for OPs where users cannot choose their username.

## Addendum: security review of 2026-11-30 (M1, M2)

- **M1, exact username.** The `glpi_users.name` collation ignores case and accents. A first link
  by username now keeps only the accounts whose name is byte for byte the (trimmed) claim value:
  `Bob` does not link `bob`, `jerome` does not link `jérôme`. Provisioning still refuses such a
  near-duplicate (`username_taken`).
- **M2, accounts of the former plugin.** "External, no directory, no password" also describes the
  accounts of the core server-variable (REMOTE_USER-like) and x509 authentications. The privilege
  exemption of the transitional link now requires the account to be recorded in
  `glpi_plugin_oidcsso_legacy_users`, filled once by the upgrade with the unlinked accounts of that
  shape, and only when a provider uses the transitional link and GLPI has neither
  `ssovariables_id` nor `x509_email_field` configured. Accounts created afterwards are never
  recorded; unrecorded accounts go through the privilege check like any other.
