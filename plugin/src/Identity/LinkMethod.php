<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Oidcsso\Identity;

/**
 * How a GLPI user was found for a verified identity (ADR 004). The value is stored in
 * `glpi_plugin_oidcsso_identities.link_method` (varchar(32)) when the link is created.
 *
 * - Existing: the (`iss`, `sub`) link already existed.
 * - Provisioned: the user was created at this login (ADR 005).
 * - Email: first link by a verified e-mail address (`email_verified === true`), single candidate.
 * - Username: first link by username, single candidate.
 * - LegacyUsername: transitional username link of a provider migrated from the former plugin.
 */
enum LinkMethod: string
{
    case Existing = 'existing';
    case Provisioned = 'provisioned';
    case Email = 'email';
    case Username = 'username';
    case LegacyUsername = 'legacy_username';
}
