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
 * GLPI account resolved for a verified identity by AccountResolver::resolve().
 *
 * The user is linked to the identity, its attributes and authorizations are up to date, and it is
 * not deleted, inactive nor outside its validity dates at resolution time.
 */
final readonly class ResolvedAccount
{
    public function __construct(
        public \User $user,
        public LinkMethod $method,
        public bool $created,
    ) {
    }
}
