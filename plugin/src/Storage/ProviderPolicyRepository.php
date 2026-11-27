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

namespace GlpiPlugin\Oidcsso\Storage;

use GlpiPlugin\Oidcsso\Identity\Port\PolicyResolver;
use GlpiPlugin\Oidcsso\Identity\ProviderPolicy;

/**
 * Identity settings of the active providers.
 */
final class ProviderPolicyRepository implements PolicyResolver
{
    public function __construct(private readonly ProviderRepository $providers)
    {
    }

    public function get(int $providerId): ProviderPolicy
    {
        return $this->providers->getActive($providerId)->toPolicy();
    }
}
