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

namespace GlpiPlugin\Oidcsso\Oidc\Port;

use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\ProviderConfig;

/**
 * Provider lookup by id (implemented by Storage\ProviderRepository).
 */
interface ProviderResolver
{
    /** @throws UnknownProviderException unknown or inactive */
    public function get(int $providerId): ProviderConfig;
}
