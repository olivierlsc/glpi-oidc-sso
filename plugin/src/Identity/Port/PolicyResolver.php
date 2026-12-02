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

namespace GlpiPlugin\Oidcsso\Identity\Port;

use GlpiPlugin\Oidcsso\Identity\ProviderPolicy;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;

/**
 * Identity settings of a provider. Implemented by Storage\ProviderRepository (glpi-plugin-core).
 */
interface PolicyResolver
{
    /** @throws UnknownProviderException unknown or inactive */
    public function get(int $providerId): ProviderPolicy;
}
