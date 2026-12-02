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

namespace GlpiPlugin\Oidcsso\Compat;

use Glpi\Security\ReAuth\ReAuthStrategyInterface;

/**
 * Selects the implementation matching the running GLPI, by feature detection.
 */
final class CompatFactory
{
    private static ?GlpiCompat $instance = null;

    public static function get(): GlpiCompat
    {
        // The core re-authentication contract appeared with GLPI 12. Glpi12Compat is only loaded
        // when it exists, so GLPI 11 never autoloads code referring to GLPI 12 classes.
        return self::$instance ??= interface_exists(ReAuthStrategyInterface::class)
            ? new Glpi12Compat()
            : new Glpi11Compat();
    }
}
