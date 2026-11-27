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

/**
 * GLPI versions that declare CommonGLPI::$rightname without a type (11). Loaded through ProviderBase only.
 */
abstract class UntypedRightnameItem extends \CommonDBTM
{
    public static $rightname = 'config';
}
