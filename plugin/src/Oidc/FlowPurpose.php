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

namespace GlpiPlugin\Oidcsso\Oidc;

/**
 * Why an authorization flow was started.
 */
enum FlowPurpose: string
{
    case Login = 'login';
    case ReAuth = 'reauth';
}
