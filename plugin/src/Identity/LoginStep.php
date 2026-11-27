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
 * Result of LoginService::login() and LoginService::completeMfa().
 *
 * - Done: the GLPI session is open; the caller redirects to LoginOutcome::$returnTo.
 * - MfaRequired: a pending login is stored in the session (5 minutes); the caller sends the
 *   browser to the plugin MFA page. No GLPI session is open yet.
 */
enum LoginStep
{
    case Done;
    case MfaRequired;
}
