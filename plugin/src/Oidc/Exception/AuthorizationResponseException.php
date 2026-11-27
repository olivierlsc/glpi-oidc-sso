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

namespace GlpiPlugin\Oidcsso\Oidc\Exception;

/**
 * Authorization response without "error" and without a usable "code" (absent, empty or not a
 * string).
 */
final class AuthorizationResponseException extends OidcException
{
    public const CODE_MISSING = 'code_missing';
}
