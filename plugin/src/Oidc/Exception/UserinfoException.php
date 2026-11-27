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
 * UserInfo response rejected; the whole login fails.
 */
final class UserinfoException extends OidcException
{
    public const USERINFO_SUB_MISMATCH = 'userinfo_sub_mismatch';
    public const USERINFO_INVALID = 'userinfo_invalid';
    public const USERINFO_HTTP_ERROR = 'userinfo_http_error';
}
