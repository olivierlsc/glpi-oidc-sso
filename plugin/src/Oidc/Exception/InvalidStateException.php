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
 * No flow matches the "state" of the authorization response.
 */
final class InvalidStateException extends OidcException
{
    public const STATE_MISSING = 'state_missing';
    public const STATE_UNKNOWN = 'state_unknown';
    public const STATE_EXPIRED = 'state_expired';
}
