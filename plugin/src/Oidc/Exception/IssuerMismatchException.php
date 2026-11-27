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
 * Authorization response "iss" parameter rejected (RFC 9207 §2.4).
 */
final class IssuerMismatchException extends OidcException
{
    public const ISS_MISMATCH = 'iss_mismatch';
    public const ISS_MISSING = 'iss_missing';
}
