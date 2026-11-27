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
 * No key of the JWKS matches the token header ("kid" unknown, or no single compatible key when
 * the header has no "kid"). The caller may refresh the JWKS once (rate limited) and retry.
 * Reason is always "kid".
 */
final class UnknownKeyIdException extends InvalidTokenException
{
    public function __construct(string $message = '', ?\Throwable $previous = null)
    {
        parent::__construct(self::KID, $message, $previous);
    }
}
