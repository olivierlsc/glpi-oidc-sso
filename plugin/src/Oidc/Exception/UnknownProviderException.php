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
 * Provider unknown or inactive (raised by Port\ProviderResolver implementations).
 */
final class UnknownProviderException extends OidcException
{
    public const UNKNOWN_PROVIDER = 'unknown_provider';

    public function __construct(string $message = '', ?\Throwable $previous = null)
    {
        parent::__construct(self::UNKNOWN_PROVIDER, $message, $previous);
    }
}
