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
 * The provider returned an "error" in the authorization response.
 *
 * $error is the OAuth error code reduced to [A-Za-z0-9_.-]{1,64}; any other value becomes
 * "unrecognized". It may be logged; it is never shown raw to the user. "error_description"
 * and "error_uri" are not carried.
 */
final class ProviderErrorException extends OidcException
{
    public const OP_ERROR = 'op_error';
    public const UNRECOGNIZED_ERROR = 'unrecognized';

    private const ERROR_PATTERN = '/^[A-Za-z0-9_.-]{1,64}$/D';

    public readonly string $error;

    public function __construct(string $error, string $message = '', ?\Throwable $previous = null)
    {
        $this->error = preg_match(self::ERROR_PATTERN, $error) === 1 ? $error : self::UNRECOGNIZED_ERROR;
        parent::__construct(
            self::OP_ERROR,
            $message !== '' ? $message : 'Provider returned error: ' . $this->error,
            $previous,
        );
    }
}
