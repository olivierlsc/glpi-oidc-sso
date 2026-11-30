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
 * Authorization code exchange failed. Messages must not quote the response body.
 */
final class TokenEndpointException extends OidcException
{
    public const INVALID_JSON = 'token_invalid_json';
    public const TOKEN_TYPE_INVALID = 'token_type_invalid';
    public const NO_ID_TOKEN = 'no_id_token';
    public const NO_ACCESS_TOKEN = 'no_access_token';

    /** Reason "token_http_<status>" for a status other than 200; "token_http_invalid" outside 100..599. */
    public static function forHttpStatus(int $status, string $message = ''): self
    {
        $code = $status >= 100 && $status <= 599 ? (string) $status : 'invalid';

        return new self('token_http_' . $code, $message);
    }
}
