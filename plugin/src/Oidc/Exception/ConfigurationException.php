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
 * Provider configuration or provider metadata unusable.
 */
final class ConfigurationException extends OidcException
{
    public const ISSUER_MISMATCH_DISCOVERY = 'issuer_mismatch_discovery';
    public const INSECURE_URL = 'insecure_url';
    public const PKCE_S256_UNSUPPORTED = 'pkce_s256_unsupported';
    public const NO_CLIENT_AUTH_METHOD = 'no_client_auth_method';
    public const DISCOVERY_HTTP_ERROR = 'discovery_http_error';
    public const DISCOVERY_INVALID_JSON = 'discovery_invalid_json';
    public const DISCOVERY_INVALID_METADATA = 'discovery_invalid_metadata';
    public const JWKS_HTTP_ERROR = 'jwks_http_error';
    public const JWKS_INVALID = 'jwks_invalid';
    public const ALG_UNSUPPORTED = 'alg_unsupported';
    public const JOSE_UNAVAILABLE = 'jose_unavailable';
}
