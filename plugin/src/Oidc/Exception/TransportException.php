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
 * Network failure while talking to the provider (raised by Port\HttpClient implementations).
 *
 * "connect_failed": any failure before a response (DNS, refused connection, private network
 * blocked on GLPI 12, unclassified transport error).
 * "http_redirect": a 3xx is never returned by Port\HttpClient. get(): more than 3 redirects, a
 * redirect that changes the scheme, or a missing or invalid Location. postForm(): any 3xx.
 */
final class TransportException extends OidcException
{
    public const TIMEOUT = 'timeout';
    public const TLS = 'tls';
    public const CONNECT_FAILED = 'connect_failed';
    public const TOO_LARGE = 'too_large';
    public const HTTP_REDIRECT = 'http_redirect';
}
