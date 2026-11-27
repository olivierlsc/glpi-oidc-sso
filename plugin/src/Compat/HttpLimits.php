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

namespace GlpiPlugin\Oidcsso\Compat;

use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;

/**
 * Limits of Oidc\Port\HttpClient, shared by the adapters (ADR 002, architecture 4.2).
 * Exception messages name the host only: never the query string, headers or body.
 */
final class HttpLimits
{
    public const CONNECT_TIMEOUT = 5.0;
    public const TOTAL_TIMEOUT = 10.0;
    public const MAX_BODY_BYTES = 1048576;
    public const MAX_REDIRECTS = 3;

    /**
     * @return string lower-case scheme of an absolute http(s) URL
     * @throws TransportException connect_failed for any other URL
     */
    public static function scheme(string $url): string
    {
        $parts = parse_url($url);
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true) || ($parts['host'] ?? '') === '') {
            throw new TransportException(
                TransportException::CONNECT_FAILED,
                'HTTP request refused: not an absolute http or https URL.',
            );
        }

        return $scheme;
    }

    public static function failure(string $reason, string $url, string $detail = ''): TransportException
    {
        $host = parse_url($url, PHP_URL_HOST);

        return new TransportException($reason, sprintf(
            'HTTP request to "%s" failed: %s%s',
            is_string($host) ? $host : '?',
            $reason,
            $detail !== '' ? ' (' . $detail . ')' : '',
        ));
    }

    /**
     * @param array<array-key,array<array-key,string>> $headers
     * @throws TransportException too_large
     */
    public static function response(string $url, int $status, array $headers, string $body): HttpResponse
    {
        if (strlen($body) > self::MAX_BODY_BYTES) {
            throw self::failure(TransportException::TOO_LARGE, $url);
        }
        $normalized = [];
        foreach ($headers as $name => $values) {
            $name = strtolower((string) $name);
            $normalized[$name] = array_merge($normalized[$name] ?? [], array_values($values));
        }

        return new HttpResponse($status, $normalized, $body);
    }
}
