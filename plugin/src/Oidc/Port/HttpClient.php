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

namespace GlpiPlugin\Oidcsso\Oidc\Port;

use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;

/**
 * Only HTTP entry point of the Oidc layer (ADR 002). Implemented in Compat on top of the GLPI
 * HTTP client of each version.
 *
 * Limits required from every implementation: TLS certificate and host name always verified,
 * connect timeout 5 s, total timeout 10 s, response body above 1 MiB => TransportException too_large.
 */
interface HttpClient
{
    /**
     * 1xx, 2xx, 4xx and 5xx responses are returned, not thrown; a 3xx is never returned.
     * Redirects: at most 3, same scheme; more, a scheme change, or a missing or invalid Location
     * => TransportException http_redirect.
     *
     * @param array<string,string> $headers
     * @throws TransportException
     */
    public function get(string $url, array $headers = []): HttpResponse;

    /**
     * Sends application/x-www-form-urlencoded. Same limits as get(); no redirect is followed: any 3xx
     * => TransportException http_redirect.
     *
     * @param array<string,string> $form
     * @param array<string,string> $headers
     * @throws TransportException
     */
    public function postForm(string $url, array $form, array $headers = []): HttpResponse;
}
