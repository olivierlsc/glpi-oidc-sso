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

/**
 * Raw HTTP response returned by HttpClient.
 */
final readonly class HttpResponse
{
    /** @param array<string,list<string>> $headers lower-case names */
    public function __construct(
        public int $status,
        public array $headers,
        public string $body,
    ) {
    }
}
