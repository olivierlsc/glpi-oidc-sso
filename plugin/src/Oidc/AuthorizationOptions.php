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

namespace GlpiPlugin\Oidcsso\Oidc;

/**
 * Caller options for OidcClient::startAuthorization().
 */
final readonly class AuthorizationOptions
{
    /**
     * @param string $returnTo opaque here; validated by GLPI at the end of the flow
     */
    public function __construct(
        public string $returnTo = '',
    ) {
    }
}
