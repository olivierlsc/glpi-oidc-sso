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
     * @param string      $returnTo        opaque here; validated by GLPI at the end of the flow
     * @param string|null $prompt          "login" for re-authentication
     * @param int|null    $maxAge          0 for re-authentication
     * @param int|null    $usersId         re-authentication: current GLPI user
     * @param string|null $expectedSubject re-authentication: linked "sub"
     */
    public function __construct(
        public FlowPurpose $purpose = FlowPurpose::Login,
        public string $returnTo = '',
        public ?string $prompt = null,
        public ?int $maxAge = null,
        public ?int $usersId = null,
        public ?string $expectedSubject = null,
    ) {
    }
}
