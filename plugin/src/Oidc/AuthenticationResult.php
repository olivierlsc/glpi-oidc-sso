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
 * Successful end of OidcClient::completeAuthorization().
 */
final readonly class AuthenticationResult
{
    /** @param string $idToken raw ID token, kept only for id_token_hint at logout; never logged */
    public function __construct(
        public AuthorizationFlow $flow,
        public VerifiedIdentity $identity,
        #[\SensitiveParameter]
        public string $idToken,
    ) {}

    /** Keeps the ID token out of var_dump() and print_r() output. */
    public function __debugInfo(): array
    {
        $data = get_object_vars($this);
        $data['idToken'] = '[redacted]';

        return $data;
    }
}
