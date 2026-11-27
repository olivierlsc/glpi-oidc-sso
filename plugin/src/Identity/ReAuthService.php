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

namespace GlpiPlugin\Oidcsso\Identity;

use GlpiPlugin\Oidcsso\Identity\Port\PolicyResolver;
use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\OidcClient;
use GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

/**
 * Re-authentication through the OP on GLPI 12 (ADR 007), used only through
 * Compat\OidcReAuthStrategy. A new authentication is requested with prompt=login and max_age=0;
 * completion requires the same GLPI user, the linked sub and a fresh auth_time.
 */
final class ReAuthService
{
    public function __construct(
        private readonly OidcClient $oidc,
        private readonly ProviderResolver $providers,
        private readonly PolicyResolver $policies,
        private readonly ClockInterface $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * True when the session is an OIDC session of this user, its provider is active with
     * reauth_enabled, and the user is linked to that identity.
     */
    public function isAvailable(int $usersId): bool
    {
        throw new \LogicException('not implemented');
    }

    /**
     * @return string authorization URL
     *
     * @throws \GlpiPlugin\Oidcsso\Oidc\Exception\OidcException
     */
    public function start(int $usersId): string
    {
        throw new \LogicException('not implemented');
    }

    /** True when the result proves a fresh authentication of the user in session. */
    public function complete(AuthenticationResult $result): bool
    {
        throw new \LogicException('not implemented');
    }
}
