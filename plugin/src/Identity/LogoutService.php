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

use GlpiPlugin\Oidcsso\Compat\GlpiCompat;
use GlpiPlugin\Oidcsso\Identity\Port\PolicyResolver;
use GlpiPlugin\Oidcsso\Oidc\LogoutNotice;
use GlpiPlugin\Oidcsso\Oidc\OidcClient;
use GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver;
use Psr\Log\LoggerInterface;

/**
 * Local, RP-initiated and back-channel logout (ADR 009).
 *
 * The local logout is always the core one (front/logout.php, Session::cleanOnLogout(), which also
 * removes the remember-me token and cookie, and the tracked session on GLPI 12). Another browser's
 * session is revoked through Compat::revokeCoreSession() on GLPI 12 (SessionTracker::revokeSession)
 * and, on both versions, by enforceRevocation() at its next request.
 */
final class LogoutService
{
    public function __construct(
        private readonly SessionRegistry $sessions,
        private readonly OidcClient $oidc,
        private readonly ProviderResolver $providers,
        private readonly PolicyResolver $policies,
        private readonly GlpiCompat $compat,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * plugin_init on /front/logout.php: closes the plugin session row and, when RP-Initiated
     * Logout applies, makes the core script redirect to the OP end-session URL
     * (Compat::overrideCoreLogoutRedirect). Any error: plain local logout. Never throws.
     */
    public function prepareCoreLogout(): void
    {
        throw new \LogicException('not implemented');
    }

    /** plugin_init on every stateful request with an OIDC session. Never throws. */
    public function enforceRevocation(): void
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Precondition: the controller checked ProviderPolicy::$backchannelLogout before validating the
     * logout token (architecture §9, ADR 014).
     *
     * @return int number of sessions revoked
     */
    public function handleBackchannel(LogoutNotice $notice): int
    {
        throw new \LogicException('not implemented');
    }
}
