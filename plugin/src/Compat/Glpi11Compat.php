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

use GlpiPlugin\Oidcsso\Identity\ReAuthService;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
use Symfony\Component\HttpFoundation\Response;

/**
 * GLPI 11.x: Guzzle client of the core, CSRF tokens, no session tracking, no re-authentication.
 */
final class Glpi11Compat extends AbstractGlpiCompat
{
    public function httpClient(): HttpClient
    {
        return new GuzzleHttpClient();
    }

    public function clearRememberMeCookie(): void
    {
        // An empty value expires the cookie, whatever its name in this release.
        \Auth::setRememberMeCookie('');
    }

    public function coreLoginSessionUid(): ?string
    {
        return null;
    }

    public function revokeCoreSession(string $uid): void
    {
        // GLPI 11 cannot end the session of another browser.
    }

    public function csrfToken(): string
    {
        return \Session::getNewCSRFToken();
    }

    public function supportsReAuth(): bool
    {
        return false;
    }

    public function registerReAuthStrategy(ReAuthService $service): void
    {
        // No re-authentication on GLPI 11.
    }

    public function isOidcReAuthSelected(): bool
    {
        return false;
    }

    public function checkReAuthentication(string $itemtype): void
    {
        // No re-authentication on GLPI 11.
    }

    public function completeReAuth(): Response
    {
        throw new \LogicException('GLPI 11 has no re-authentication.');
    }
}
