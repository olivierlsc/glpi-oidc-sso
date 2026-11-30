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
 * Everything that differs between the supported GLPI versions (ADR 013). Obtain the
 * implementation of the running version from CompatFactory::get().
 */
interface GlpiCompat
{
    public function httpClient(): HttpClient;

    /**
     * Auth object describing a user already authenticated by an external provider, ready for
     * initSession(). The caller is responsible for every account check.
     */
    public function createExternalAuth(\User $user): \Auth;

    /**
     * Session::init(). Skips what Auth::login() does, the second factor included (ADR 006).
     */
    public function initSession(\Auth $auth): void;

    /**
     * Auth::redirectIfAuthenticated(), which only accepts GLPI-internal targets.
     *
     * @throws \Glpi\Exception\RedirectException when a user is logged in
     * @throws \Glpi\Exception\Http\AccessDeniedHttpException when no user is logged in
     */
    public function redirectAfterLogin(string $returnTo): never;

    public function clearRememberMeCookie(): void;

    /** Identifier of the core session record (GLPI 12), null when GLPI does not track sessions. */
    public function coreLoginSessionUid(): ?string;

    /** No-op when GLPI does not track sessions. */
    public function revokeCoreSession(string $uid): void;

    /**
     * Makes the core front/logout.php redirect to $url. In memory, for the current request only:
     * nothing is persisted (ADR 009).
     */
    public function overrideCoreLogoutRedirect(string $url): void;

    /** Token to send as "_glpi_csrf_token"; empty when GLPI does not use CSRF tokens. */
    public function csrfToken(): string;

    public function isReplica(): bool;

    public function supportsReAuth(): bool;

    /** No-op when GLPI has no re-authentication. */
    public function registerReAuthStrategy(ReAuthService $service): void;

    public function isOidcReAuthSelected(): bool;

    /**
     * Marks the user as re-authenticated and replays the request that asked for it.
     *
     * @throws \LogicException when GLPI has no re-authentication
     */
    public function completeReAuth(): Response;

    public function reAuthFailedUrl(): string;

    /**
     * GLPI 12: asks the core to re-authenticate the user when $itemtype requires it, instead of
     * letting the right check answer "access denied". No-op on GLPI 11. Call it before any output
     * and before the right check.
     *
     * @param class-string<\CommonGLPI> $itemtype
     *
     * @throws \Glpi\Exception\RedirectException when a re-authentication is needed (GLPI 12)
     */
    public function checkReAuthentication(string $itemtype): void;
}
