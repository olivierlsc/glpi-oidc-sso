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

namespace GlpiPlugin\Oidcsso\Tests\Fixtures\Identity;

use GlpiPlugin\Oidcsso\Compat\CompatFactory;
use GlpiPlugin\Oidcsso\Compat\GlpiCompat;
use GlpiPlugin\Oidcsso\Identity\ReAuthService;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
use Symfony\Component\HttpFoundation\Response;

/**
 * The compatibility layer of the running GLPI with the few behaviours tests need to control:
 * replica, session opening failures, core session identifiers. Everything else is the real one.
 */
final class FakeCompat implements GlpiCompat
{
    public GlpiCompat $inner;

    public bool $replica = false;

    /** @var (\Closure(\Auth):void)|null replaces Session::init() */
    public ?\Closure $initSession = null;

    /** Core session identifier returned to the registry: false delegates, null is "no tracking". */
    public string|false|null $coreUid = false;

    /** @var list<string> */
    public array $revoked = [];

    public ?string $logoutUrl = null;

    public bool $revokeFails = false;

    public int $rememberMeCleared = 0;

    public function __construct()
    {
        $this->inner = CompatFactory::get();
    }

    public function httpClient(): HttpClient
    {
        return $this->inner->httpClient();
    }

    public function createExternalAuth(\User $user): \Auth
    {
        return $this->inner->createExternalAuth($user);
    }

    public function initSession(\Auth $auth): void
    {
        if ($this->initSession !== null) {
            ($this->initSession)($auth);

            return;
        }
        $this->inner->initSession($auth);
    }

    public function redirectAfterLogin(string $returnTo): never
    {
        $this->inner->redirectAfterLogin($returnTo);
    }

    public function clearRememberMeCookie(): void
    {
        ++$this->rememberMeCleared;
        $this->inner->clearRememberMeCookie();
    }

    public function coreLoginSessionUid(): ?string
    {
        return $this->coreUid === false ? $this->inner->coreLoginSessionUid() : $this->coreUid;
    }

    public function revokeCoreSession(string $uid): void
    {
        $this->revoked[] = $uid;
        if ($this->revokeFails) {
            throw new \RuntimeException('core refused');
        }
    }

    public function overrideCoreLogoutRedirect(string $url): void
    {
        $this->logoutUrl = $url;
    }

    public function csrfToken(): string
    {
        return $this->inner->csrfToken();
    }

    public function isReplica(): bool
    {
        return $this->replica;
    }

    public function supportsReAuth(): bool
    {
        return $this->inner->supportsReAuth();
    }

    public function registerReAuthStrategy(ReAuthService $service): void
    {
        $this->inner->registerReAuthStrategy($service);
    }

    public function isOidcReAuthSelected(): bool
    {
        return $this->inner->isOidcReAuthSelected();
    }

    public function completeReAuth(): Response
    {
        return $this->inner->completeReAuth();
    }

    public function reAuthFailedUrl(): string
    {
        return $this->inner->reAuthFailedUrl();
    }

    public function checkReAuthentication(string $itemtype): void
    {
        $this->inner->checkReAuthentication($itemtype);
    }
}
