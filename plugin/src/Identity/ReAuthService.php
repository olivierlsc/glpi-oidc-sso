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

use GlpiPlugin\Oidcsso\Identity\Internal\AuditLog;
use GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks;
use GlpiPlugin\Oidcsso\Identity\Port\PolicyResolver;
use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\AuthorizationOptions;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Oidc\OidcClient;
use GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

/**
 * Re-authentication through the OP on GLPI 12 (ADR 007), used only through
 * Compat\OidcReAuthStrategy. A new authentication is requested with prompt=login and max_age=0;
 * completion requires the same GLPI user, the linked sub and a fresh auth_time.
 *
 * The GLPI user given by the core is $_SESSION['glpiID'] (12.0.2
 * src/Glpi/Security/ReAuth/ReAuthManager.php, verify() and getStrategy()). During an
 * impersonation it is the impersonated user, whose session was re-created by Session::init()
 * without the OIDC data: the strategy is then unavailable and the core picks another one.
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
     * reauth_enabled, and the user is linked to that identity. Never throws.
     */
    public function isAvailable(int $usersId): bool
    {
        try {
            return $this->currentSession($usersId) !== null;
        } catch (\Throwable $e) {
            $this->logger?->error('Re-authentication availability check failed: ' . $e::class);

            return false;
        }
    }

    /**
     * Authorization request to the provider of the session with prompt=login, max_age=0, flow
     * purpose "reauth", the current user and the linked sub.
     *
     * @return string authorization URL
     *
     * @throws \GlpiPlugin\Oidcsso\Oidc\Exception\OidcException
     * @throws \LogicException when the strategy is not available for this user (the controller
     *                         must only call it when the OIDC strategy is the selected one)
     */
    public function start(int $usersId): string
    {
        $session = $this->currentSession($usersId);
        if ($session === null) {
            throw new \LogicException('OpenID Connect re-authentication is not available for this session.');
        }

        return $this->oidc->startAuthorization(
            $this->providers->get($session['provider_id']),
            new AuthorizationOptions(
                purpose: FlowPurpose::ReAuth,
                returnTo: '',
                prompt: 'login',
                maxAge: 0,
                usersId: $usersId,
                expectedSubject: $session['sub'],
            ),
        );
    }

    /**
     * True when the result proves a fresh authentication of the user in session: flow of purpose
     * "reauth" started by this user, same provider, issuer and sub as the session (and as the flow),
     * identity still linked to this user, auth_time present, not before the flow start minus the
     * clock skew and not in the future beyond it (OIDC Core §2, §3.1.2.1). On success the session
     * keeps the new ID token (id_token_hint), auth_time and sid. Never throws.
     */
    public function complete(AuthenticationResult $result): bool
    {
        try {
            return $this->verify($result);
        } catch (\Throwable $e) {
            $this->logger?->error('Re-authentication check failed: ' . $e::class);

            return false;
        }
    }

    private function verify(AuthenticationResult $result): bool
    {
        $flow     = $result->flow;
        $identity = $result->identity;
        $usersId  = \Session::getLoginUserID();

        if ($flow->purpose !== FlowPurpose::ReAuth || !is_numeric($usersId) || $flow->usersId !== (int) $usersId) {
            return $this->fail('flow not started by the user in session', $identity->providerId);
        }
        $usersId = (int) $usersId;
        $session = $this->currentSession($usersId);
        if ($session === null) {
            return $this->fail('strategy not available', $identity->providerId);
        }
        if (
            $identity->providerId !== $flow->providerId
            || $identity->providerId !== $session['provider_id']
            || $identity->issuer !== $session['issuer']
        ) {
            return $this->fail('different provider', $identity->providerId);
        }
        if ($flow->expectedSubject === null || $identity->subject !== $flow->expectedSubject || $identity->subject !== $session['sub']) {
            return $this->fail('different subject', $identity->providerId);
        }

        $skew = $this->providers->get($identity->providerId)->clockSkew;
        $now  = $this->clock->now()->getTimestamp();
        if (
            $identity->authTime === null
            || $identity->authTime < $flow->createdAt - $skew
            || $identity->authTime > $now + $skew
        ) {
            return $this->fail('auth_time missing or not fresh', $identity->providerId);
        }

        $data              = $_SESSION[LoginService::SESSION_KEY];
        $data['auth_time'] = $identity->authTime;
        $data['id_token']  = $result->idToken;
        if ($identity->sessionId !== null && $identity->sessionId !== ($data['sid'] ?? null)) {
            $data['sid'] = $identity->sessionId;
            (new SessionRegistry($this->clock))->updateSessionId((string) $data['session_ref'], $identity->sessionId);
        }
        $_SESSION[LoginService::SESSION_KEY] = $data;

        $this->logger?->info('Re-authentication through the provider.', ['provider' => $identity->providerId, 'users_id' => $usersId]);

        return true;
    }

    /**
     * OIDC data of the session when the strategy is available for $usersId.
     *
     * @return array{provider_id:int, issuer:string, sub:string}|null
     */
    private function currentSession(int $usersId): ?array
    {
        $data = $_SESSION[LoginService::SESSION_KEY] ?? null;
        if (
            !is_array($data)
            || !is_int($data['provider_id'] ?? null)
            || !is_string($data['issuer'] ?? null)
            || !is_string($data['sub'] ?? null)
            || !is_string($data['session_ref'] ?? null)
            || (int) ($_SESSION['glpiID'] ?? 0) !== $usersId
        ) {
            return null;
        }
        try {
            if (!$this->policies->get($data['provider_id'])->reauthEnabled) {
                return null;
            }
        } catch (UnknownProviderException) {
            return null;
        }
        if ((new IdentityLinks($this->clock))->findUserId($data['issuer'], $data['sub']) !== $usersId) {
            return null;
        }

        return ['provider_id' => $data['provider_id'], 'issuer' => $data['issuer'], 'sub' => $data['sub']];
    }

    private function fail(string $cause, int $providerId): bool
    {
        $this->logger?->notice('Re-authentication refused: ' . $cause, ['provider' => $providerId]);
        try {
            AuditLog::event(sprintf(
                __('OpenID Connect re-authentication refused for %1$s from IP %2$s', 'oidcsso'),
                (string) ($_SESSION['glpiname'] ?? ''),
                AuditLog::clientIp(),
            ));
        } catch (\Throwable) {
            // Logged above already.
        }

        return false;
    }
}
