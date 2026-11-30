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
use GlpiPlugin\Oidcsso\Identity\Internal\AuditLog;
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
 * session is revoked through Compat::revokeCoreSession() on GLPI 12 (SessionTracker::revokeSession,
 * which deletes the PHP session file or Redis entry, 12.0.2 src/Glpi/Security/SessionTracker.php:243)
 * and, on both versions, by enforceRevocation() at its next request: GLPI 11 has no way to end the
 * session of another browser (no session tracking in 11.0.13).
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
     * Logout applies (logout_enabled and an end_session_endpoint), makes the core script redirect
     * to the OP end-session URL (Compat::overrideCoreLogoutRedirect). The core script then calls
     * Session::cleanOnLogout() and redirects. Any error: plain local logout. Never throws.
     */
    public function prepareCoreLogout(): void
    {
        try {
            $data = self::sessionData();
            if ($data === null) {
                return;
            }
            try {
                $this->sessions->close($data['session_ref']);
            } catch (\Throwable $e) {
                $this->logger?->error('OIDC session row not closed: ' . $e->getMessage(), ['provider' => $data['provider_id']]);
            }

            if ($data['id_token'] === '') {
                return;
            }
            $policy = $this->policies->get($data['provider_id']);
            if (!$policy->rpLogout) {
                return;
            }
            $url = $this->oidc->buildEndSessionUrl($this->providers->get($data['provider_id']), $data['id_token']);
            if ($url === null) {
                return;
            }
            $this->compat->overrideCoreLogoutRedirect($url);
        } catch (\Throwable $e) {
            // Unknown or inactive provider, OP unreachable...: the local logout still happens.
            $this->logger?->warning('RP-initiated logout skipped: ' . self::describe($e));
        }
    }

    /**
     * plugin_init on every stateful request with an OIDC session: when the session was revoked by
     * a back-channel logout (or its row is closed or unknown), the GLPI session is cleaned like a
     * core logout. The request then goes on without a user, so the firewall sends the browser to
     * the login page. Never throws; a database error leaves the session open (logged).
     */
    public function enforceRevocation(): void
    {
        try {
            $data = self::sessionData();
            if ($data === null || !$this->sessions->isRevoked($data['session_ref'])) {
                return;
            }

            $userName = (string) ($_SESSION['glpiname'] ?? '');
            \Session::cleanOnLogout();

            AuditLog::event(sprintf(
                __('Session of %1$s ended after a logout notice of OpenID Connect provider %2$s', 'oidcsso'),
                $userName,
                $this->providerName($data['provider_id']),
            ));
            $this->logger?->info('Revoked OIDC session ended.', ['provider' => $data['provider_id']]);
        } catch (\Throwable $e) {
            $this->logger?->error('Revocation check failed: ' . self::describe($e));
        }
    }

    /**
     * Precondition: the controller checked ProviderPolicy::$backchannelLogout before validating the
     * logout token (architecture §9, ADR 014).
     *
     * Marks the matching sessions revoked (SessionRegistry::revokeMatching()) and, on GLPI 12,
     * revokes their core session at once. A core revocation that fails is logged; the session still
     * ends at its next request through enforceRevocation().
     *
     * @return int number of sessions revoked
     */
    public function handleBackchannel(LogoutNotice $notice): int
    {
        $revoked = $this->sessions->revokeMatching($notice);
        foreach ($revoked as $session) {
            if ($session['core_session_uid'] === null) {
                continue;
            }
            try {
                $this->compat->revokeCoreSession($session['core_session_uid']);
            } catch (\Throwable $e) {
                $this->logger?->warning('Core session not revoked: ' . self::describe($e), ['provider' => $notice->providerId]);
            }
        }

        $count = count($revoked);
        $this->logger?->info('Back-channel logout.', [
            'provider' => $notice->providerId,
            'by'       => $notice->sessionId !== null ? 'sid' : 'sub',
            'revoked'  => $count,
        ]);
        if ($count > 0) {
            try {
                AuditLog::event(sprintf(
                    __('Back-channel logout from OpenID Connect provider %1$s: %2$d session(s) revoked', 'oidcsso'),
                    $this->providerName($notice->providerId),
                    $count,
                ));
            } catch (\Throwable $e) {
                $this->logger?->error('GLPI event not recorded: ' . $e->getMessage());
            }
        }

        return $count;
    }

    /**
     * OIDC data of the current session, or null when it is not an OIDC session or the data is not
     * usable.
     *
     * @return array{provider_id:int, session_ref:string, id_token:string}|null
     */
    private static function sessionData(): ?array
    {
        $data = $_SESSION[LoginService::SESSION_KEY] ?? null;
        if (!is_array($data) || !is_int($data['provider_id'] ?? null) || !is_string($data['session_ref'] ?? null)) {
            return null;
        }

        return [
            'provider_id' => $data['provider_id'],
            'session_ref' => $data['session_ref'],
            'id_token'    => is_string($data['id_token'] ?? null) ? $data['id_token'] : '',
        ];
    }

    private function providerName(int $providerId): string
    {
        try {
            return $this->policies->get($providerId)->providerName;
        } catch (\Throwable) {
            return '#' . $providerId;
        }
    }

    /** Exception class and reason code when there is one; never a token. */
    private static function describe(\Throwable $e): string
    {
        return method_exists($e, 'reason') ? $e::class . ' (' . $e->reason() . ')' : $e::class . ': ' . $e->getMessage();
    }
}
