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

use Glpi\Security\SessionTracker;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;

/**
 * GLPI 12.x. Only loaded on GLPI 12 (see CompatFactory).
 */
final class Glpi12Compat extends AbstractGlpiCompat
{
    public function httpClient(): HttpClient
    {
        return new CoreHttpClient();
    }

    public function createExternalAuth(\User $user): \Auth
    {
        $auth = parent::createExternalAuth($user);
        $auth->setAuthType(\Auth::EXTERNAL);

        return $auth;
    }

    public function clearRememberMeCookie(): void
    {
        // The core setter is private on GLPI 12. The entry must also leave $_COOKIE, because
        // Session::init() reuses the session identifier it finds there.
        $name = \Auth::getRememberMeCookieName();
        if (!isset($_COOKIE[$name])) {
            return;
        }
        setcookie($name, '', [
            'expires'  => time() - 3600,
            'path'     => (string) ini_get('session.cookie_path'),
            'domain'   => (string) ini_get('session.cookie_domain'),
            'secure'   => filter_var(ini_get('session.cookie_secure'), FILTER_VALIDATE_BOOLEAN),
            'httponly' => true,
        ]);
        unset($_COOKIE[$name]);
    }

    public function coreLoginSessionUid(): ?string
    {
        return \Session::getLoginSessionUID();
    }

    public function revokeCoreSession(string $uid): void
    {
        // The "user" reason is the one accepted on a read-only replica.
        SessionTracker::revokeSession($uid, SessionTracker::REVOKE_REASON_USER);
    }

    public function isReplica(): bool
    {
        global $DB;

        // isSlave() is deprecated on GLPI 12.
        return $DB->isReplica();
    }

    public function csrfToken(): string
    {
        // GLPI 12 checks request headers instead; its token getter is deprecated.
        return '';
    }

    public function checkReAuthentication(string $itemtype): void
    {
        $itemtype::checkReAuthenticationOrRedirect();
    }
}
