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
use GlpiPlugin\Oidcsso\Identity\Exception\AccountRefusedException;
use GlpiPlugin\Oidcsso\Identity\Exception\MfaFailedException;
use GlpiPlugin\Oidcsso\Identity\Port\SecondFactor;
use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

/**
 * Opens the GLPI session for a verified identity (ADR 006, ADR 009, ADR 014; architecture §5.5).
 *
 * Users that are deleted, inactive or outside their validity dates are refused before
 * Compat::initSession(). Any remember-me cookie is cleared first and none is set.
 * Session::init() regenerates the session id and wipes the session, so the plugin data below is
 * written after it.
 *
 * After Compat::initSession($auth) the session is open only when $auth->auth_succeded === true,
 * (int) Session::getLoginUserID() === the expected user and Session::getCurrentInterface() !== false.
 * Otherwise: reason no_profile when $_SESSION['glpiID'] is the expected user without interface,
 * session_failed in every other case; implode('; ', $auth->getErrors()) is logged (getErr() does not
 * exist in GLPI 12); Session::destroy() is called (the core leaves glpiID after "no interface");
 * then AccountRefusedException is thrown.
 *
 * A malformed pending login is removed and logged: hasPendingLogin() returns false and
 * completeMfa() throws no_pending_login.
 */
final class LoginService
{
    /** Session data of an OIDC session, written after Session::init(). */
    public const SESSION_KEY = 'plugin_oidcsso';

    /** Keys of $_SESSION[self::SESSION_KEY]. */
    public const SESSION_FIELDS = [
        'provider_id', 'session_ref', 'issuer', 'sub', 'sid', 'id_token', 'auth_time', 'logged_in_at',
    ];

    /** PendingLogin::toArray(), written before Session::init(). */
    public const PENDING_SESSION_KEY = 'plugin_oidcsso_pending';

    public function __construct(
        private readonly AccountResolver $accounts,
        private readonly SessionRegistry $sessions,
        private readonly SecondFactor $secondFactor,
        private readonly GlpiCompat $compat,
        private readonly ClockInterface $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * Resolves the account, applies the MFA policy, opens the session (Compat::initSession)
     * or stores a PendingLogin for MfaController.
     *
     * @throws AccountRefusedException
     */
    public function login(AuthenticationResult $result, ProviderPolicy $policy): LoginOutcome
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Pending login read and expiry checked with the clock; SecondFactor::consumeAttempt() (false:
     * rate_limited); code checked. Wrong code: pending login replaced by withFailedAttempt(), dropped
     * at PendingLogin::MAX_ATTEMPTS. Success: clearFailures(), pending login removed, user re-read
     * (deleted, inactive, validity), session opened as described on the class.
     *
     * @throws AccountRefusedException|MfaFailedException
     */
    public function completeMfa(
        #[\SensitiveParameter] ?string $totpCode,
        #[\SensitiveParameter] ?string $backupCode,
    ): LoginOutcome {
        throw new \LogicException('not implemented');
    }

    public function hasPendingLogin(): bool
    {
        throw new \LogicException('not implemented');
    }

    public function cancelPendingLogin(): void
    {
        throw new \LogicException('not implemented');
    }
}
