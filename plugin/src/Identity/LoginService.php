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
use GlpiPlugin\Oidcsso\Identity\Internal\AuditLog;
use GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks;
use GlpiPlugin\Oidcsso\Identity\Port\PolicyResolver;
use GlpiPlugin\Oidcsso\Identity\Port\SecondFactor;
use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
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
 * Second factor (ADR 006), per provider policy:
 * - glpi_totp: a user with GLPI 2FA enabled gets a pending login (MfaRequired) and the session is
 *   opened by completeMfa() only; mandatory 2FA not configured is refused (mfa_setup_required);
 *   during the core grace period the user is let in with a warning message;
 * - trust_provider: no GLPI second factor, stated in the GLPI event of the login.
 * There is no other path to Compat::initSession(): no implicit bypass.
 *
 * SSO logins are refused on a read-only database replica (session_failed): links, provisioning
 * and the session registry need writes. Local login stays available.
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

    /** Longest code accepted for verification (TOTP codes have 6 digits, backup codes 16 characters). */
    private const MAX_CODE_LENGTH = 64;

    public function __construct(
        private readonly AccountResolver $accounts,
        private readonly SessionRegistry $sessions,
        private readonly SecondFactor $secondFactor,
        private readonly PolicyResolver $policies,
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
        $identity = $result->identity;
        if ($result->flow->purpose !== FlowPurpose::Login) {
            throw new \LogicException('LoginService only completes login flows.');
        }
        if ($result->flow->providerId !== $identity->providerId || $identity->providerId !== $policy->providerId) {
            throw new \LogicException('The flow, the identity and the policy belong to different providers.');
        }

        // A new login replaces any login waiting for its second factor.
        unset($_SESSION[self::PENDING_SESSION_KEY]);

        $userName = null;
        try {
            if ($this->compat->isReplica()) {
                $this->logger?->warning('SSO login refused: the database is a read-only replica.', ['provider' => $policy->providerId]);
                throw new AccountRefusedException(AccountRefusedException::REASON_SESSION_FAILED);
            }

            $account = $this->accounts->resolve($identity, $policy);
            $user     = $account->user;
            $usersId  = (int) $user->getID();
            $userName = (string) $user->fields['name'];

            $graceWarning = false;
            if ($policy->mfaPolicy === MfaPolicy::GlpiTotp) {
                if ($this->secondFactor->isEnabled($usersId)) {
                    $now = $this->clock->now()->getTimestamp();
                    $_SESSION[self::PENDING_SESSION_KEY] = (new PendingLogin(
                        $usersId,
                        $identity,
                        $result->idToken,
                        $result->flow->returnTo,
                        $account->method,
                        $account->created,
                        0,
                        $now,
                        $now + PendingLogin::LIFETIME,
                    ))->toArray();

                    return new LoginOutcome(LoginStep::MfaRequired, $result->flow->returnTo);
                }
                $enforcement = $this->secondFactor->enforcement($usersId);
                if ($enforcement === 2) { // TOTPManager::ENFORCEMENT_MANDATORY
                    $this->logger?->notice('SSO login refused: mandatory GLPI 2FA not configured.', ['provider' => $policy->providerId, 'users_id' => $usersId]);
                    throw new AccountRefusedException(AccountRefusedException::REASON_MFA_SETUP_REQUIRED);
                }
                $graceWarning = $enforcement === 1; // TOTPManager::ENFORCEMENT_MANDATORY_GRACE_PERIOD
            }

            return $this->openSession(
                $user,
                $identity,
                $result->idToken,
                $result->flow->returnTo,
                $policy->providerName,
                $policy->mfaPolicy === MfaPolicy::TrustProvider,
                $graceWarning,
            );
        } catch (AccountRefusedException $e) {
            $this->auditRefusal($e, $policy->providerName, $userName);
            throw $e;
        }
    }

    /**
     * Pending login read and expiry checked with the clock; SecondFactor::consumeAttempt() (false:
     * rate_limited); code checked. Wrong code: pending login replaced by withFailedAttempt(), dropped
     * at PendingLogin::MAX_ATTEMPTS. Success: clearFailures(), pending login removed, user re-read
     * (deleted, inactive, validity, still linked to the identity, provider still active), session
     * opened as described on the class.
     *
     * A submission without any code is invalid_code and consumes no attempt.
     *
     * @throws AccountRefusedException|MfaFailedException
     */
    public function completeMfa(
        #[\SensitiveParameter] ?string $totpCode,
        #[\SensitiveParameter] ?string $backupCode,
    ): LoginOutcome {
        $pending = $this->readPending();
        if ($pending === null) {
            throw new MfaFailedException(MfaFailedException::REASON_NO_PENDING_LOGIN);
        }
        if (
            $this->clock->now()->getTimestamp() >= $pending->expiresAt
            || $pending->failedAttempts >= PendingLogin::MAX_ATTEMPTS
        ) {
            $this->cancelPendingLogin();
            throw new MfaFailedException(MfaFailedException::REASON_NO_PENDING_LOGIN);
        }

        $totpCode   = self::normaliseCode($totpCode);
        $backupCode = self::normaliseCode($backupCode);
        if ($totpCode === null && $backupCode === null) {
            throw new MfaFailedException(MfaFailedException::REASON_INVALID_CODE);
        }

        $usersId = $pending->usersId;
        $user    = new \User();
        $name    = $user->getFromDB($usersId) ? (string) $user->fields['name'] : (string) $usersId;

        if (!$this->secondFactor->consumeAttempt($usersId)) {
            AuditLog::event(sprintf(
                __('Too many second factor attempts for %1$s after an OpenID Connect login from IP %2$s', 'oidcsso'),
                $name,
                AuditLog::clientIp(),
            ));
            throw new MfaFailedException(MfaFailedException::REASON_RATE_LIMITED);
        }

        if (!$this->verifyCode($usersId, $totpCode, $backupCode)) {
            $next = $pending->withFailedAttempt();
            if ($next->failedAttempts >= PendingLogin::MAX_ATTEMPTS) {
                $this->cancelPendingLogin();
            } else {
                $_SESSION[self::PENDING_SESSION_KEY] = $next->toArray();
            }
            AuditLog::event(sprintf(
                __('Wrong second factor code for %1$s after an OpenID Connect login from IP %2$s', 'oidcsso'),
                $name,
                AuditLog::clientIp(),
            ));
            throw new MfaFailedException(MfaFailedException::REASON_INVALID_CODE);
        }

        $this->secondFactor->clearFailures($usersId);
        $this->cancelPendingLogin();

        $identity     = $pending->identity;
        $providerName = $this->activeProviderName($identity->providerId);
        try {
            if ($providerName === null) {
                $this->logger?->notice('SSO login refused after the second factor: provider removed or inactive.', ['provider' => $identity->providerId]);
                throw new AccountRefusedException(AccountRefusedException::REASON_SESSION_FAILED);
            }
            if ($this->compat->isReplica()) {
                throw new AccountRefusedException(AccountRefusedException::REASON_SESSION_FAILED);
            }
            $user = new \User();
            if (!$user->getFromDB($usersId) || (int) $user->fields['is_deleted'] !== 0) {
                throw new AccountRefusedException(AccountRefusedException::REASON_DELETED);
            }
            if ((int) $user->fields['is_active'] !== 1) {
                throw new AccountRefusedException(AccountRefusedException::REASON_INACTIVE);
            }
            if (!AccountResolver::isWithinValidity($user->fields)) {
                throw new AccountRefusedException(AccountRefusedException::REASON_OUT_OF_VALIDITY);
            }
            if ((new IdentityLinks($this->clock))->findUserId($identity->issuer, $identity->subject) !== $usersId) {
                throw new AccountRefusedException(AccountRefusedException::REASON_NOT_LINKED);
            }

            return $this->openSession(
                $user,
                $identity,
                $pending->idToken,
                $pending->returnTo,
                $providerName,
                false,
                false,
            );
        } catch (AccountRefusedException $e) {
            $this->auditRefusal($e, $providerName ?? ('#' . $identity->providerId), $name);
            throw $e;
        }
    }

    public function hasPendingLogin(): bool
    {
        $pending = $this->readPending();
        if ($pending === null) {
            return false;
        }
        if (
            $this->clock->now()->getTimestamp() >= $pending->expiresAt
            || $pending->failedAttempts >= PendingLogin::MAX_ATTEMPTS
        ) {
            $this->cancelPendingLogin();

            return false;
        }

        return true;
    }

    public function cancelPendingLogin(): void
    {
        unset($_SESSION[self::PENDING_SESSION_KEY]);
    }

    /**
     * Opens the GLPI session and records the OIDC session.
     *
     * @throws AccountRefusedException
     */
    private function openSession(
        \User $user,
        VerifiedIdentity $identity,
        #[\SensitiveParameter] string $idToken,
        string $returnTo,
        string $providerName,
        bool $secondFactorDelegated,
        bool $graceWarning,
    ): LoginOutcome {
        global $DB;

        $usersId = (int) $user->getID();

        // Remember me is never set for SSO logins, and an existing cookie would make GLPI 12 reuse
        // its session UID (ADR 009).
        $this->compat->clearRememberMeCookie();

        $auth = $this->compat->createExternalAuth($user);
        $this->compat->initSession($auth);

        $loggedIn = $auth->auth_succeded === true
            && (int) \Session::getLoginUserID() === $usersId
            && \Session::getCurrentInterface() !== false;
        if (!$loggedIn) {
            $reason = (int) ($_SESSION['glpiID'] ?? 0) === $usersId && \Session::getCurrentInterface() === false
                ? AccountRefusedException::REASON_NO_PROFILE
                : AccountRefusedException::REASON_SESSION_FAILED;
            $this->logger?->warning('GLPI session not opened: ' . implode('; ', array_map('strval', $auth->getErrors())), [
                'users_id' => $usersId,
                'reason'   => $reason,
            ]);
            \Session::destroy();
            throw new AccountRefusedException($reason);
        }

        try {
            $reference = $this->sessions->register($usersId, $identity, $this->compat->coreLoginSessionUid());
        } catch (\Throwable $e) {
            $this->logger?->error('OIDC session not recorded: ' . $e->getMessage(), ['users_id' => $usersId]);
            \Session::destroy();
            throw new AccountRefusedException(AccountRefusedException::REASON_SESSION_FAILED, '', $e);
        }

        $_SESSION[self::SESSION_KEY] = [
            'provider_id'  => $identity->providerId,
            'session_ref'  => $reference,
            'issuer'       => $identity->issuer,
            'sub'          => $identity->subject,
            'sid'          => $identity->sessionId,
            'id_token'     => $idToken,
            'auth_time'    => $identity->authTime,
            'logged_in_at' => $this->clock->now()->getTimestamp(),
        ];

        // Bookkeeping: a failure here must not undo an open session.
        try {
            (new IdentityLinks($this->clock))->touch($identity->issuer, $identity->subject);
            $user->update(['id' => $usersId, 'last_login' => $_SESSION['glpi_currenttime'] ?? date('Y-m-d H:i:s')]);
            $DB->setTimezoneForUser($user);
        } catch (\Throwable $e) {
            $this->logger?->warning('Login bookkeeping failed: ' . $e->getMessage(), ['users_id' => $usersId]);
        }

        if ($graceWarning) {
            \Session::addMessageAfterRedirect(
                __s('Two-factor authentication is mandatory for your account: set it up from your preferences before the end of the grace period.', 'oidcsso'),
                false,
                WARNING,
            );
        }

        $message = $secondFactorDelegated
            ? __('%1$s logged in with OpenID Connect provider %2$s from IP %3$s (second factor delegated to the provider)', 'oidcsso')
            : __('%1$s logged in with OpenID Connect provider %2$s from IP %3$s', 'oidcsso');
        AuditLog::event(sprintf($message, (string) $user->fields['name'], $providerName, AuditLog::clientIp()));
        $this->logger?->info('SSO login.', [
            'provider'      => $identity->providerId,
            'users_id'      => $usersId,
            'second_factor' => $secondFactorDelegated ? 'provider' : 'glpi',
        ]);

        return new LoginOutcome(LoginStep::Done, $returnTo);
    }

    /** Pending login, or null; malformed data is removed and logged (architecture §4.6). */
    private function readPending(): ?PendingLogin
    {
        if (!array_key_exists(self::PENDING_SESSION_KEY, $_SESSION ?? [])) {
            return null;
        }
        $data = $_SESSION[self::PENDING_SESSION_KEY];
        try {
            if (!is_array($data)) {
                throw new \UnexpectedValueException('Stored pending login is not an array.');
            }

            return PendingLogin::fromArray($data);
        } catch (\UnexpectedValueException $e) {
            $this->cancelPendingLogin();
            // The message names the faulty key, never its value.
            $this->logger?->warning('Unreadable pending login discarded: ' . $e->getMessage());

            return null;
        }
    }

    private function verifyCode(
        int $usersId,
        #[\SensitiveParameter] ?string $totpCode,
        #[\SensitiveParameter] ?string $backupCode,
    ): bool {
        $code = $totpCode ?? $backupCode;
        if ($code === null || strlen($code) > self::MAX_CODE_LENGTH) {
            return false;
        }
        try {
            return $totpCode !== null
                ? $this->secondFactor->verifyTotp($totpCode, $usersId)
                : $this->secondFactor->verifyBackupCode($code, $usersId);
        } catch (\Throwable $e) {
            // E.g. an unreadable 2FA configuration: a failed attempt, never a success.
            $this->logger?->error('Second factor verification failed: ' . $e::class, ['users_id' => $usersId]);

            return false;
        }
    }

    private static function normaliseCode(#[\SensitiveParameter] ?string $code): ?string
    {
        if ($code === null) {
            return null;
        }
        $code = trim($code);

        return $code === '' ? null : $code;
    }

    /** Name of the provider when it still exists and is active (PolicyResolver, ADR 015). */
    private function activeProviderName(int $providerId): ?string
    {
        try {
            return $this->policies->get($providerId)->providerName;
        } catch (UnknownProviderException) {
            return null;
        }
    }

    private function auditRefusal(AccountRefusedException $e, string $providerName, ?string $userName): void
    {
        try {
            $message = $userName !== null
                ? sprintf(
                    __('OpenID Connect login refused for %1$s (provider %2$s, reason %3$s) from IP %4$s', 'oidcsso'),
                    $userName,
                    $providerName,
                    $e->reason(),
                    AuditLog::clientIp(),
                )
                : sprintf(
                    __('OpenID Connect login refused (provider %1$s, reason %2$s) from IP %3$s', 'oidcsso'),
                    $providerName,
                    $e->reason(),
                    AuditLog::clientIp(),
                );
            AuditLog::event($message);
        } catch (\Throwable $logError) {
            // The refusal is what the caller needs; the audit failure is only logged.
            $this->logger?->error('GLPI event not recorded: ' . $logError->getMessage());
        }
    }
}
