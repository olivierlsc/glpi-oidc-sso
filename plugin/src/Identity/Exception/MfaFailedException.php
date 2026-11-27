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

namespace GlpiPlugin\Oidcsso\Identity\Exception;

/**
 * The second factor step of an SSO login failed (ADR 006, ADR 014).
 *
 * invalid_code and rate_limited keep the pending login (prompt shown again, HTTP 200);
 * no_pending_login means nothing is kept (error page with a retry link, HTTP 400).
 *
 * reason() is one of the REASON_* codes. The message never contains the submitted code.
 */
final class MfaFailedException extends \RuntimeException
{
    /** Wrong or missing TOTP / backup code. */
    public const REASON_INVALID_CODE = 'invalid_code';
    /** Core TOTPManager rate limit reached (SecondFactor::consumeAttempt() returned false). */
    public const REASON_RATE_LIMITED = 'rate_limited';
    /** Pending login absent, expired, unreadable, or dropped after PendingLogin::MAX_ATTEMPTS. */
    public const REASON_NO_PENDING_LOGIN = 'no_pending_login';

    /**
     * Closed list (architecture §5.4); a new code is an architect change.
     *
     * @var list<string>
     */
    public const REASONS = [
        self::REASON_INVALID_CODE,
        self::REASON_RATE_LIMITED,
        self::REASON_NO_PENDING_LOGIN,
    ];

    private readonly string $reason;

    /**
     * @throws \InvalidArgumentException when $reason is not one of self::REASONS (programming error)
     */
    public function __construct(string $reason, string $message = '', ?\Throwable $previous = null)
    {
        if (!in_array($reason, self::REASONS, true)) {
            throw new \InvalidArgumentException('Unknown MFA failure reason.', 0, $previous);
        }
        $this->reason = $reason;
        parent::__construct(
            $message !== '' ? $message : 'Second factor refused: ' . $reason,
            0,
            $previous,
        );
    }

    public function reason(): string
    {
        return $this->reason;
    }
}
