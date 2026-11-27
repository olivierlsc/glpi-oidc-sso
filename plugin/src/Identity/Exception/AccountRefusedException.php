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
 * The identity was verified by the OP but no GLPI session may be opened for it.
 *
 * reason() is one of the REASON_* codes: stable, safe to log and to show to the user as a reference.
 * The message is for logs only; it must never contain a token, a code, a secret nor a raw claim value.
 * Controllers map this exception to the plugin error page with HTTP 403.
 */
final class AccountRefusedException extends \RuntimeException
{
    /** No link and neither first link nor provisioning applies. */
    public const REASON_NOT_LINKED = 'not_linked';
    /** First link by e-mail or username found more than one candidate. */
    public const REASON_AMBIGUOUS_MATCH = 'ambiguous_match';
    /** First link candidate is privileged and link_privileged is off (ADR 004). */
    public const REASON_PRIVILEGED_LINK_REFUSED = 'privileged_link_refused';
    /** Candidate is already linked to another identity of the same issuer. */
    public const REASON_ALREADY_LINKED = 'already_linked';
    /** Provisioning refused: a user (any authtype, deleted included) already has that name (ADR 005). */
    public const REASON_USERNAME_TAKEN = 'username_taken';
    /** A required claim is missing, has a wrong type, or a value out of bounds. */
    public const REASON_INVALID_CLAIM = 'invalid_claim';
    public const REASON_DELETED = 'deleted';
    public const REASON_INACTIVE = 'inactive';
    /** Outside begin_date / end_date. */
    public const REASON_OUT_OF_VALIDITY = 'out_of_validity';
    /** An authorization rule returned _deny_login or _stop_import. */
    public const REASON_DENIED_BY_RULE = 'denied_by_rule';
    /** No profile: no interface after Session::init() for the expected user. */
    public const REASON_NO_PROFILE = 'no_profile';
    /** GLPI 2FA is mandatory for the user but not configured (ADR 006). */
    public const REASON_MFA_SETUP_REQUIRED = 'mfa_setup_required';
    /** Unknown identity and provision_users is off. */
    public const REASON_PROVISIONING_DISABLED = 'provisioning_disabled';
    /** Session::init() failed for another cause than "no interface"; the session was destroyed (ADR 014). */
    public const REASON_SESSION_FAILED = 'session_failed';

    /**
     * Closed list (architecture §5.4); a new code is an architect change.
     *
     * @var list<string>
     */
    public const REASONS = [
        self::REASON_NOT_LINKED,
        self::REASON_AMBIGUOUS_MATCH,
        self::REASON_PRIVILEGED_LINK_REFUSED,
        self::REASON_ALREADY_LINKED,
        self::REASON_USERNAME_TAKEN,
        self::REASON_INVALID_CLAIM,
        self::REASON_DELETED,
        self::REASON_INACTIVE,
        self::REASON_OUT_OF_VALIDITY,
        self::REASON_DENIED_BY_RULE,
        self::REASON_NO_PROFILE,
        self::REASON_MFA_SETUP_REQUIRED,
        self::REASON_PROVISIONING_DISABLED,
        self::REASON_SESSION_FAILED,
    ];

    private readonly string $reason;

    /**
     * @throws \InvalidArgumentException when $reason is not one of self::REASONS (programming error)
     */
    public function __construct(string $reason, string $message = '', ?\Throwable $previous = null)
    {
        if (!in_array($reason, self::REASONS, true)) {
            throw new \InvalidArgumentException('Unknown account refusal reason.', 0, $previous);
        }
        $this->reason = $reason;
        parent::__construct(
            $message !== '' ? $message : 'Account refused: ' . $reason,
            0,
            $previous,
        );
    }

    public function reason(): string
    {
        return $this->reason;
    }
}
