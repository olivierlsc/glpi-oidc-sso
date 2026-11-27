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

namespace GlpiPlugin\Oidcsso\Oidc\Exception;

/**
 * Base of every protocol failure raised by the Oidc layer.
 *
 * reason() is a stable code (lower-case letters, digits and "_", at most 64 characters), safe to
 * log and to show to the user as a reference. The message is for logs only and must never contain
 * an authorization code, a token, a secret, a code verifier, a state or a nonce.
 */
abstract class OidcException extends \RuntimeException
{
    /** Used when a caller passes a reason that does not match the allowed pattern. */
    public const UNSPECIFIED = 'unspecified';

    private const REASON_PATTERN = '/^[a-z0-9_]{1,64}$/D';

    private readonly string $reason;

    public function __construct(string $reason, string $message = '', ?\Throwable $previous = null)
    {
        $this->reason = preg_match(self::REASON_PATTERN, $reason) === 1 ? $reason : self::UNSPECIFIED;
        parent::__construct(
            $message !== '' ? $message : 'OpenID Connect failure: ' . $this->reason,
            0,
            $previous,
        );
    }

    final public function reason(): string
    {
        return $this->reason;
    }
}
