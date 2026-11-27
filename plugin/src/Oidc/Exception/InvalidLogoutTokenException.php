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
 * Back-channel logout token rejected (Back-Channel Logout 1.0 §2.6). Besides the reasons below,
 * the token reasons of InvalidTokenException apply (see fromTokenFailure()).
 */
final class InvalidLogoutTokenException extends OidcException
{
    public const EVENTS = 'events';
    public const NONCE_PRESENT = 'nonce_present';
    public const NO_SUB_OR_SID = 'no_sub_or_sid';
    public const JTI_MISSING = 'jti_missing';
    public const REPLAY = 'replay';

    /** Keeps the reason of a signature, header or claim failure. */
    public static function fromTokenFailure(InvalidTokenException $failure): self
    {
        return new self($failure->reason(), $failure->getMessage(), $failure);
    }
}
