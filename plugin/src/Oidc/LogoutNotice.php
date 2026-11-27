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

namespace GlpiPlugin\Oidcsso\Oidc;

/**
 * Validated back-channel logout token (Back-Channel Logout 1.0 §2.4): at least one of
 * $subject and $sessionId is non-null.
 */
final readonly class LogoutNotice
{
    public function __construct(
        public int $providerId,
        public string $issuer,
        public ?string $subject,
        public ?string $sessionId,
        public string $jti,
    ) {
    }
}
