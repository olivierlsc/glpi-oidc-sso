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

namespace GlpiPlugin\Oidcsso\Oidc\Port;

/**
 * Seen logout token identifiers (implemented by Storage\DbReplayStore).
 */
interface ReplayStore
{
    /**
     * Records (providerId, jti) until $expiresAt (Unix time).
     *
     * @return bool false when (providerId, jti) was already recorded and is not expired
     */
    public function remember(int $providerId, string $jti, int $expiresAt): bool;
}
