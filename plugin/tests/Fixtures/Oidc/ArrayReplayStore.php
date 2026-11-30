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

namespace GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc;

use GlpiPlugin\Oidcsso\Oidc\Port\ReplayStore;

/** Replay store in memory. */
final class ArrayReplayStore implements ReplayStore
{
    /** @var list<array{int,string,int}> provider, jti, expiry of every accepted identifier */
    public array $accepted = [];

    public function remember(int $providerId, string $jti, int $expiresAt): bool
    {
        foreach ($this->accepted as [$provider, $seen]) {
            if ($provider === $providerId && $seen === $jti) {
                return false;
            }
        }
        $this->accepted[] = [$providerId, $jti, $expiresAt];

        return true;
    }
}
