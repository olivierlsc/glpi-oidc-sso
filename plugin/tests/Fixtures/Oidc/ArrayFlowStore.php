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

use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\Port\FlowStore;

/** Flows in memory with the contract of SessionFlowStore: single use, expiry left to the caller. */
final class ArrayFlowStore implements FlowStore
{
    /** @var array<string,AuthorizationFlow> */
    public array $flows = [];

    public function save(string $stateHash, AuthorizationFlow $flow): void
    {
        $this->flows[$stateHash] = $flow;
    }

    public function take(string $stateHash): ?AuthorizationFlow
    {
        $flow = $this->flows[$stateHash] ?? null;
        unset($this->flows[$stateHash]);

        return $flow;
    }
}
