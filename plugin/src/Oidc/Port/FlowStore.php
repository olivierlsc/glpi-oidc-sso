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

use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;

/**
 * Pending flows, bound to the browser session (implemented by Storage\SessionFlowStore).
 *
 * $stateHash is the lower-case hex sha256 of the state; the state itself is never stored.
 */
interface FlowStore
{
    public function save(string $stateHash, AuthorizationFlow $flow): void;

    /**
     * Returns and deletes the flow (null when unknown or expired). Deletion happens before any
     * check, so a state is single use even when the callback fails.
     */
    public function take(string $stateHash): ?AuthorizationFlow;
}
