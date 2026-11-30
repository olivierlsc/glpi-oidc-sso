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
     * Returns and deletes the flow; null only when unknown or unreadable. An expired flow is
     * returned (and deleted): OidcClient checks expiresAt with its clock and raises
     * state_expired (ADR 014, 18). Deletion happens before any check, so a state is single use
     * even when the callback fails. save() may prune expired entries.
     */
    public function take(string $stateHash): ?AuthorizationFlow;
}
