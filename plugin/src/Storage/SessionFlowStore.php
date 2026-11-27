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

namespace GlpiPlugin\Oidcsso\Storage;

use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\Port\FlowStore;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

/**
 * Pending authorization flows, kept in the PHP session so that a flow is bound to the browser
 * that started it. At most MAX_FLOWS are kept; the oldest is dropped first.
 *
 * Only usable on stateful requests: the session must be open and written at the end of the request.
 */
final class SessionFlowStore implements FlowStore
{
    public const SESSION_KEY = 'plugin_oidcsso_flows';
    public const MAX_FLOWS   = 5;

    public function __construct(
        private readonly ClockInterface $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    public function save(string $stateHash, AuthorizationFlow $flow): void
    {
        $flows = $this->flows();
        unset($flows[$stateHash]);

        // Expired flows leave first, so that they never push a pending one out.
        $now   = $this->clock->now()->getTimestamp();
        $flows = array_filter(
            $flows,
            static fn (mixed $data): bool => is_array($data)
                && is_int($data['expires_at'] ?? null)
                && $data['expires_at'] > $now,
        );

        $flows               = array_slice($flows, -(self::MAX_FLOWS - 1), null, true);
        $flows[$stateHash]   = $flow->toArray();
        $_SESSION[self::SESSION_KEY] = $flows;
    }

    public function take(string $stateHash): ?AuthorizationFlow
    {
        $flows = $this->flows();
        if (!array_key_exists($stateHash, $flows)) {
            return null;
        }
        $data = $flows[$stateHash];

        // Removed before any check: a state is single use even when the callback fails.
        unset($flows[$stateHash]);
        $_SESSION[self::SESSION_KEY] = $flows;

        try {
            if (!is_array($data)) {
                throw new \UnexpectedValueException('Stored flow is not an array.');
            }
            $flow = AuthorizationFlow::fromArray($data);
        } catch (\UnexpectedValueException $e) {
            // The message names the faulty key, never its value.
            $this->logger?->warning('Unreadable authorization flow discarded: ' . $e->getMessage());
            return null;
        }

        // Expiry is checked by the caller, which tells an expired flow from an unknown one.
        return $flow;
    }

    /** @return array<mixed> */
    private function flows(): array
    {
        $flows = $_SESSION[self::SESSION_KEY] ?? [];

        return is_array($flows) ? $flows : [];
    }
}
