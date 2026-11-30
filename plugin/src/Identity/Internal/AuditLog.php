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

namespace GlpiPlugin\Oidcsso\Identity\Internal;

use Glpi\Event;

/**
 * GLPI events of the identity layer (spec §8): service "login", level 3, like the core login
 * events. Messages carry user names, provider names, reason codes and IP addresses only: never a
 * token, a code, a secret nor a raw claim value.
 *
 * Internal to the identity layer.
 */
final class AuditLog
{
    private const LEVEL = 3;

    public static function event(string $message): void
    {
        // Event::log() dates the event from the session; the session may just have been destroyed.
        if (!isset($_SESSION['glpi_currenttime'])) {
            $_SESSION['glpi_currenttime'] = date('Y-m-d H:i:s');
        }
        Event::log(0, 'system', self::LEVEL, 'login', $message);
    }

    /** User history entry (simple message), as the core does for authentication changes. */
    public static function userHistory(int $usersId, string $message): void
    {
        if (!isset($_SESSION['glpi_currenttime'])) {
            $_SESSION['glpi_currenttime'] = date('Y-m-d H:i:s');
        }
        \Log::history($usersId, \User::class, [0, '', $message], '', \Log::HISTORY_LOG_SIMPLE_MESSAGE);
    }

    /**
     * Client address as seen by the HTTP kernel (trusted proxies applied), the same source as the
     * GLPI 12 login events; REMOTE_ADDR otherwise. Never the raw X-Forwarded-For header.
     */
    public static function clientIp(): string
    {
        global $kernel;

        $ip = null;
        try {
            if (is_object($kernel) && method_exists($kernel, 'getMainRequest')) {
                $ip = $kernel->getMainRequest()->getClientIp();
            }
        } catch (\Throwable) {
            // Conflicting forwarded headers, or no request (command line).
            $ip = null;
        }
        if (!is_string($ip) || $ip === '') {
            $ip = $_SERVER['REMOTE_ADDR'] ?? '';
        }

        return is_string($ip) && $ip !== '' ? $ip : '-';
    }
}
