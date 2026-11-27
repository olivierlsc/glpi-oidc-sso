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

namespace GlpiPlugin\Oidcsso\Identity\Port;

/**
 * GLPI second factor. Implemented by Compat\CoreSecondFactor (glpi-plugin-core), which wraps the
 * final core class Glpi\Security\TOTPManager and detects its rate limiter.
 */
interface SecondFactor
{
    /** TOTPManager::is2FAEnabled() */
    public function isEnabled(int $usersId): bool;

    /**
     * TOTPManager::get2FAEnforcement()
     *
     * @return int 0 optional, 1 mandatory in grace period, 2 mandatory (TOTPManager::ENFORCEMENT_*)
     */
    public function enforcement(int $usersId): int;

    /**
     * Consumes one attempt (TOTPManager::checkMFARateLimit()); false when the core limit is reached.
     * Always true when the core has no limiter (11.0.0 to 11.0.8): PendingLogin::MAX_ATTEMPTS still applies.
     */
    public function consumeAttempt(int $usersId): bool;

    public function verifyTotp(#[\SensitiveParameter] string $code, int $usersId): bool;

    /** Consumes the backup code when it matches. */
    public function verifyBackupCode(#[\SensitiveParameter] string $code, int $usersId): bool;

    /** TOTPManager::clearMFAFailures(); no-op when absent. */
    public function clearFailures(int $usersId): void;
}
