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

namespace GlpiPlugin\Oidcsso\Compat;

use Glpi\Exception\AuthenticationFailedException;
use Glpi\Security\TOTPManager;
use GlpiPlugin\Oidcsso\Identity\Port\SecondFactor;

/**
 * GLPI second factor, on top of the core TOTPManager.
 */
final class CoreSecondFactor implements SecondFactor
{
    private readonly TOTPManager $totp;

    public function __construct()
    {
        $this->totp = new TOTPManager();
    }

    public function isEnabled(int $usersId): bool
    {
        return $this->totp->is2FAEnabled($usersId);
    }

    public function enforcement(int $usersId): int
    {
        return $this->totp->get2FAEnforcement($usersId);
    }

    public function consumeAttempt(int $usersId): bool
    {
        // The core rate limiter does not exist in the first GLPI 11.0 releases.
        if (!method_exists($this->totp, 'checkMFARateLimit')) {
            return true;
        }
        try {
            $this->totp->checkMFARateLimit($usersId);
        } catch (AuthenticationFailedException) {
            return false;
        }

        return true;
    }

    public function verifyTotp(#[\SensitiveParameter] string $code, int $usersId): bool
    {
        // The core method expects an account with a secret.
        return $this->totp->is2FAEnabled($usersId) && $this->totp->verifyCodeForUser($code, $usersId);
    }

    public function verifyBackupCode(#[\SensitiveParameter] string $code, int $usersId): bool
    {
        return $this->totp->verifyBackupCodeForUser($code, $usersId);
    }

    public function clearFailures(int $usersId): void
    {
        if (method_exists($this->totp, 'clearMFAFailures')) {
            $this->totp->clearMFAFailures($usersId);
        }
    }
}
