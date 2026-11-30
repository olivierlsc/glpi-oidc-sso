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

namespace GlpiPlugin\Oidcsso\Tests\Fixtures\Identity;

use GlpiPlugin\Oidcsso\Identity\Port\SecondFactor;

/** SecondFactor with scripted answers and a record of the calls. */
final class FakeSecondFactor implements SecondFactor
{
    public bool $enabled = false;

    /** 0 optional, 1 mandatory in grace period, 2 mandatory. */
    public int $enforcement = 0;

    public bool $attemptsAllowed = true;

    public string $validTotp = '123456';

    public string $validBackup = 'backup-code-1';

    public ?\Throwable $verifyFails = null;

    /** @var list<string> */
    public array $verified = [];

    public int $consumed = 0;

    public int $cleared = 0;

    public function isEnabled(int $usersId): bool
    {
        return $this->enabled;
    }

    public function enforcement(int $usersId): int
    {
        return $this->enforcement;
    }

    public function consumeAttempt(int $usersId): bool
    {
        ++$this->consumed;

        return $this->attemptsAllowed;
    }

    public function verifyTotp(string $code, int $usersId): bool
    {
        $this->verified[] = 'totp:' . $code;
        if ($this->verifyFails !== null) {
            throw $this->verifyFails;
        }

        return hash_equals($this->validTotp, $code);
    }

    public function verifyBackupCode(string $code, int $usersId): bool
    {
        $this->verified[] = 'backup:' . $code;
        if ($this->verifyFails !== null) {
            throw $this->verifyFails;
        }
        if (hash_equals($this->validBackup, $code)) {
            $this->validBackup = '';

            return true;
        }

        return false;
    }

    public function clearFailures(int $usersId): void
    {
        ++$this->cleared;
    }
}
