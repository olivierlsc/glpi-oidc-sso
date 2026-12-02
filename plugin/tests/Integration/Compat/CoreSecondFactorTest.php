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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Compat;

use Glpi\Security\TOTPManager;
use GlpiPlugin\Oidcsso\Compat\CoreSecondFactor;
use GlpiPlugin\Oidcsso\Identity\Port\SecondFactor;
use GlpiPlugin\Oidcsso\Tests\Integration\IntegrationTestCase;

/**
 * Second factor adapter on the core TOTPManager. The rate limiter lives in the GLPI cache, outside
 * the rolled back transaction: it is reset for the test user at the end.
 */
final class CoreSecondFactorTest extends IntegrationTestCase
{
    private CoreSecondFactor $secondFactor;

    private TOTPManager $totp;

    private int $usersId;

    /** Plain array on GLPI 11, ArrayAccess object on GLPI 12. */
    private mixed $configuration;

    protected function setUp(): void
    {
        global $CFG_GLPI;

        parent::setUp();
        // An object must be cloned, or the snapshot would follow the changes made by the test.
        $this->configuration = is_object($CFG_GLPI) ? clone $CFG_GLPI : $CFG_GLPI;
        $this->secondFactor  = new CoreSecondFactor();
        $this->totp          = new TOTPManager();
        $this->usersId       = (int) (new \User())->add(['name' => 'phpunit-2fa-' . uniqid()]);
        $this->assertGreaterThan(0, $this->usersId);
        $this->secondFactor->clearFailures($this->usersId);
    }

    protected function tearDown(): void
    {
        global $CFG_GLPI;

        $this->secondFactor->clearFailures($this->usersId);
        $CFG_GLPI = $this->configuration;
        parent::tearDown();
    }

    /** @return array{string, list<string>} current TOTP code and backup codes */
    private function enable(): array
    {
        $secret = $this->totp->createSecret();
        $this->totp->setSecretForUser($this->usersId, $secret);
        $codes  = $this->totp->regenerateBackupCodes($this->usersId);
        $engine = (new \ReflectionMethod($this->totp, 'getTwoFactorAuth'))->invoke($this->totp);

        return [$engine->getCode($secret), array_values($codes)];
    }

    public function testItImplementsTheIdentityPort(): void
    {
        $this->assertInstanceOf(SecondFactor::class, $this->secondFactor);
    }

    public function testNothingIsAcceptedForAUserWithoutSecondFactor(): void
    {
        $this->assertFalse($this->secondFactor->isEnabled($this->usersId));
        $this->assertFalse($this->secondFactor->verifyTotp('000000', $this->usersId));
        $this->assertFalse($this->secondFactor->verifyTotp('', $this->usersId));
        $this->assertFalse($this->secondFactor->verifyBackupCode('', $this->usersId));
    }

    public function testOnlyTheCurrentTotpCodeIsAccepted(): void
    {
        [$code] = $this->enable();
        $wrong  = str_pad((string) (((int) $code + 500000) % 1000000), 6, '0', STR_PAD_LEFT);

        $this->assertTrue($this->secondFactor->isEnabled($this->usersId));
        $this->assertTrue($this->secondFactor->verifyTotp($code, $this->usersId));
        $this->assertFalse($this->secondFactor->verifyTotp($wrong, $this->usersId));
        $this->assertFalse($this->secondFactor->verifyTotp('', $this->usersId));
    }

    public function testABackupCodeWorksOnce(): void
    {
        [, $codes] = $this->enable();

        $this->assertFalse($this->secondFactor->verifyBackupCode('not-a-backup-code', $this->usersId));
        $this->assertTrue($this->secondFactor->verifyBackupCode($codes[0], $this->usersId));
        $this->assertFalse($this->secondFactor->verifyBackupCode($codes[0], $this->usersId));
    }

    public function testTheEnforcementLevelComesFromTheCore(): void
    {
        global $CFG_GLPI;

        $CFG_GLPI['2fa_enforced'] = 0;
        $this->assertSame(TOTPManager::ENFORCEMENT_OPTIONAL, $this->secondFactor->enforcement($this->usersId));

        $CFG_GLPI['2fa_enforced']                = 1;
        $CFG_GLPI['2fa_grace_days']              = 0;
        $CFG_GLPI['2fa_grace_date_start']        = null;
        $this->assertSame(TOTPManager::ENFORCEMENT_MANDATORY, $this->secondFactor->enforcement($this->usersId));
    }

    public function testAttemptsAreLimitedWhenTheCoreHasALimiter(): void
    {
        if (!method_exists(TOTPManager::class, 'checkMFARateLimit')) {
            // GLPI 11.0.0 to 11.0.8: every attempt is allowed.
            for ($i = 0; $i < 20; ++$i) {
                $this->assertTrue($this->secondFactor->consumeAttempt($this->usersId));
            }
            return;
        }

        for ($i = 1; $i <= TOTPManager::MFA_MAX_ATTEMPTS; ++$i) {
            $this->assertTrue($this->secondFactor->consumeAttempt($this->usersId), "attempt $i");
        }
        $this->assertFalse($this->secondFactor->consumeAttempt($this->usersId));
        $this->assertFalse($this->secondFactor->consumeAttempt($this->usersId));

        $this->secondFactor->clearFailures($this->usersId);
        $this->assertTrue($this->secondFactor->consumeAttempt($this->usersId));
    }
}
