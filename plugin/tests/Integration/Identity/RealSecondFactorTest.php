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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Identity;

use Glpi\Security\TOTPManager;
use GlpiPlugin\Oidcsso\Compat\CoreSecondFactor;
use GlpiPlugin\Oidcsso\Identity\AccountResolver;
use GlpiPlugin\Oidcsso\Identity\Exception\MfaFailedException;
use GlpiPlugin\Oidcsso\Identity\LoginService;
use GlpiPlugin\Oidcsso\Identity\LoginStep;
use GlpiPlugin\Oidcsso\Identity\PendingLogin;

/** The login service with the real GLPI second factor (TOTP and backup codes of the core). */
final class RealSecondFactorTest extends SessionTestCase
{
    private CoreSecondFactor $core;

    private TOTPManager $totp;

    private \User $user;

    /** @var list<string> */
    private array $backupCodes;

    private string $secret;

    protected function setUp(): void
    {
        parent::setUp();
        $this->core  = new CoreSecondFactor();
        $this->totp  = new TOTPManager();
        $this->login = new LoginService(
            new AccountResolver($this->clock, $this->logger),
            $this->registry,
            $this->core,
            $this->policies,
            $this->compat,
            $this->clock,
            $this->logger,
        );
        $this->user   = $this->loginUser();
        $this->secret = $this->totp->createSecret();
        $this->totp->setSecretForUser((int) $this->user->getID(), $this->secret);
        $this->backupCodes = array_values($this->totp->regenerateBackupCodes((int) $this->user->getID()));
        $this->core->clearFailures((int) $this->user->getID());
        $this->link($this->user, 'sub-1');
    }

    protected function tearDown(): void
    {
        $this->core->clearFailures((int) $this->user->getID());
        parent::tearDown();
    }

    private function code(): string
    {
        $engine = (new \ReflectionMethod($this->totp, 'getTwoFactorAuth'))->invoke($this->totp);

        return $engine->getCode($this->secret);
    }

    private function wrongCode(): string
    {
        return $this->code() === '000000' ? '111111' : '000000';
    }

    private function startLogin(): void
    {
        $this->assertSame(LoginStep::MfaRequired, $this->loginAs($this->identity('sub-1'))->step);
        $this->assertFalse($this->sessionIsOpen());
    }

    public function testTheCoreTotpCodeOpensTheSession(): void
    {
        $this->startLogin();

        $this->assertSame(LoginStep::Done, $this->login->completeMfa($this->code(), null)->step);

        $this->assertSame((int) $this->user->getID(), (int) \Session::getLoginUserID());
    }

    public function testAWrongCodeIsRefusedAndTheCoreCountsIt(): void
    {
        $this->startLogin();

        try {
            $this->login->completeMfa($this->wrongCode(), null);
            $this->fail('A wrong code must be refused.');
        } catch (MfaFailedException $e) {
            $this->assertSame('invalid_code', $e->reason());
        }

        $this->assertFalse($this->sessionIsOpen());
        $this->assertSame(1, PendingLogin::fromArray($_SESSION[LoginService::PENDING_SESSION_KEY])->failedAttempts);
    }

    public function testABackupCodeOpensTheSessionOnceOnly(): void
    {
        $this->startLogin();
        $this->assertSame(LoginStep::Done, $this->login->completeMfa(null, $this->backupCodes[0])->step);

        $_SESSION = ['glpi_currenttime' => date('Y-m-d H:i:s')]; // another browser
        $this->startLogin();
        $this->expectException(MfaFailedException::class);
        $this->login->completeMfa(null, $this->backupCodes[0]);
    }

    public function testTheCoreRateLimitStopsTheAttemptsAndKeepsThePendingLogin(): void
    {
        if (!method_exists(TOTPManager::class, 'checkMFARateLimit')) {
            $this->markTestSkipped('This GLPI has no MFA rate limiter (before 11.0.9): PendingLogin::MAX_ATTEMPTS applies.');
        }
        $this->startLogin();
        for ($i = 0; $i < TOTPManager::MFA_MAX_ATTEMPTS; ++$i) {
            $this->assertTrue($this->core->consumeAttempt((int) $this->user->getID()));
        }

        try {
            $this->login->completeMfa($this->code(), null);
            $this->fail('The limit must refuse even a valid code.');
        } catch (MfaFailedException $e) {
            $this->assertSame('rate_limited', $e->reason());
        }

        $this->assertFalse($this->sessionIsOpen());
        $this->assertTrue($this->login->hasPendingLogin());
        $this->core->clearFailures((int) $this->user->getID());
        $this->assertSame(LoginStep::Done, $this->login->completeMfa($this->code(), null)->step);
    }

    public function testASuccessResetsTheFailureCounterOfTheCore(): void
    {
        if (!method_exists(TOTPManager::class, 'checkMFARateLimit')) {
            $this->markTestSkipped('This GLPI has no MFA rate limiter (before 11.0.9).');
        }
        $this->startLogin();
        for ($i = 0; $i < 3; ++$i) {
            try {
                $this->login->completeMfa($this->wrongCode(), null);
            } catch (MfaFailedException) {
            }
        }
        $this->login->completeMfa($this->code(), null);

        // The counter was cleared: a full set of attempts is available again.
        for ($i = 0; $i < TOTPManager::MFA_MAX_ATTEMPTS; ++$i) {
            $this->assertTrue($this->core->consumeAttempt((int) $this->user->getID()), "attempt $i");
        }
    }
}
