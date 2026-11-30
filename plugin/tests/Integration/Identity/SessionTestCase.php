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

use GlpiPlugin\Oidcsso\Identity\AccountResolver;
use GlpiPlugin\Oidcsso\Identity\LoginOutcome;
use GlpiPlugin\Oidcsso\Identity\LoginService;
use GlpiPlugin\Oidcsso\Identity\ProviderPolicy;
use GlpiPlugin\Oidcsso\Identity\SessionRegistry;
use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Identity\FakeCompat;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Identity\FakePolicies;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Identity\FakeSecondFactor;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\CollectingLogger;

/**
 * Tests that open real GLPI sessions: the PHP session and what it leaves behind are cleaned up, and
 * the warnings PHP raises for cookies once output has started are the only ones let through.
 */
abstract class SessionTestCase extends IdentityTestCase
{
    protected const ID_TOKEN = 'header.payload.id-token-canary';

    protected FakeCompat $compat;
    protected FakeSecondFactor $secondFactor;
    protected FakePolicies $policies;
    protected CollectingLogger $logger;
    protected SessionRegistry $registry;
    protected LoginService $login;

    /** @var list<string> */
    private array $sessionFiles;

    protected function setUp(): void
    {
        parent::setUp();
        $this->sessionFiles = self::sessionFiles();
        set_error_handler(static fn (int $level, string $message): bool => str_contains($message, 'headers already sent')
            || str_contains($message, 'Session ID cannot be regenerated')
            || str_starts_with($message, 'session_'), E_WARNING);

        $this->compat       = new FakeCompat();
        $this->secondFactor = new FakeSecondFactor();
        $this->policies     = new FakePolicies($this->policy());
        $this->logger       = new CollectingLogger();
        $this->registry     = new SessionRegistry($this->clock);
        $this->login        = new LoginService(
            new AccountResolver($this->clock, $this->logger),
            $this->registry,
            $this->secondFactor,
            $this->policies,
            $this->compat,
            $this->clock,
            $this->logger,
        );
    }

    protected function tearDown(): void
    {
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
        foreach (array_diff(self::sessionFiles(), $this->sessionFiles) as $file) {
            @unlink($file);
        }
        restore_error_handler();
        parent::tearDown();
    }

    /** @return list<string> */
    private static function sessionFiles(): array
    {
        return glob((session_save_path() ?: sys_get_temp_dir()) . '/sess_*') ?: [];
    }

    /** A user that can really log in: central profile on the root entity. */
    protected function loginUser(array $fields = [], array $emails = []): \User
    {
        return $this->user($fields, $emails, $this->profileId('Observer'));
    }

    protected function authResult(VerifiedIdentity $identity, string $returnTo = '', FlowPurpose $purpose = FlowPurpose::Login): AuthenticationResult
    {
        $flow = new AuthorizationFlow(
            $identity->providerId,
            'nonce-canary',
            'verifier-canary',
            $purpose,
            $returnTo,
            $purpose === FlowPurpose::ReAuth ? 1 : null,
            null,
            null,
            $this->clock->time,
            $this->clock->time + 600,
        );

        return new AuthenticationResult($flow, $identity, self::ID_TOKEN);
    }

    /**
     * Logs a linked user in for real (no second factor) and returns the session reference.
     */
    protected function openSessionFor(\User $user, string $subject = 'sub-1', ?string $sessionId = null, ?int $authTime = null): string
    {
        $this->link($user, $subject);
        $policy  = $this->policy(['mfaPolicy' => \GlpiPlugin\Oidcsso\Identity\MfaPolicy::TrustProvider]);
        $outcome = $this->login->login($this->authResult($this->identity($subject, [], null, $sessionId, $authTime)), $policy);

        $this->assertSame(\GlpiPlugin\Oidcsso\Identity\LoginStep::Done, $outcome->step);

        return (string) $_SESSION[LoginService::SESSION_KEY]['session_ref'];
    }

    /** @param array<string,mixed> $policy */
    protected function loginAs(VerifiedIdentity $identity, array $policy = [], string $returnTo = ''): LoginOutcome
    {
        return $this->login->login($this->authResult($identity, $returnTo), $this->policy($policy));
    }

    protected function sessionIsOpen(): bool
    {
        return (int) \Session::getLoginUserID() > 0;
    }
}
