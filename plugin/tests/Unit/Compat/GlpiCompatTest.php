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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Compat;

use GlpiPlugin\Oidcsso\Compat\CompatFactory;
use GlpiPlugin\Oidcsso\Compat\CoreHttpClient;
use GlpiPlugin\Oidcsso\Compat\Glpi11Compat;
use GlpiPlugin\Oidcsso\Compat\Glpi12Compat;
use GlpiPlugin\Oidcsso\Compat\GlpiCompat;
use GlpiPlugin\Oidcsso\Compat\GuzzleHttpClient;
use GlpiPlugin\Oidcsso\Identity\ReAuthService;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Selection of the implementation and the behaviour that needs no session. GLPI_VERSION is the
 * independent reference: the plugin itself detects features.
 */
final class GlpiCompatTest extends TestCase
{
    /** Plain array on GLPI 11, ArrayAccess object on GLPI 12. */
    private mixed $configuration;

    private mixed $database;

    protected function setUp(): void
    {
        global $CFG_GLPI, $DB;

        // An object must be cloned, or the snapshot would follow the changes made by the test.
        $this->configuration = is_object($CFG_GLPI) ? clone $CFG_GLPI : $CFG_GLPI;
        $this->database      = $DB;
    }

    protected function tearDown(): void
    {
        global $CFG_GLPI, $DB;

        $CFG_GLPI = $this->configuration;
        $DB       = $this->database;
    }

    private static function isGlpi11(): bool
    {
        return version_compare(GLPI_VERSION, '12.0.0-dev', '<');
    }

    private function reAuthService(): ReAuthService
    {
        // The service is only passed through; its dependencies are irrelevant here.
        return (new \ReflectionClass(ReAuthService::class))->newInstanceWithoutConstructor();
    }

    public function testTheFactoryReturnsTheImplementationOfTheRunningVersionOnce(): void
    {
        $compat = CompatFactory::get();

        $this->assertSame(self::isGlpi11() ? Glpi11Compat::class : Glpi12Compat::class, $compat::class);
        $this->assertSame($compat, CompatFactory::get());
        $this->assertInstanceOf(self::isGlpi11() ? GuzzleHttpClient::class : CoreHttpClient::class, $compat->httpClient());
    }

    public function testGlpi11HasNeitherSessionTrackingNorReAuthentication(): void
    {
        $compat = new Glpi11Compat();
        $session = $_SESSION ?? [];

        $this->assertInstanceOf(GuzzleHttpClient::class, $compat->httpClient());
        $this->assertFalse($compat->supportsReAuth());
        $this->assertFalse($compat->isOidcReAuthSelected());
        $this->assertNull($compat->coreLoginSessionUid());
        $compat->revokeCoreSession('unknown-uid');
        $compat->registerReAuthStrategy($this->reAuthService());
        $this->assertSame($session, $_SESSION ?? [], 'No-op methods must not touch the session');
    }

    public function testGlpi11CannotCompleteAReAuthentication(): void
    {
        $this->expectException(\LogicException::class);
        $this->expectExceptionMessage('GLPI 11 has no re-authentication.');

        (new Glpi11Compat())->completeReAuth();
    }

    public function testGlpi11GivesACsrfTokenKnownToTheSession(): void
    {
        if (!self::isGlpi11()) {
            $this->markTestSkipped('GLPI 11 CSRF tokens.');
        }
        $session = $_SESSION ?? null;
        try {
            $token = (new Glpi11Compat())->csrfToken();

            $this->assertNotSame('', $token);
            $this->assertArrayHasKey($token, $_SESSION['glpicsrftokens']);
        } finally {
            $_SESSION = $session ?? [];
        }
    }

    public function testGlpi12UsesNoCsrfTokenAndSupportsReAuthentication(): void
    {
        $compat = new Glpi12Compat();

        $this->assertSame('', $compat->csrfToken());
        $this->assertTrue($compat->supportsReAuth());
        $this->assertInstanceOf(CoreHttpClient::class, $compat->httpClient());
    }

    /** GLPI 12 only: the strategy is registered in the core manager, and offered by the plugin. */
    public function testGlpi12RegistersTheOidcReAuthenticationStrategy(): void
    {
        if (!interface_exists(\Glpi\Security\ReAuth\ReAuthStrategyInterface::class)) {
            $this->markTestSkipped('GLPI 12 re-authentication only.');
        }

        $strategy = new \GlpiPlugin\Oidcsso\Compat\OidcReAuthStrategy($this->reAuthService());
        $this->assertSame(60, $strategy->getPriority());
        $this->assertSame('GET', $strategy->getVerifyHttpMethod());
        $this->assertStringEndsWith('/plugins/oidcsso/reauth/start', $strategy->getVerifyUrl());
        $this->assertSame('@oidcsso/reauth_prompt.html.twig', $strategy->getPromptTemplate());
        $this->assertFalse($strategy->verify(1, new \Symfony\Component\HttpFoundation\Request()), 'Verified out of band only');

        (new Glpi12Compat())->registerReAuthStrategy($this->reAuthService());
        $this->assertTrue(true);
    }

    public function testGlpi11HasNoReAuthenticationStrategy(): void
    {
        $compat = new Glpi11Compat();
        $compat->registerReAuthStrategy($this->reAuthService());
        $this->assertFalse($compat->isOidcReAuthSelected());
    }

    /** @return iterable<string,array{class-string<GlpiCompat>}> */
    public static function implementations(): iterable
    {
        yield 'GLPI 11' => [Glpi11Compat::class];
        yield 'GLPI 12' => [Glpi12Compat::class];
    }

    /** @param class-string<GlpiCompat> $class */
    #[DataProvider('implementations')]
    public function testReplicaDetectionUsesTheMethodTheDatabaseOffers(string $class): void
    {
        global $DB;

        foreach ([true, false] as $replica) {
            // GLPI 11 name only.
            $DB = new class ($replica) {
                public function __construct(private bool $replica)
                {
                }

                public function isSlave(): bool
                {
                    return $this->replica;
                }
            };
            $this->assertSame($replica, (new $class())->isReplica());

            // Where both exist, the deprecated name must not be called.
            $DB = new class ($replica) {
                public function __construct(private bool $replica)
                {
                }

                public function isReplica(): bool
                {
                    return $this->replica;
                }

                public function isSlave(): bool
                {
                    throw new \LogicException('deprecated method called');
                }
            };
            $this->assertSame($replica, (new $class())->isReplica());
        }
    }

    public function testTheRunningDatabaseIsNotAReplica(): void
    {
        $this->assertFalse(CompatFactory::get()->isReplica());
    }

    /** @return iterable<string,array{mixed,int}> */
    public static function ssoSettings(): iterable
    {
        yield 'unset' => [null, 1];
        yield 'disabled' => [0, 1];
        yield 'already configured' => [5, 5];
    }

    #[DataProvider('ssoSettings')]
    public function testTheCoreLogoutRedirectIsOverriddenInMemoryOnly(mixed $current, int $expected): void
    {
        global $CFG_GLPI;

        $CFG_GLPI['ssovariables_id'] = $current;
        $stored = \Config::getConfigurationValues('core', ['ssovariables_id', 'ssologout_url']);
        $url    = 'https://op.example.org/logout?client_id=a&state=b';

        CompatFactory::get()->overrideCoreLogoutRedirect($url);

        $this->assertSame($url, $CFG_GLPI['ssologout_url']);
        $this->assertSame($expected, (int) $CFG_GLPI['ssovariables_id']);
        $this->assertSame($stored, \Config::getConfigurationValues('core', ['ssovariables_id', 'ssologout_url']));
    }

    public function testTheReAuthenticationFailureUrlFollowsTheGlpiRoot(): void
    {
        global $CFG_GLPI;

        foreach (['', '/glpi'] as $root) {
            $CFG_GLPI['root_doc'] = $root;
            $this->assertSame($root . '/ReAuth/Prompt?failed=1', CompatFactory::get()->reAuthFailedUrl());
        }
    }

    public function testAnExternalAuthDescribesAnAlreadyAuthenticatedUser(): void
    {
        $user = new \User();

        $auth = CompatFactory::get()->createExternalAuth($user);

        $this->assertSame($user, $auth->user);
        $this->assertTrue($auth->auth_succeded);
        $this->assertSame(1, $auth->extauth);
        $this->assertTrue((bool) $auth->user_present);
    }

    public function testTheRememberMeCookieIsDroppedFromTheRequest(): void
    {
        $name    = session_name() . '_rememberme';
        $cookies = $_COOKIE;
        if (method_exists(\Auth::class, 'getRememberMeCookieName')) {
            $name = \Auth::getRememberMeCookieName();
        }
        // The test runner has already written output: only that setcookie() warning is expected.
        set_error_handler(static fn (int $level, string $message): bool => str_contains($message, 'headers already sent'), E_WARNING);
        try {
            $_COOKIE[$name]   = 'token';
            $_COOKIE['other'] = 'kept';

            CompatFactory::get()->clearRememberMeCookie();

            $this->assertArrayNotHasKey($name, $_COOKIE);
            $this->assertSame('kept', $_COOKIE['other']);

            CompatFactory::get()->clearRememberMeCookie(); // nothing to clear: no error
            $this->assertArrayNotHasKey($name, $_COOKIE);
        } finally {
            restore_error_handler();
            $_COOKIE = $cookies;
        }
    }
}
