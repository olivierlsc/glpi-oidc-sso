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

use GlpiPlugin\Oidcsso\Compat\CompatFactory;
use GlpiPlugin\Oidcsso\Tests\Integration\IntegrationTestCase;
use Glpi\Exception\Http\AccessDeniedHttpException;
use Glpi\Exception\RedirectException;
use PHPUnit\Framework\Attributes\DataProvider;

/** Session opening and post-login redirection through the compatibility layer. */
final class SessionCompatTest extends IntegrationTestCase
{
    /** @var array<string,mixed> */
    private array $session;

    /** @var array<string,mixed> */
    private array $query;

    /** @var list<string> PHP session files present before the test */
    private array $sessionFiles;

    /** @return list<string> */
    private static function sessionFiles(): array
    {
        return glob((session_save_path() ?: sys_get_temp_dir()) . '/sess_*') ?: [];
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->sessionFiles = self::sessionFiles();
        $this->session      = $_SESSION ?? [];
        $this->query        = $_GET;
    }

    protected function tearDown(): void
    {
        // Session::init() starts real PHP sessions: delete them so no file is left behind.
        if (session_status() === PHP_SESSION_ACTIVE) {
            session_destroy();
        }
        foreach (array_diff(self::sessionFiles(), $this->sessionFiles) as $file) {
            unlink($file);
        }
        $_SESSION = $this->session;
        $_GET     = $this->query;
        parent::tearDown();
    }

    private function openSession(): \User
    {
        // The core gives a new user its default profile.
        $id = (new \User())->add(['name' => 'phpunit-compat-' . uniqid()]);
        $this->assertGreaterThan(0, $id);
        $user = new \User();
        $this->assertTrue($user->getFromDB($id));
        $compat = CompatFactory::get();
        $auth   = $compat->createExternalAuth($user);

        // Under PHPUnit headers are already sent: the session cookie warnings are expected.
        set_error_handler(static fn (int $level, string $message): bool => str_contains($message, 'headers already sent')
            || str_starts_with($message, 'session_'), E_WARNING);
        try {
            $compat->initSession($auth);
        } finally {
            restore_error_handler();
        }

        return $user;
    }

    public function testAnExternalAuthOpensASessionForTheUser(): void
    {
        $user = $this->openSession();

        $this->assertSame($user->getID(), (int) \Session::getLoginUserID());
        $this->assertNotFalse(\Session::getCurrentInterface());
    }

    public function testNothingIsRedirectedWithoutALoggedInUser(): void
    {
        $_SESSION = [];
        $this->expectException(AccessDeniedHttpException::class);

        CompatFactory::get()->redirectAfterLogin('/front/central.php');
    }

    private function redirectTarget(string $returnTo): string
    {
        try {
            CompatFactory::get()->redirectAfterLogin($returnTo);
        } catch (RedirectException $e) {
            return $e->getResponse()->getTargetUrl();
        }
    }

    public function testAnInternalReturnTargetIsFollowed(): void
    {
        $this->openSession();

        $this->assertStringEndsWith('/front/ticket.php', $this->redirectTarget('/front/ticket.php'));
    }

    /** @return iterable<string,array{string}> */
    public static function externalTargets(): iterable
    {
        yield 'absolute' => ['https://evil.example.org/'];
        yield 'protocol relative' => ['//evil.example.org/'];
        yield 'backslash' => ['/\\evil.example.org/'];
        yield 'encoded' => ['https%3A%2F%2Fevil.example.org%2F'];
        yield 'encoded protocol relative' => ['%2F%2Fevil.example.org'];
        yield 'user info' => ['@evil.example.org/'];
        yield 'javascript' => ['javascript:alert(1)'];
    }

    #[DataProvider('externalTargets')]
    public function testAnExternalReturnTargetStaysInsideGlpi(string $returnTo): void
    {
        global $CFG_GLPI;

        $this->openSession();

        $target = $this->redirectTarget($returnTo);

        // A path of this GLPI: no scheme, no authority, no foreign host.
        $this->assertStringStartsWith($CFG_GLPI['root_doc'] . '/', $target);
        $this->assertDoesNotMatchRegularExpression('#^(?:[a-z][a-z0-9+.-]*:|[/\\\\]{2})#i', $target);
        $this->assertStringNotContainsString('javascript:', $target);
        $this->assertNull(parse_url($target, PHP_URL_HOST));
    }
}
