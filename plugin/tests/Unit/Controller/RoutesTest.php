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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Controller;

use Glpi\Http\Firewall;
use Glpi\Security\Attribute\SecurityStrategy;
use GlpiPlugin\Oidcsso\Bootstrap;
use GlpiPlugin\Oidcsso\Controller\CallbackController;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Routing\Attribute\Route;

/** Routes, firewall strategies and stateless paths of architecture §9. */
final class RoutesTest extends TestCase
{
    /** Expected route => [method, strategy]. */
    private const ROUTES = [
        '/login/{id}'                     => ['GET', Firewall::STRATEGY_NO_CHECK],
        '/front/callback.php'             => ['GET', Firewall::STRATEGY_NO_CHECK],
        '/callback/continue'              => ['GET', Firewall::STRATEGY_NO_CHECK],
        'GET /mfa'                        => ['GET', Firewall::STRATEGY_NO_CHECK],
        'POST /mfa'                       => ['POST', Firewall::STRATEGY_NO_CHECK],
        '/mfa/cancel'                     => ['POST', Firewall::STRATEGY_NO_CHECK],
        '/logout/complete'                => ['GET', Firewall::STRATEGY_NO_CHECK],
        '/backchannel-logout/{id}'        => ['POST', Firewall::STRATEGY_NO_CHECK],
        '/reauth/start'                   => ['GET', Firewall::STRATEGY_AUTHENTICATED],
        '/provider/{id}/discovery-test'   => ['POST', Firewall::STRATEGY_ADMIN_ACCESS],
    ];

    public function testEveryRouteHasItsMethodAndAnExplicitStrategy(): void
    {
        $found = [];
        foreach (glob(dirname(__DIR__, 3) . '/src/Controller/*.php') as $file) {
            $class = new \ReflectionClass('GlpiPlugin\\Oidcsso\\Controller\\' . basename($file, '.php'));
            foreach ($class->getMethods(\ReflectionMethod::IS_PUBLIC) as $method) {
                $routes = $method->getAttributes(Route::class);
                if ($routes === []) {
                    continue;
                }
                $route      = $routes[0]->newInstance();
                $strategies = $method->getAttributes(SecurityStrategy::class);
                $this->assertCount(1, $strategies, $class->getShortName() . '::' . $method->getName() . ' declares its strategy');

                $verb = $route->getMethods()[0] ?? 'ANY';
                $key  = $route->getPath() === '/mfa' ? "$verb /mfa" : $route->getPath();
                $found[$key] = [$verb, $strategies[0]->newInstance()->strategy];
            }
        }
        ksort($found);
        $expected = self::ROUTES;
        ksort($expected);

        $this->assertSame($expected, $found);
    }

    /** @return iterable<string,array{string,bool}> */
    public static function paths(): iterable
    {
        yield 'redirect URI' => ['/front/callback.php', true];
        yield 'back-channel logout' => ['/backchannel-logout/12', true];
        yield 'continue' => ['/callback/continue', false];
        yield 'login' => ['/login/1', false];
        yield 'second factor' => ['/mfa', false];
        yield 'back-channel without id' => ['/backchannel-logout/', false];
        yield 'callback with a suffix' => ['/front/callback.php/x', false];
    }

    /** Only the redirect URI and the back-channel endpoint run without a session (ADR 010). */
    #[DataProvider('paths')]
    public function testOnlyTwoPathsAreStateless(string $path, bool $stateless): void
    {
        $matches = array_filter(Bootstrap::STATELESS_PATHS, static fn (string $pattern): bool => preg_match($pattern, $path) === 1);

        $this->assertSame($stateless, $matches !== []);
    }

    public function testTheBouncePageForwardsOnlyTheAuthorizationResponse(): void
    {
        $request = Request::create('/plugins/oidcsso/front/callback.php', 'GET', [
            'code'              => 'c',
            'state'             => 's',
            'iss'               => 'https://op.example.org',
            'error'             => 'access_denied',
            'error_description' => 'd',
            'redirect'          => 'https://evil.example.org',
            'other'             => 'x',
        ]);

        $this->assertSame(
            ['code' => 'c', 'state' => 's', 'iss' => 'https://op.example.org', 'error' => 'access_denied', 'error_description' => 'd'],
            CallbackController::forwardedParameters($request),
        );
    }

    public function testListsAndOversizedValuesAreNotForwarded(): void
    {
        $request = Request::create('/plugins/oidcsso/callback/continue', 'GET', [
            'code'  => ['a', 'b'],
            'state' => str_repeat('s', 4097),
            'iss'   => str_repeat('i', 4096),
        ]);

        $this->assertSame(['iss' => str_repeat('i', 4096)], CallbackController::forwardedParameters($request));
    }
}
