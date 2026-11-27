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

namespace GlpiPlugin\Oidcsso;

use GlpiPlugin\Oidcsso\Compat\CompatFactory;
use GlpiPlugin\Oidcsso\Compat\CoreSecondFactor;
use GlpiPlugin\Oidcsso\Compat\GlpiCompat;
use GlpiPlugin\Oidcsso\Identity\AccountResolver;
use GlpiPlugin\Oidcsso\Identity\LoginService;
use GlpiPlugin\Oidcsso\Identity\LogoutService;
use GlpiPlugin\Oidcsso\Identity\Port\PolicyResolver;
use GlpiPlugin\Oidcsso\Identity\ReAuthService;
use GlpiPlugin\Oidcsso\Identity\SessionRegistry;
use GlpiPlugin\Oidcsso\Oidc\Jose\JwtVerifier;
use GlpiPlugin\Oidcsso\Oidc\OidcClient;
use GlpiPlugin\Oidcsso\Storage\DbReplayStore;
use GlpiPlugin\Oidcsso\Storage\FileLogger;
use GlpiPlugin\Oidcsso\Storage\ProviderPolicyRepository;
use GlpiPlugin\Oidcsso\Storage\ProviderRepository;
use GlpiPlugin\Oidcsso\Storage\SessionFlowStore;
use GlpiPlugin\Oidcsso\Storage\SystemClock;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

/**
 * Builds the object graph of the plugin, lazily, once per request (architecture §7). The GLPI
 * container only autowires the controllers, and hooks run outside it.
 *
 * Used by controllers, hooks and Compat; never by the Oidc and Identity layers.
 */
final class Services
{
    private static ?ClockInterface $clock = null;
    private static ?LoggerInterface $logger = null;
    private static ?ProviderRepository $providers = null;
    private static ?PolicyResolver $policies = null;
    private static ?SessionRegistry $sessions = null;
    private static ?OidcClient $oidc = null;
    private static ?LoginService $loginService = null;
    private static ?LogoutService $logoutService = null;
    private static ?ReAuthService $reAuthService = null;

    public static function compat(): GlpiCompat
    {
        return CompatFactory::get();
    }

    public static function providers(): ProviderRepository
    {
        return self::$providers ??= new ProviderRepository();
    }

    public static function policies(): PolicyResolver
    {
        return self::$policies ??= new ProviderPolicyRepository(self::providers());
    }

    /** @throws \LogicException while no JwtVerifier implementation exists */
    public static function oidc(): OidcClient
    {
        global $GLPI_CACHE; // NOSONAR - cache imposed by GLPI

        return self::$oidc ??= new OidcClient(
            self::compat()->httpClient(),
            $GLPI_CACHE,
            self::clock(),
            new SessionFlowStore(self::clock(), self::logger()),
            new DbReplayStore(self::clock()),
            self::jwtVerifier(),
            self::logger(),
        );
    }

    public static function loginService(): LoginService
    {
        return self::$loginService ??= new LoginService(
            new AccountResolver(self::clock(), self::logger()),
            self::sessions(),
            new CoreSecondFactor(),
            self::compat(),
            self::clock(),
            self::logger(),
        );
    }

    public static function logoutService(): LogoutService
    {
        return self::$logoutService ??= new LogoutService(
            self::sessions(),
            self::oidc(),
            self::providers(),
            self::policies(),
            self::compat(),
            self::logger(),
        );
    }

    public static function reAuthService(): ReAuthService
    {
        return self::$reAuthService ??= new ReAuthService(
            self::oidc(),
            self::providers(),
            self::policies(),
            self::clock(),
            self::logger(),
        );
    }

    /** Forgets every instance (tests). */
    public static function reset(): void
    {
        self::$clock         = null;
        self::$logger        = null;
        self::$providers     = null;
        self::$policies      = null;
        self::$sessions      = null;
        self::$oidc          = null;
        self::$loginService  = null;
        self::$logoutService = null;
        self::$reAuthService = null;
    }

    private static function clock(): ClockInterface
    {
        return self::$clock ??= new SystemClock();
    }

    private static function logger(): LoggerInterface
    {
        return self::$logger ??= new FileLogger();
    }

    private static function sessions(): SessionRegistry
    {
        return self::$sessions ??= new SessionRegistry(self::clock());
    }

    private static function jwtVerifier(): JwtVerifier
    {
        // Named as in architecture §4.3; the class comes with the protocol implementation.
        $class = 'GlpiPlugin\\Oidcsso\\Oidc\\Jose\\FirebaseJwtVerifier';
        if (!is_a($class, JwtVerifier::class, true)) {
            throw new \LogicException('No JwtVerifier implementation is available yet.');
        }

        return new $class(self::logger());
    }
}
