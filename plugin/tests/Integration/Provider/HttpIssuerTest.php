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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Provider;

use GlpiPlugin\Oidcsso\Provider;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\PreserveGlobalState;
use PHPUnit\Framework\Attributes\RunInSeparateProcess;

/**
 * Plain HTTP issuers (ADR 014, spec 7). A constant cannot be removed once defined: the cases that
 * define it run in their own process, and the refusals without it are skipped on a stack whose
 * server configuration defines it.
 */
final class HttpIssuerTest extends ProviderTestBase
{
    private const CONSTANT = 'PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP';

    /** @return iterable<string,array{string}> */
    public static function httpIssuers(): iterable
    {
        yield 'remote' => ['http://op.example.org'];
        yield 'localhost' => ['http://localhost/realms/a'];
        yield 'loopback' => ['http://127.0.0.1:9999'];
        yield 'test Keycloak' => ['http://keycloak.test:18080/realms/oidcsso'];
        yield 'test Keycloak without port' => ['http://keycloak.test'];
    }

    private function assertRefused(string $issuer): void
    {
        $id = $this->add()->getID();

        $this->assertFalse((new Provider())->add($this->input(['issuer' => $issuer])));
        $this->assertStringContainsString('must be an HTTPS URL', $this->messages());
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->assertFalse((new Provider())->update(['id' => $id, 'issuer' => $issuer]));
        $this->assertStringContainsString('must be an HTTPS URL', $this->messages());
        $this->assertSame('https://op.example.org', $this->load($id)->fields['issuer']);
    }

    #[DataProvider('httpIssuers')]
    public function testAnHttpIssuerIsRefusedWithoutTheServerSwitch(string $issuer): void
    {
        if (defined(self::CONSTANT)) {
            $this->markTestSkipped(self::CONSTANT . ' is defined by this server.');
        }

        $this->assertRefused($issuer);
        $this->assertFalse($this->add()->toConfig()->allowInsecureHttp);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    #[DataProvider('httpIssuers')]
    public function testAnHttpIssuerIsAcceptedWithTheServerSwitch(string $issuer): void
    {
        defined(self::CONSTANT) || define(self::CONSTANT, true);

        $provider = $this->add(['issuer' => $issuer]);

        $this->assertSame($issuer, $provider->fields['issuer']);
        $this->assertTrue($provider->toConfig()->allowInsecureHttp);
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    public function testTheSwitchRelaxesNothingButTheScheme(): void
    {
        defined(self::CONSTANT) || define(self::CONSTANT, true);

        foreach (['ftp://keycloak.test', 'http://u:p@keycloak.test', 'http://keycloak.test/?a=1', 'http://keycloak.test/#a'] as $issuer) {
            $this->assertFalse((new Provider())->add($this->input(['issuer' => $issuer])), $issuer);
        }
    }

    /** @return iterable<string,array{mixed}> */
    public static function valuesOtherThanTrue(): iterable
    {
        yield 'integer' => [1];
        yield 'string' => ['true'];
        yield 'false' => [false];
    }

    #[RunInSeparateProcess]
    #[PreserveGlobalState(false)]
    #[DataProvider('valuesOtherThanTrue')]
    public function testOnlyTheBooleanTrueEnablesTheSwitch(mixed $value): void
    {
        if (defined(self::CONSTANT)) {
            $this->markTestSkipped(self::CONSTANT . ' is defined by this server.');
        }
        define(self::CONSTANT, $value);

        $this->assertRefused('http://keycloak.test');
    }
}
