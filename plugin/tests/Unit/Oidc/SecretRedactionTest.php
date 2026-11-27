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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Oidc;

use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Oidc\ProviderConfig;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Secrets stay out of debug dumps (print_r() and var_dump()).
 *
 * Not covered by this contract: var_export(), serialize() and toArray() expose the values.
 */
final class SecretRedactionTest extends TestCase
{
    private string $clientSecret;
    private string $nonce;
    private string $codeVerifier;
    private string $idToken;

    protected function setUp(): void
    {
        // Random values: a match in a dump can only come from the dumped object.
        $this->clientSecret = 'secret-' . bin2hex(random_bytes(16));
        $this->nonce        = 'nonce-' . bin2hex(random_bytes(16));
        $this->codeVerifier = 'verifier-' . bin2hex(random_bytes(16));
        $this->idToken      = 'idtoken-' . bin2hex(random_bytes(16));
    }

    private function config(): ProviderConfig
    {
        return new ProviderConfig(
            7,
            'https://op.example.org',
            'glpi-client',
            $this->clientSecret,
            ['openid'],
            ['RS256'],
            60,
            'https://glpi.example.org/callback',
            'https://glpi.example.org/',
            false,
        );
    }

    private function flow(): AuthorizationFlow
    {
        return new AuthorizationFlow(7, $this->nonce, $this->codeVerifier, FlowPurpose::Login, '/return-marker', null, null, null, 100, 700);
    }

    private function authenticationResult(): AuthenticationResult
    {
        $identity = new VerifiedIdentity(7, 'https://op.example.org', 'subject-marker', [], false, null, null, null, [], 700);

        return new AuthenticationResult($this->flow(), $identity, $this->idToken);
    }

    /** @return iterable<string,array{string}> */
    public static function dumpFunctions(): iterable
    {
        yield 'print_r' => ['print_r'];
        yield 'var_dump' => ['var_dump'];
    }

    private function dump(string $function, mixed $value): string
    {
        ob_start();
        try {
            $function($value);
        } finally {
            $output = (string) ob_get_clean();
        }

        return $output;
    }

    /** @param list<string> $visible non-secret values proving the object was really dumped */
    private function assertRedacted(string $output, int $redactions, array $visible): void
    {
        foreach ([$this->clientSecret, $this->nonce, $this->codeVerifier, $this->idToken] as $secret) {
            $this->assertStringNotContainsString($secret, $output);
        }
        $this->assertSame($redactions, substr_count($output, '[redacted]'));
        foreach ($visible as $value) {
            $this->assertStringContainsString($value, $output);
        }
    }

    #[DataProvider('dumpFunctions')]
    public function testTheClientSecretIsRedacted(string $function): void
    {
        $config = $this->config();

        $this->assertRedacted($this->dump($function, $config), 1, ['glpi-client', 'https://glpi.example.org/callback']);
        $this->assertSame($this->clientSecret, $config->clientSecret, 'Redaction must not alter the object');
    }

    #[DataProvider('dumpFunctions')]
    public function testTheNonceAndTheCodeVerifierAreRedacted(string $function): void
    {
        $flow = $this->flow();

        $this->assertRedacted($this->dump($function, $flow), 2, ['/return-marker']);
        $this->assertSame($this->nonce, $flow->nonce);
        $this->assertSame($this->codeVerifier, $flow->codeVerifier);
    }

    #[DataProvider('dumpFunctions')]
    public function testTheIdTokenAndTheNestedFlowSecretsAreRedacted(string $function): void
    {
        $result = $this->authenticationResult();

        $this->assertRedacted($this->dump($function, $result), 3, ['/return-marker', 'subject-marker']);
        $this->assertSame($this->idToken, $result->idToken);
    }

    #[DataProvider('dumpFunctions')]
    public function testSecretsStayRedactedInsideArraysAndOtherObjects(string $function): void
    {
        $holder = new class () {
            /** @var array<string,mixed> */
            public array $items = [];
        };
        $holder->items = ['config' => $this->config(), 'deeper' => [(object) ['result' => $this->authenticationResult()]]];

        $this->assertRedacted($this->dump($function, ['holder' => $holder]), 4, ['glpi-client', 'subject-marker']);
    }

    /** @return iterable<string,array{class-string,string}> */
    public static function sensitiveParameters(): iterable
    {
        yield 'client secret' => [ProviderConfig::class, 'clientSecret'];
        yield 'nonce' => [AuthorizationFlow::class, 'nonce'];
        yield 'code verifier' => [AuthorizationFlow::class, 'codeVerifier'];
        yield 'ID token' => [AuthenticationResult::class, 'idToken'];
    }

    /** @param class-string $class */
    #[DataProvider('sensitiveParameters')]
    public function testSecretConstructorArgumentsAreHiddenFromStackTraces(string $class, string $name): void
    {
        foreach ((new \ReflectionMethod($class, '__construct'))->getParameters() as $parameter) {
            if ($parameter->getName() === $name) {
                $this->assertCount(1, $parameter->getAttributes(\SensitiveParameter::class));
                return;
            }
        }
        $this->fail("Constructor parameter $name not found.");
    }
}
