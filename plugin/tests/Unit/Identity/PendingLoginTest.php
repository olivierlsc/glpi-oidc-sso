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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Identity;

use GlpiPlugin\Oidcsso\Identity\LinkMethod;
use GlpiPlugin\Oidcsso\Identity\PendingLogin;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Pending second factor login: array form, strict rejection, attempt counter and redaction. */
final class PendingLoginTest extends TestCase
{
    /** Marker placed in every rejected string: it must never reach an exception message. */
    private const CANARY = 'canary-c07e31';

    /** @return array<string,mixed> */
    private static function identityData(): array
    {
        return [
            'provider_id'    => 7,
            'issuer'         => 'https://op.example.org',
            'subject'        => 'subject-marker',
            'claims'         => ['sub' => 'subject-marker', '123' => 'numeric claim name'],
            'email_verified' => true,
            'auth_time'      => null,
            'session_id'     => 'sid-1',
            'acr'            => null,
            'amr'            => ['pwd'],
            'expires_at'     => 1_800_000_300,
        ];
    }

    /** @return array<string,mixed> */
    private static function validData(): array
    {
        return [
            'users_id'        => 42,
            'identity'        => self::identityData(),
            'id_token'        => 'header.payload.signature',
            'return_to'       => '/front/central.php?a=1&b=2',
            'link_method'     => 'email',
            'created'         => false,
            'failed_attempts' => 0,
            'created_at'      => 1_800_000_000,
            'expires_at'      => 1_800_000_300,
        ];
    }

    public function testTheLimitsAreThoseOfTheDecision(): void
    {
        $this->assertSame(300, PendingLogin::LIFETIME);
        $this->assertSame(5, PendingLogin::MAX_ATTEMPTS);
    }

    public function testRoundTripKeepsEveryValueAndType(): void
    {
        $pending = new PendingLogin(
            42,
            VerifiedIdentity::fromArray(self::identityData()),
            'header.payload.signature',
            '/front/central.php?a=1&b=2',
            LinkMethod::Email,
            false,
            0,
            1_800_000_000,
            1_800_000_300,
        );

        $this->assertSame(self::validData(), $pending->toArray());
        $restored = PendingLogin::fromArray($pending->toArray());
        $this->assertEquals($pending, $restored);
        $this->assertSame(self::validData(), $restored->toArray());
    }

    /** @return iterable<string,array{LinkMethod}> */
    public static function linkMethods(): iterable
    {
        foreach (LinkMethod::cases() as $method) {
            yield $method->value => [$method];
        }
    }

    #[DataProvider('linkMethods')]
    public function testRoundTripThroughSerializationForEveryLinkMethod(LinkMethod $method): void
    {
        $data = array_replace(self::validData(), [
            'link_method'     => $method->value,
            'created'         => true,
            'return_to'       => '',
            'failed_attempts' => 4,
        ]);
        $stored = unserialize(serialize($data), ['allowed_classes' => false]);

        $pending = PendingLogin::fromArray($stored);

        $this->assertSame($method, $pending->linkMethod);
        $this->assertSame('numeric claim name', $pending->identity->claims['123']);
        $this->assertSame($data, $pending->toArray());
    }

    public function testUnknownKeysAreIgnored(): void
    {
        $pending = PendingLogin::fromArray(self::validData() + ['extra' => 'ignored']);

        $this->assertSame(self::validData(), $pending->toArray());
    }

    /** @return iterable<string,array{string}> */
    public static function keys(): iterable
    {
        foreach (array_keys(self::validData()) as $key) {
            yield $key => [$key];
        }
    }

    #[DataProvider('keys')]
    public function testEveryKeyIsRequired(string $key): void
    {
        $data = self::validData();
        unset($data[$key]);

        $this->assertRejected($data, PendingLogin::class, sprintf('missing key "%s".', $key));
    }

    #[DataProvider('keys')]
    public function testNoKeyAcceptsNull(string $key): void
    {
        $this->assertRejected(
            array_replace(self::validData(), [$key => null]),
            PendingLogin::class,
            sprintf('invalid type for key "%s".', $key),
        );
    }

    /** @return iterable<string,array{string,mixed}> */
    public static function wrongTypes(): iterable
    {
        $notInt    = ['numeric string' => '1', 'string' => self::CANARY, 'float' => 1.0, 'bool' => true, 'array' => [1]];
        $notString = ['int' => 12, 'float' => 1.5, 'bool' => false, 'array' => [self::CANARY]];
        $matrix    = [
            'users_id'        => $notInt,
            'identity'        => ['string' => self::CANARY, 'int' => 1, 'object' => (object) self::identityData()],
            'id_token'        => $notString,
            'return_to'       => $notString,
            'link_method'     => $notString,
            'created'         => ['int one' => 1, 'int zero' => 0, 'string' => 'false', 'array' => [true]],
            'failed_attempts' => $notInt,
            'created_at'      => $notInt,
            'expires_at'      => $notInt,
        ];
        foreach ($matrix as $key => $values) {
            foreach ($values as $label => $value) {
                yield "$key as $label" => [$key, $value];
            }
        }
    }

    #[DataProvider('wrongTypes')]
    public function testAWrongTypeIsRejected(string $key, mixed $value): void
    {
        $this->assertRejected(
            array_replace(self::validData(), [$key => $value]),
            PendingLogin::class,
            sprintf('invalid type for key "%s".', $key),
        );
    }

    /** @return iterable<string,array{string}> */
    public static function unknownLinkMethods(): iterable
    {
        yield 'other word' => [self::CANARY];
        yield 'empty' => [''];
        yield 'wrong case' => ['Email'];
        yield 'trailing space' => ['email '];
        yield 'case name' => ['LegacyUsername'];
    }

    #[DataProvider('unknownLinkMethods')]
    public function testAnUnknownLinkMethodIsRejected(string $method): void
    {
        $this->assertRejected(
            array_replace(self::validData(), ['link_method' => $method]),
            PendingLogin::class,
            'invalid value for key "link_method".',
        );
    }

    /** @return iterable<string,array{array<mixed>,string}> */
    public static function malformedIdentities(): iterable
    {
        $missing = self::identityData();
        unset($missing['subject']);

        yield 'empty' => [[], 'missing key "provider_id".'];
        yield 'missing subject' => [$missing, 'missing key "subject".'];
        yield 'provider id as string' => [
            array_replace(self::identityData(), ['provider_id' => '7']),
            'invalid type for key "provider_id".',
        ];
        yield 'associative amr' => [
            array_replace(self::identityData(), ['amr' => ['a' => self::CANARY]]),
            'invalid type for key "amr".',
        ];
    }

    /** @param array<mixed> $identity */
    #[DataProvider('malformedIdentities')]
    public function testAMalformedNestedIdentityIsRejected(array $identity, string $detail): void
    {
        $this->assertRejected(
            array_replace(self::validData(), ['identity' => $identity]),
            VerifiedIdentity::class,
            $detail,
        );
    }

    public function testAFailedAttemptGivesACopyWithOnlyTheCounterIncremented(): void
    {
        $pending = PendingLogin::fromArray(self::validData());

        $once  = $pending->withFailedAttempt();
        $twice = $once->withFailedAttempt();

        $this->assertNotSame($pending, $once);
        $this->assertSame(0, $pending->failedAttempts, 'The original is unchanged');
        $this->assertSame(1, $once->failedAttempts);
        $this->assertSame(2, $twice->failedAttempts);
        // Neither the expiry nor any other value moves.
        $this->assertSame(array_replace(self::validData(), ['failed_attempts' => 2]), $twice->toArray());
        $this->assertSame(2, PendingLogin::fromArray($twice->toArray())->failedAttempts);
    }

    /** @return iterable<string,array{string}> */
    public static function dumpFunctions(): iterable
    {
        yield 'print_r' => ['print_r'];
        yield 'var_dump' => ['var_dump'];
    }

    #[DataProvider('dumpFunctions')]
    public function testTheIdTokenIsRedactedFromDumps(string $function): void
    {
        $token   = 'idtoken-' . bin2hex(random_bytes(16));
        $pending = PendingLogin::fromArray(array_replace(self::validData(), ['id_token' => $token]))->withFailedAttempt();

        foreach ([$pending, ['nested' => (object) ['pending' => $pending]]] as $value) {
            ob_start();
            try {
                $function($value);
            } finally {
                $output = (string) ob_get_clean();
            }

            $this->assertStringNotContainsString($token, $output);
            $this->assertSame(1, substr_count($output, '[redacted]'));
            $this->assertStringContainsString('subject-marker', $output);
        }
        $this->assertSame($token, $pending->idToken);
    }

    public function testTheIdTokenArgumentIsHiddenFromStackTraces(): void
    {
        $parameter = (new \ReflectionMethod(PendingLogin::class, '__construct'))->getParameters()[2];

        $this->assertSame('idToken', $parameter->getName());
        $this->assertCount(1, $parameter->getAttributes(\SensitiveParameter::class));
    }

    /**
     * The whole message is compared: it names the failure and the key, and therefore carries
     * neither the rejected value nor the ID token present in the data.
     *
     * @param array<mixed>  $data
     * @param class-string  $type class whose reader rejected the data
     */
    private function assertRejected(array $data, string $type, string $detail): void
    {
        try {
            PendingLogin::fromArray($data);
        } catch (\UnexpectedValueException $e) {
            $this->assertSame($type . ': ' . $detail, $e->getMessage());
            $this->assertNull($e->getPrevious());
            return;
        }
        $this->fail('Malformed data was accepted.');
    }
}
