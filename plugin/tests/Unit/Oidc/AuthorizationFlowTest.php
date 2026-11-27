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

use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** AuthorizationFlow array form: round trips and strict rejection of malformed data. */
final class AuthorizationFlowTest extends TestCase
{
    /** Marker placed in every rejected string: it must never reach an exception message. */
    private const CANARY = 'canary-5f2c9a';

    private const NULLABLE_KEYS = ['users_id', 'expected_subject', 'max_age'];

    /** @return array<string,mixed> */
    private static function validData(): array
    {
        return [
            'provider_id'      => 7,
            'nonce'            => 'nonce-value',
            'code_verifier'    => 'verifier-value',
            'purpose'          => 'reauth',
            'return_to'        => '/front/central.php?a=1&b=2',
            'users_id'         => 42,
            'expected_subject' => 'subject-1',
            'max_age'          => 0,
            'created_at'       => 1_800_000_000,
            'expires_at'       => 1_800_000_600,
        ];
    }

    public function testRoundTripKeepsEveryValueAndType(): void
    {
        $flow = new AuthorizationFlow(
            7,
            'nonce-value',
            'verifier-value',
            FlowPurpose::ReAuth,
            '/front/central.php?a=1&b=2',
            42,
            'subject-1',
            0,
            1_800_000_000,
            1_800_000_600,
        );

        $this->assertSame(self::validData(), $flow->toArray());
        $restored = AuthorizationFlow::fromArray($flow->toArray());
        $this->assertEquals($flow, $restored);
        $this->assertSame(self::validData(), $restored->toArray());
    }

    public function testRoundTripWithEveryNullableValueNull(): void
    {
        $data = array_replace(self::validData(), [
            'purpose'          => 'login',
            'return_to'        => '',
            'users_id'         => null,
            'expected_subject' => null,
            'max_age'          => null,
        ]);

        $flow = AuthorizationFlow::fromArray($data);

        $this->assertSame(FlowPurpose::Login, $flow->purpose);
        $this->assertNull($flow->usersId);
        $this->assertNull($flow->expectedSubject);
        $this->assertNull($flow->maxAge);
        $this->assertSame($data, $flow->toArray());
    }

    public function testRoundTripSurvivesSerialization(): void
    {
        $stored = unserialize(serialize(self::validData()), ['allowed_classes' => false]);

        $this->assertSame(self::validData(), AuthorizationFlow::fromArray($stored)->toArray());
    }

    public function testUnknownKeysAreIgnored(): void
    {
        $flow = AuthorizationFlow::fromArray(self::validData() + ['extra' => 'ignored']);

        $this->assertSame(self::validData(), $flow->toArray());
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

        $this->assertRejected($data, sprintf('missing key "%s".', $key));
    }

    #[DataProvider('keys')]
    public function testAMissingKeyIsNotReplacedByNull(string $key): void
    {
        // Same data, key present but null: only the nullable keys accept it.
        $data = array_replace(self::validData(), [$key => null]);

        if (in_array($key, self::NULLABLE_KEYS, true)) {
            $this->assertSame($data, AuthorizationFlow::fromArray($data)->toArray());
        } else {
            $this->assertRejected($data, sprintf('invalid type for key "%s".', $key));
        }
    }

    /** @return iterable<string,array{string,mixed}> */
    public static function wrongTypes(): iterable
    {
        $notInt    = ['numeric string' => '12', 'string' => self::CANARY, 'float' => 12.0, 'bool' => true, 'array' => [12]];
        $notString = ['int' => 12, 'float' => 1.5, 'bool' => false, 'array' => [self::CANARY]];
        $matrix    = [
            'provider_id'      => $notInt,
            'nonce'            => $notString,
            'code_verifier'    => $notString,
            'purpose'          => $notString,
            'return_to'        => $notString,
            'users_id'         => $notInt,
            'expected_subject' => $notString,
            'max_age'          => $notInt,
            'created_at'       => $notInt,
            'expires_at'       => $notInt,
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
            sprintf('invalid type for key "%s".', $key),
        );
    }

    /** @return iterable<string,array{string}> */
    public static function unknownPurposes(): iterable
    {
        yield 'other word' => [self::CANARY];
        yield 'empty' => [''];
        yield 'wrong case' => ['Login'];
        yield 'trailing space' => ['login '];
        yield 'case name' => ['ReAuth'];
    }

    #[DataProvider('unknownPurposes')]
    public function testAnUnknownPurposeIsRejected(string $purpose): void
    {
        $this->assertRejected(
            array_replace(self::validData(), ['purpose' => $purpose]),
            'invalid value for key "purpose".',
        );
    }

    /**
     * The whole message is compared: it names the failure and the key, and therefore carries
     * neither the rejected value nor the secrets present in the data.
     *
     * @param array<string,mixed> $data
     */
    private function assertRejected(array $data, string $detail): void
    {
        try {
            AuthorizationFlow::fromArray($data);
        } catch (\UnexpectedValueException $e) {
            $this->assertSame(AuthorizationFlow::class . ': ' . $detail, $e->getMessage());
            $this->assertNull($e->getPrevious());
            return;
        }
        $this->fail('Malformed data was accepted.');
    }
}
