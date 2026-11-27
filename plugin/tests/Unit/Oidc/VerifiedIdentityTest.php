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

use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** VerifiedIdentity array form: round trips and strict rejection of malformed data. */
final class VerifiedIdentityTest extends TestCase
{
    /** Marker placed in every rejected string: it must never reach an exception message. */
    private const CANARY = 'canary-8b41d0';

    private const NULLABLE_KEYS = ['auth_time', 'session_id', 'acr'];

    /** @return array<string,mixed> */
    private static function validData(): array
    {
        return [
            'provider_id'    => 7,
            'issuer'         => 'https://op.example.org/',
            'subject'        => '0012',
            'claims'         => [
                'sub'    => '0012',
                '123'    => 'numeric claim name',
                'groups' => ['a', 'b'],
                'nested' => ['0' => false, 'n' => null, 'f' => 1.5],
            ],
            'email_verified' => true,
            'auth_time'      => 1_800_000_000,
            'session_id'     => 'sid-1',
            'acr'            => '1',
            'amr'            => ['pwd', 'otp'],
            'expires_at'     => 1_800_000_300,
        ];
    }

    public function testRoundTripKeepsEveryValueAndType(): void
    {
        $data     = self::validData();
        $identity = new VerifiedIdentity(
            7,
            'https://op.example.org/',
            '0012',
            $data['claims'],
            true,
            1_800_000_000,
            'sid-1',
            '1',
            ['pwd', 'otp'],
            1_800_000_300,
        );

        $this->assertSame($data, $identity->toArray());
        $restored = VerifiedIdentity::fromArray($identity->toArray());
        $this->assertEquals($identity, $restored);
        $this->assertSame($data, $restored->toArray());
    }

    public function testANumericClaimNameSurvivesTheRoundTrip(): void
    {
        $data = self::validData();
        // PHP stores the claim named "123" under the integer key 123.
        $this->assertContains(123, array_keys($data['claims']), 'Precondition: integer key');

        $stored   = unserialize(serialize(VerifiedIdentity::fromArray($data)->toArray()), ['allowed_classes' => false]);
        $restored = VerifiedIdentity::fromArray($stored);

        $this->assertSame('numeric claim name', $restored->claims['123']);
        $this->assertSame($data['claims'], $restored->claims);
    }

    public function testAClaimSetMadeOnlyOfNumericNamesIsAccepted(): void
    {
        $data = array_replace(self::validData(), ['claims' => ['123' => 'x']]);

        $this->assertSame([123 => 'x'], VerifiedIdentity::fromArray($data)->claims);
    }

    public function testRoundTripWithNullableValuesNullAndEmptyCollections(): void
    {
        $data = array_replace(self::validData(), [
            'claims'         => [],
            'email_verified' => false,
            'auth_time'      => null,
            'session_id'     => null,
            'acr'            => null,
            'amr'            => [],
        ]);

        $identity = VerifiedIdentity::fromArray($data);

        $this->assertFalse($identity->emailVerified);
        $this->assertNull($identity->authTime);
        $this->assertNull($identity->sessionId);
        $this->assertNull($identity->acr);
        $this->assertSame($data, $identity->toArray());
    }

    public function testUnknownKeysAreIgnored(): void
    {
        $identity = VerifiedIdentity::fromArray(self::validData() + ['extra' => 'ignored']);

        $this->assertSame(self::validData(), $identity->toArray());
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
            $this->assertSame($data, VerifiedIdentity::fromArray($data)->toArray());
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
            'provider_id'    => $notInt,
            'issuer'         => $notString,
            'subject'        => $notString,
            'claims'         => ['string' => self::CANARY, 'int' => 1, 'bool' => false, 'object' => (object) ['sub' => self::CANARY]],
            'email_verified' => ['int one' => 1, 'int zero' => 0, 'string true' => 'true', 'string' => self::CANARY, 'array' => [true]],
            'auth_time'      => $notInt,
            'session_id'     => $notString,
            'acr'            => $notString,
            'amr'            => [
                'string'             => self::CANARY,
                'int'                => 1,
                'associative array'  => ['method' => self::CANARY],
                'list with a gap'    => [1 => self::CANARY],
                'unordered keys'     => [1 => 'pwd', 0 => 'otp'],
                'int item'           => [1],
                'null item'          => ['pwd', null],
                'bool item'          => ['pwd', true],
                'nested array item'  => ['pwd', [self::CANARY]],
                'object item'        => [new \stdClass()],
            ],
            'expires_at'     => $notInt,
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

    /**
     * The whole message is compared: it names the failure and the key, and therefore carries
     * neither the rejected value nor the personal data present in the array.
     *
     * @param array<string,mixed> $data
     */
    private function assertRejected(array $data, string $detail): void
    {
        try {
            VerifiedIdentity::fromArray($data);
        } catch (\UnexpectedValueException $e) {
            $this->assertSame(VerifiedIdentity::class . ': ' . $detail, $e->getMessage());
            $this->assertNull($e->getPrevious());
            return;
        }
        $this->fail('Malformed data was accepted.');
    }
}
