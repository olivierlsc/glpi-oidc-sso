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
use GlpiPlugin\Oidcsso\Identity\MfaPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Values of the enums stored in the database. */
final class EnumValueTest extends TestCase
{
    /** Size of the varchar columns `mfa_policy` and `link_method`. */
    private const COLUMN_LENGTH = 32;

    /** @return iterable<string,array{class-string<\BackedEnum>,array<string,string>}> */
    public static function enums(): iterable
    {
        yield 'MFA policy' => [MfaPolicy::class, ['GlpiTotp' => 'glpi_totp', 'TrustProvider' => 'trust_provider']];
        yield 'link method' => [LinkMethod::class, [
            'Existing'       => 'existing',
            'Provisioned'    => 'provisioned',
            'Email'          => 'email',
            'Username'       => 'username',
            'LegacyUsername' => 'legacy_username',
        ]];
    }

    /**
     * @param class-string<\BackedEnum> $enum
     * @param array<string,string>      $expected case name => stored value
     */
    #[DataProvider('enums')]
    public function testTheStoredValuesAreStableAndFitTheColumn(string $enum, array $expected): void
    {
        $actual = [];
        foreach ($enum::cases() as $case) {
            $actual[$case->name] = $case->value;
            $this->assertLessThanOrEqual(self::COLUMN_LENGTH, strlen($case->value), $case->name);
            $this->assertSame($case, $enum::from($case->value));
        }

        $this->assertEquals($expected, $actual);
        $this->assertNull($enum::tryFrom(''));
        $this->assertNull($enum::tryFrom('unknown'));
    }
}
