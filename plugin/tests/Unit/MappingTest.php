<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace GlpiPlugin\Oidcsso\Tests\Unit;

use GlpiPlugin\Oidcsso\Provider;

/** Extraction of the claim values mapped to attributes (no database). */
final class MappingTest extends ProviderTestCase
{
    public function testMappedTakesFirstValueOfAnArrayClaim(): void
    {
        $p = $this->provider(['map_email' => 'mail']);
        $this->assertSame('a@example.org', $this->call(Provider::class, 'mapped', $p, ['mail' => ['a@example.org', 'b@example.org']], 'email'));
    }

    public function testMappedIsEmptyWhenClaimNameIsNotConfigured(): void
    {
        $p = $this->provider(['map_email' => '']);
        $this->assertSame('', $this->call(Provider::class, 'mapped', $p, ['mail' => 'a@example.org'], 'email'));
    }

    public function testMappedIgnoresNonScalarValues(): void
    {
        $p = $this->provider(['map_firstname' => 'given']);
        $this->assertSame('', $this->call(Provider::class, 'mapped', $p, ['given' => [['x' => 1]]], 'firstname'));
    }
}
