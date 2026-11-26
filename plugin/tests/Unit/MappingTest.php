<?php

namespace GlpiPlugin\Oidcsso\Tests\Unit;

use GlpiPlugin\Oidcsso\Provider;

/** Extraction des valeurs de claim mappées sur les attributs (sans base de données). */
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
