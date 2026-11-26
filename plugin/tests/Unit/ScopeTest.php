<?php

namespace GlpiPlugin\Oidcsso\Tests\Unit;

use GlpiPlugin\Oidcsso\Provider;
/** Découpe des scopes saisis (liste de l'écran ou chaîne). */
final class ScopeTest extends ProviderTestCase
{
    public function testAStringIsSplitOnWhitespaceWithoutDuplicates(): void
    {
        $this->assertSame(['openid', 'email'], Provider::parseScopes("  openid\t email openid "));
    }

    public function testAListFromTheTagFieldIsAccepted(): void
    {
        $this->assertSame(['openid', 'api://glpi/.default'], Provider::parseScopes(['openid', 'api://glpi/.default', ['x']]));
    }

    public function testAnEmptyValueGivesNoScope(): void
    {
        $this->assertSame([], Provider::parseScopes(''));
        $this->assertSame([], Provider::parseScopes([]));
    }

    public function testTheSubmittedListIsStoredWithTheMandatoryScope(): void
    {
        $input = $this->call($this->provider(), 'normalize', ['scope_submitted' => '1', 'scope' => ['email', 'profile']], 1);
        $this->assertSame('openid email profile', $input['scope']);
        $this->assertArrayNotHasKey('scope_submitted', $input);
    }

    public function testRemovingEveryTagKeepsOpenid(): void
    {
        $input = $this->call($this->provider(), 'normalize', ['scope_submitted' => '1'], 1);
        $this->assertSame('openid', $input['scope']);
    }

    public function testAnInvalidScopeIsRefused(): void
    {
        $this->assertFalse($this->call($this->provider(), 'normalize', ['scope' => 'openid a"b'], 1));
    }
}
