<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace GlpiPlugin\Oidcsso\Tests\Integration;

use GlpiPlugin\Oidcsso\Provider;

final class FindOrCreateUserTest extends IntegrationTestCase
{
    public function testUserIsCreatedFromClaims(): void
    {
        $p    = $this->createProvider(['map_email' => 'email']);
        $user = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.user', 'email' => 'p@example.org']);

        $this->assertGreaterThan(0, $user->getID());
        $this->assertSame('phpunit.user', $user->fields['name']);
        $this->assertSame(\Auth::EXTERNAL, (int) $user->fields['authtype']);
    }

    public function testExistingUserIsReused(): void
    {
        $p = $this->createProvider();
        $a = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.same']);
        $b = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.same']);
        $this->assertSame($a->getID(), $b->getID());
    }

    public function testMissingUsernameClaimIsRejected(): void
    {
        $this->expectException(\RuntimeException::class);
        Provider::findOrCreateUser($this->createProvider(), ['email' => 'x@example.org']);
    }

    public function testTrashedAccountIsRefused(): void
    {
        $p = $this->createProvider();
        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.trash']);
        global $DB;
        $DB->update(\User::getTable(), ['is_deleted' => 1], ['id' => $u->getID()]);

        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('trash');
        Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.trash']);
    }
}
