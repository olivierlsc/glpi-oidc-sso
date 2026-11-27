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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Storage;

use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Storage\DbReplayStore;
use GlpiPlugin\Oidcsso\Tests\Fixtures\FrozenClock;
use GlpiPlugin\Oidcsso\Tests\Integration\IntegrationTestCase;

/** Logout token identifiers recorded in the database. */
final class DbReplayStoreTest extends IntegrationTestCase
{
    /** Provider identifiers no real row of the instance uses. */
    private const PROVIDER = 900001;
    private const OTHER_PROVIDER = 900002;

    private FrozenClock $clock;

    private DbReplayStore $store;

    protected function setUp(): void
    {
        parent::setUp();
        $this->clock = new FrozenClock(time());
        $this->store = new DbReplayStore($this->clock);
    }

    /** @return list<array<string,mixed>> */
    private function rows(int $providerId = self::PROVIDER): array
    {
        global $DB;

        return iterator_to_array(
            $DB->request(['FROM' => Schema::LOGOUT_TOKENS, 'WHERE' => ['providers_id' => $providerId]]),
            false,
        );
    }

    public function testTheSameIdentifierIsAcceptedOnce(): void
    {
        $expires = $this->clock->time + 60;

        $this->assertTrue($this->store->remember(self::PROVIDER, 'jti-1', $expires));
        $this->assertFalse($this->store->remember(self::PROVIDER, 'jti-1', $expires));
        $this->assertFalse($this->store->remember(self::PROVIDER, 'jti-1', $expires + 3600), 'A later expiry changes nothing');
        $this->assertCount(1, $this->rows());
    }

    public function testTheIdentifierIsScopedToItsProvider(): void
    {
        $expires = $this->clock->time + 60;

        $this->assertTrue($this->store->remember(self::PROVIDER, 'jti-1', $expires));
        $this->assertTrue($this->store->remember(self::OTHER_PROVIDER, 'jti-1', $expires));
        $this->assertTrue($this->store->remember(self::PROVIDER, 'jti-2', $expires));
        $this->assertFalse($this->store->remember(self::OTHER_PROVIDER, 'jti-1', $expires));
    }

    public function testOnlyAHashIsStoredAndIdentifiersAreComparedExactly(): void
    {
        $expires = $this->clock->time + 60;
        $long    = str_repeat('j', 4000);

        foreach (['Token', 'token', 'token ', $long, $long . 'x'] as $jti) {
            $this->assertTrue($this->store->remember(self::PROVIDER, $jti, $expires), substr($jti, 0, 20));
        }

        $hashes = array_column($this->rows(), 'jti_hash');
        $this->assertContains(hash('sha256', 'Token'), $hashes);
        $this->assertNotContains('Token', $hashes);
    }

    public function testARecordCountsUntilItsExpiryThenIsRemoved(): void
    {
        $expires = $this->clock->time + 60;
        $this->store->remember(self::PROVIDER, 'jti-1', $expires);

        $this->clock->time = $expires;
        $this->assertFalse($this->store->remember(self::PROVIDER, 'jti-1', $expires), 'Still recorded at its expiry');

        $this->clock->time = $expires + 1;
        $this->assertTrue($this->store->remember(self::OTHER_PROVIDER, 'other', $expires + 60));
        $this->assertSame([], $this->rows(), 'Expired records are purged');
        $this->assertTrue($this->store->remember(self::PROVIDER, 'jti-1', $expires + 60));
    }

    public function testTheResultDoesNotDependOnTheDatabaseTimeZone(): void
    {
        global $DB;

        $previous = $DB->doQuery('SELECT @@session.time_zone AS tz')->fetch_assoc()['tz'];
        try {
            $DB->doQuery("SET time_zone = '+00:00'");
            $this->store->remember(self::PROVIDER, 'jti-1', $this->clock->time + 60);
            foreach (['+13:00', '-11:00'] as $zone) {
                $DB->doQuery("SET time_zone = '$zone'");
                $this->assertFalse($this->store->remember(self::PROVIDER, 'jti-1', $this->clock->time + 60), $zone);
            }
        } finally {
            $DB->doQuery("SET time_zone = '" . $DB->escape($previous) . "'");
        }
    }

    public function testAnExpiryBeyondTheColumnRangeIsStillRecorded(): void
    {
        $this->assertTrue($this->store->remember(self::PROVIDER, 'jti-far', PHP_INT_MAX));
        $this->assertFalse($this->store->remember(self::PROVIDER, 'jti-far', PHP_INT_MAX));
    }

    /** A failure that is not a duplicate must never be read as "first time seen" nor as a replay. */
    public function testAnotherDatabaseFailureIsNotHidden(): void
    {
        global $DB;

        $real = $DB;
        $DB   = new class () {
            public function delete(string $table, array $where): bool
            {
                return true;
            }

            public function insert(string $table, array $values): bool
            {
                throw new \RuntimeException('server has gone away');
            }

            /** @return list<never> */
            public function request(array $criteria): array
            {
                return [];
            }
        };
        try {
            $this->expectException(\RuntimeException::class);
            $this->expectExceptionMessage('server has gone away');
            $this->store->remember(self::PROVIDER, 'jti-1', $this->clock->time + 60);
        } finally {
            $DB = $real;
        }
    }
}
