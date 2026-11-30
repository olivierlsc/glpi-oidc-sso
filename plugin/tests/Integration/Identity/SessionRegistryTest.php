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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Identity;

use GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks;
use GlpiPlugin\Oidcsso\Identity\SessionRegistry;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\LogoutNotice;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use PHPUnit\Framework\Attributes\DataProvider;

/** SessionRegistry: recording, revocation scoped to the provider of the notice, purge, fail closed. */
final class SessionRegistryTest extends IdentityTestCase
{
    private SessionRegistry $registry;

    protected function setUp(): void
    {
        parent::setUp();
        $this->registry = new SessionRegistry($this->clock);
    }

    private function identityOf(int $providerId, string $subject, ?string $sid, string $issuer = self::ISSUER): VerifiedIdentity
    {
        return new VerifiedIdentity($providerId, $issuer, $subject, ['sub' => $subject], false, null, $sid, null, [], $this->clock->time + 300);
    }

    private function register(int $providerId, string $subject, ?string $sid = null, ?string $uid = null, string $issuer = self::ISSUER): string
    {
        return $this->registry->register(1, $this->identityOf($providerId, $subject, $sid, $issuer), $uid);
    }

    private function notice(?string $subject, ?string $sid, int $providerId = self::PROVIDER_ID, string $issuer = self::ISSUER): LogoutNotice
    {
        return new LogoutNotice($providerId, $issuer, $subject, $sid, 'jti-' . bin2hex(random_bytes(3)));
    }

    /** @return array<string,mixed>|null */
    private function row(string $reference): ?array
    {
        global $DB;

        $row = $DB->request(['FROM' => Schema::SESSIONS, 'WHERE' => ['session_ref' => hash('sha256', $reference)]])->current();

        return is_array($row) ? $row : null;
    }

    /** @param list<string> $references @return list<string> hashes, sorted */
    private function hashes(array $references): array
    {
        $hashes = array_map(static fn (string $reference): string => hash('sha256', $reference), $references);
        sort($hashes);

        return $hashes;
    }

    /** @param list<array{session_ref_hash:string,core_session_uid:?string}> $revoked @return list<string> */
    private function revokedHashes(array $revoked): array
    {
        $hashes = array_column($revoked, 'session_ref_hash');
        sort($hashes);

        return $hashes;
    }

    // --- recording -----------------------------------------------------------------------------

    public function testARegisteredSessionStoresOnlyHashes(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-1', 'core-uid-1');

        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/D', $reference);
        $row = $this->row($reference);
        $this->assertSame([self::PROVIDER_ID, 1, 'core-uid-1'], [(int) $row['providers_id'], (int) $row['users_id'], $row['core_session_uid']]);
        $this->assertSame(IdentityLinks::identityHash(self::ISSUER, 'sub-1'), $row['identity_hash']);
        $this->assertSame(hash('sha256', 'sid-1'), $row['sid_hash']);
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS, ['session_ref' => $reference]));
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS, ['sid_hash' => 'sid-1']));
        $this->assertNull($row['date_closed']);
        $this->assertNull($row['date_revoked']);
        $this->assertNotNull($row['date_creation']);
    }

    public function testEveryRegistrationGetsANewRandomReference(): void
    {
        $this->assertNotSame($this->register(self::PROVIDER_ID, 'sub-1'), $this->register(self::PROVIDER_ID, 'sub-1'));
    }

    public function testASessionWithoutSidStoresNone(): void
    {
        $this->assertNull($this->row($this->register(self::PROVIDER_ID, 'sub-1', null))['sid_hash']);
    }

    /** @return iterable<string,array{?string,?string}> */
    public static function coreUids(): iterable
    {
        yield 'none (GLPI 11)' => [null, null];
        yield 'a uid' => ['abc', 'abc'];
        yield '64 characters' => [str_repeat('u', 64), str_repeat('u', 64)];
        yield '65 characters' => [str_repeat('u', 65), null];
        yield 'empty' => ['', null];
    }

    #[DataProvider('coreUids')]
    public function testTheCoreSessionUidIsKeptOnlyWhenTheCoreCanRevokeIt(?string $given, ?string $stored): void
    {
        $this->assertSame($stored, $this->row($this->register(self::PROVIDER_ID, 'sub-1', null, $given))['core_session_uid']);
    }

    // --- fail closed ---------------------------------------------------------------------------

    public function testAFreshSessionIsNotRevoked(): void
    {
        $this->assertFalse($this->registry->isRevoked($this->register(self::PROVIDER_ID, 'sub-1')));
    }

    /** @return iterable<string,array{string}> */
    public static function unusableReferences(): iterable
    {
        yield 'unknown' => [str_repeat('a', 64)];
        yield 'empty' => [''];
        yield 'too short' => [str_repeat('a', 63)];
        yield 'too long' => [str_repeat('a', 65)];
        yield 'upper case' => [str_repeat('A', 64)];
        yield 'not hexadecimal' => [str_repeat('g', 64)];
        yield 'with a newline' => [str_repeat('a', 64) . "\n"];
        yield 'injection' => ["' OR '1'='1"];
    }

    #[DataProvider('unusableReferences')]
    public function testAnUnknownOrMalformedReferenceIsRevoked(string $reference): void
    {
        $this->register(self::PROVIDER_ID, 'sub-1');

        $this->assertTrue($this->registry->isRevoked($reference));
    }

    public function testAClosedSessionIsRevokedAndClosingIsIdempotent(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'sub-1');

        $this->registry->close($reference);
        $closedAt = $this->row($reference)['date_closed'];
        $this->clock->time += 3600;
        $this->registry->close($reference);

        $this->assertTrue($this->registry->isRevoked($reference));
        $this->assertNotNull($closedAt);
        $this->assertSame($closedAt, $this->row($reference)['date_closed'], 'The first closing date is kept');
    }

    public function testClosingAnUnusableReferenceChangesNothing(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'sub-1');

        foreach (['', 'junk', strtoupper($reference), "'; DROP TABLE x; --"] as $junk) {
            $this->registry->close($junk);
        }

        $this->assertFalse($this->registry->isRevoked($reference));
    }

    // --- revocation ----------------------------------------------------------------------------

    public function testRevokingBySubjectEndsEverySessionOfTheIdentity(): void
    {
        $a     = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-a', 'uid-a');
        $b     = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-b');
        $other = $this->register(self::PROVIDER_ID, 'sub-2', 'sid-c');

        $revoked = $this->registry->revokeMatching($this->notice('sub-1', null));

        $this->assertSame($this->hashes([$a, $b]), $this->revokedHashes($revoked));
        $this->assertTrue($this->registry->isRevoked($a));
        $this->assertTrue($this->registry->isRevoked($b));
        $this->assertFalse($this->registry->isRevoked($other));
        $byHash = array_column($revoked, 'core_session_uid', 'session_ref_hash');
        $this->assertSame('uid-a', $byHash[hash('sha256', $a)]);
        $this->assertNull($byHash[hash('sha256', $b)]);
    }

    public function testRevokingBySidEndsOnlyThatSession(): void
    {
        $a = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-a');
        $b = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-b');
        $c = $this->register(self::PROVIDER_ID, 'sub-2', 'sid-a');

        $revoked = $this->registry->revokeMatching($this->notice(null, 'sid-a'));

        $this->assertSame($this->hashes([$a, $c]), $this->revokedHashes($revoked), 'The sid alone designates the OP session');
        $this->assertFalse($this->registry->isRevoked($b));
    }

    public function testASidWithASubjectEndsTheMatchingSessionAndThoseRecordedWithoutSid(): void
    {
        $matching = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-a');
        $noSid    = $this->register(self::PROVIDER_ID, 'sub-1', null);
        $otherSid = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-b');
        $otherSub = $this->register(self::PROVIDER_ID, 'sub-2', 'sid-a');

        $revoked = $this->registry->revokeMatching($this->notice('sub-1', 'sid-a'));

        $this->assertSame($this->hashes([$matching, $noSid]), $this->revokedHashes($revoked));
        $this->assertFalse($this->registry->isRevoked($otherSid));
        $this->assertFalse($this->registry->isRevoked($otherSub));
    }

    public function testRevocationNeverCrossesTheBoundaryOfTheProvider(): void
    {
        $mine  = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-a');
        $other = $this->register(8, 'sub-1', 'sid-a');

        $this->assertSame($this->hashes([$mine]), $this->revokedHashes($this->registry->revokeMatching($this->notice('sub-1', 'sid-a'))));
        $this->assertFalse($this->registry->isRevoked($other));

        $this->assertSame([], $this->registry->revokeMatching($this->notice('sub-1', null)), 'Nothing left for this provider');
        $this->assertSame($this->hashes([$other]), $this->revokedHashes($this->registry->revokeMatching($this->notice('sub-1', 'sid-a', 8))));
        $this->assertTrue($this->registry->isRevoked($other));
    }

    public function testRevocationIsScopedToTheIssuerOfTheIdentity(): void
    {
        $mine = $this->register(self::PROVIDER_ID, 'sub-1');

        $this->assertSame([], $this->registry->revokeMatching($this->notice('sub-1', null, self::PROVIDER_ID, 'https://other-op.example.org')));
        $this->assertFalse($this->registry->isRevoked($mine));
    }

    public function testTheSameSessionIsRevokedOnlyOnce(): void
    {
        $this->register(self::PROVIDER_ID, 'sub-1');

        $this->assertCount(1, $this->registry->revokeMatching($this->notice('sub-1', null)));
        $this->assertSame([], $this->registry->revokeMatching($this->notice('sub-1', null)));
    }

    public function testAClosedSessionIsNotRevokedAgain(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'sub-1');
        $this->registry->close($reference);

        $this->assertSame([], $this->registry->revokeMatching($this->notice('sub-1', null)));
        $this->assertNull($this->row($reference)['date_revoked']);
    }

    public function testANoticeWithoutSubjectNorSidRevokesNothing(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'sub-1');

        $this->assertSame([], $this->registry->revokeMatching($this->notice(null, null)));
        $this->assertFalse($this->registry->isRevoked($reference));
    }

    public function testAnUnknownSubjectOrSidRevokesNothing(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-a');

        $this->assertSame([], $this->registry->revokeMatching($this->notice('sub-9', null)));
        $this->assertSame([], $this->registry->revokeMatching($this->notice(null, 'sid-9')));
        $this->assertSame([], $this->registry->revokeMatching($this->notice('sub-9', 'sid-a')));
        $this->assertFalse($this->registry->isRevoked($reference));
    }

    public function testSubjectsAndSidsAreComparedExactly(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'Sub-1', 'Sid-A');

        foreach ([$this->notice('sub-1', null), $this->notice('Sub-1 ', null), $this->notice(null, 'sid-a'), $this->notice(null, "Sid-A\0")] as $notice) {
            $this->assertSame([], $this->registry->revokeMatching($notice));
        }
        $this->assertFalse($this->registry->isRevoked($reference));
    }

    public function testTheSidOfARecordedSessionCanBeUpdated(): void
    {
        $reference = $this->register(self::PROVIDER_ID, 'sub-1', 'sid-a');

        $this->registry->updateSessionId($reference, 'sid-new');
        $this->registry->updateSessionId($reference, null);
        $this->registry->updateSessionId('junk', 'sid-x');

        $this->assertSame(hash('sha256', 'sid-new'), $this->row($reference)['sid_hash']);
        $this->assertSame([], $this->registry->revokeMatching($this->notice(null, 'sid-a')));
        $this->assertCount(1, $this->registry->revokeMatching($this->notice(null, 'sid-new')));
    }

    // --- purge ---------------------------------------------------------------------------------

    private function age(string $reference, string $column, int $secondsAgo): void
    {
        global $DB;

        $DB->update(Schema::SESSIONS, [$column => IdentityLinks::fromUnixtime($this->clock->time - $secondsAgo)], ['session_ref' => hash('sha256', $reference)]);
    }

    public function testClosedOrRevokedSessionsArePurgedAfterADayAndOldSessionsAfterThirtyDays(): void
    {
        $young       = $this->register(self::PROVIDER_ID, 'sub-1');
        $closedNew   = $this->register(self::PROVIDER_ID, 'sub-2');
        $closedOld   = $this->register(self::PROVIDER_ID, 'sub-3');
        $revokedNew  = $this->register(self::PROVIDER_ID, 'sub-4');
        $revokedOld  = $this->register(self::PROVIDER_ID, 'sub-5');
        $openOld     = $this->register(self::PROVIDER_ID, 'sub-6');
        $openAlmost  = $this->register(self::PROVIDER_ID, 'sub-7');
        $this->age($closedNew, 'date_closed', 86400 - 60);
        $this->age($closedOld, 'date_closed', 86400 + 60);
        $this->age($revokedNew, 'date_revoked', 3600);
        $this->age($revokedOld, 'date_revoked', 2 * 86400);
        $this->age($openOld, 'date_creation', 30 * 86400 + 60);
        $this->age($openAlmost, 'date_creation', 30 * 86400 - 60);

        $this->registry->purge();

        foreach ([$young, $closedNew, $revokedNew, $openAlmost] as $kept) {
            $this->assertNotNull($this->row($kept), 'kept');
        }
        foreach ([$closedOld, $revokedOld, $openOld] as $purged) {
            $this->assertNull($this->row($purged), 'purged');
        }
    }

    public function testRegisteringPurgesOldRows(): void
    {
        $old = $this->register(self::PROVIDER_ID, 'sub-1');
        $this->registry->close($old);
        $this->age($old, 'date_closed', 2 * 86400);

        $this->register(self::PROVIDER_ID, 'sub-2');

        $this->assertNull($this->row($old));
        $this->assertTrue($this->registry->isRevoked($old), 'A purged session is unknown, hence revoked');
    }
}
