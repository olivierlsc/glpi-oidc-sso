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

namespace GlpiPlugin\Oidcsso\Identity;

use Glpi\DBAL\QueryExpression;
use GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\LogoutNotice;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use Psr\Clock\ClockInterface;

/**
 * OIDC sessions, table glpi_plugin_oidcsso_sessions.
 *
 * The session reference is random and kept in $_SESSION; only its sha256 is stored (session_ref),
 * as are the sha256 of the identity (same hash as the identities table) and of the OP "sid".
 * Rows are matched within the provider of the logout token, which is the audience it was
 * validated for. Times are computed by the database from the clock (FROM_UNIXTIME).
 */
final class SessionRegistry
{
    /** Closed or revoked rows are purged after this delay, in seconds. */
    public const PURGE_CLOSED_AFTER = 86400;

    /** Rows older than this are purged, in seconds. */
    public const PURGE_CREATED_AFTER = 30 * 86400;

    /** Length of a core login session UID column (varchar(64)). */
    private const MAX_CORE_UID_LENGTH = 64;

    public function __construct(private readonly ClockInterface $clock)
    {
    }

    /**
     * Records an open OIDC session. Old rows are purged first.
     *
     * @param ?string $coreSessionUid GLPI 12 login session UID (Compat::coreLoginSessionUid()), null on 11
     *
     * @return string session reference to keep in $_SESSION (never stored in clear)
     */
    public function register(int $usersId, VerifiedIdentity $identity, ?string $coreSessionUid): string
    {
        global $DB;

        $this->purge();

        $reference = bin2hex(random_bytes(32));
        if ($coreSessionUid !== null && ($coreSessionUid === '' || strlen($coreSessionUid) > self::MAX_CORE_UID_LENGTH)) {
            // Not a UID the core can revoke later: the session ends at its next request instead.
            $coreSessionUid = null;
        }
        $DB->insert(Schema::SESSIONS, [
            'session_ref'      => self::hash($reference),
            'providers_id'     => $identity->providerId,
            'users_id'         => $usersId,
            'identity_hash'    => IdentityLinks::identityHash($identity->issuer, $identity->subject),
            'sid_hash'         => $identity->sessionId !== null ? self::hash($identity->sessionId) : null,
            'core_session_uid' => $coreSessionUid,
            'date_creation'    => $this->now(),
        ]);

        return $reference;
    }

    public function close(#[\SensitiveParameter] string $sessionRef): void
    {
        global $DB;

        if (!self::isWellFormed($sessionRef)) {
            return;
        }
        $DB->update(
            Schema::SESSIONS,
            ['date_closed' => $this->now()],
            ['session_ref' => self::hash($sessionRef), 'date_closed' => null],
        );
    }

    /**
     * Records the OP session id of a new authentication of the same session (re-authentication),
     * so that a later back-channel logout by "sid" still finds it.
     */
    public function updateSessionId(#[\SensitiveParameter] string $sessionRef, ?string $sessionId): void
    {
        global $DB;

        if (!self::isWellFormed($sessionRef) || $sessionId === null) {
            return;
        }
        $DB->update(
            Schema::SESSIONS,
            ['sid_hash' => self::hash($sessionId)],
            ['session_ref' => self::hash($sessionRef)],
        );
    }

    /**
     * Marks as revoked the open sessions of the notice's provider that match it:
     * - "sid" and "sub": the session with that sid and identity, or a session of that identity
     *   recorded without sid;
     * - "sid" only: the session with that sid;
     * - "sub" only: every session of that identity (iss, sub).
     *
     * @return list<array{session_ref_hash:string, core_session_uid:?string}> sha256 of the reference (the
     *         clear reference only exists in the browser session)
     */
    public function revokeMatching(LogoutNotice $notice): array
    {
        global $DB;

        $identityHash = $notice->subject !== null
            ? IdentityLinks::identityHash($notice->issuer, $notice->subject)
            : null;
        $sidHash = $notice->sessionId !== null ? self::hash($notice->sessionId) : null;

        $where = [
            'providers_id' => $notice->providerId,
            'date_closed'  => null,
            'date_revoked' => null,
        ];
        if ($sidHash !== null && $identityHash !== null) {
            $where[] = ['OR' => [
                ['sid_hash' => $sidHash, 'identity_hash' => $identityHash],
                ['sid_hash' => null, 'identity_hash' => $identityHash],
            ]];
        } elseif ($sidHash !== null) {
            $where['sid_hash'] = $sidHash;
        } elseif ($identityHash !== null) {
            $where['identity_hash'] = $identityHash;
        } else {
            return [];
        }

        $ids     = [];
        $revoked = [];
        foreach ($DB->request(['SELECT' => ['id', 'session_ref', 'core_session_uid'], 'FROM' => Schema::SESSIONS, 'WHERE' => $where]) as $row) {
            $ids[]     = (int) $row['id'];
            $revoked[] = [
                'session_ref_hash' => (string) $row['session_ref'],
                'core_session_uid' => $row['core_session_uid'] !== null && $row['core_session_uid'] !== ''
                    ? (string) $row['core_session_uid']
                    : null,
            ];
        }
        if ($ids !== []) {
            $DB->update(
                Schema::SESSIONS,
                ['date_revoked' => $this->now()],
                ['id' => $ids, 'date_revoked' => null],
            );
        }

        return $revoked;
    }

    /**
     * True when the OIDC session must end: revoked, closed, unknown (purged, never recorded) or
     * malformed reference. Fails closed.
     */
    public function isRevoked(#[\SensitiveParameter] string $sessionRef): bool
    {
        global $DB;

        if (!self::isWellFormed($sessionRef)) {
            return true;
        }
        $row = $DB->request([
            'SELECT' => ['date_closed', 'date_revoked'],
            'FROM'   => Schema::SESSIONS,
            'WHERE'  => ['session_ref' => self::hash($sessionRef)],
            'LIMIT'  => 1,
        ])->current();

        return !is_array($row) || $row['date_revoked'] !== null || $row['date_closed'] !== null;
    }

    /** Closed or revoked > 1 day, created > 30 days. */
    public function purge(): void
    {
        global $DB;

        $now = $this->clock->now()->getTimestamp();
        $endedBefore   = IdentityLinks::fromUnixtime($now - self::PURGE_CLOSED_AFTER);
        $createdBefore = IdentityLinks::fromUnixtime($now - self::PURGE_CREATED_AFTER);

        $DB->delete(Schema::SESSIONS, [
            'OR' => [
                ['date_closed' => ['<', $endedBefore]],
                ['date_revoked' => ['<', $endedBefore]],
                ['date_creation' => ['<', $createdBefore]],
            ],
        ]);
    }

    private function now(): QueryExpression
    {
        return IdentityLinks::fromUnixtime($this->clock->now()->getTimestamp());
    }

    private static function hash(string $value): string
    {
        return hash('sha256', $value);
    }

    /** References are 64 lowercase hexadecimal characters (register()). */
    private static function isWellFormed(string $sessionRef): bool
    {
        return preg_match('/^[0-9a-f]{64}$/D', $sessionRef) === 1;
    }
}
