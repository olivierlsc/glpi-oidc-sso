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

namespace GlpiPlugin\Oidcsso\Identity\Internal;

use Glpi\DBAL\QueryExpression;
use Glpi\DBAL\QueryFunction;
use GlpiPlugin\Oidcsso\Identity\LinkMethod;
use GlpiPlugin\Oidcsso\Install\Schema;
use Psr\Clock\ClockInterface;

/**
 * Links between an identity (iss, sub) and a GLPI user, table glpi_plugin_oidcsso_identities
 * (ADR 004). The identity is found through sha256(iss "\n" sub), so that neither the collation of
 * the table nor the index size matter. The unique keys (identity_hash) and (users_id, issuer_hash)
 * decide between concurrent first logins.
 *
 * Internal to the identity layer.
 */
final class IdentityLinks
{
    public function __construct(private readonly ClockInterface $clock)
    {
    }

    public static function identityHash(string $issuer, string $subject): string
    {
        return hash('sha256', $issuer . "\n" . $subject);
    }

    public static function issuerHash(string $issuer): string
    {
        return hash('sha256', $issuer);
    }

    /** GLPI user linked to the identity, or null. */
    public function findUserId(string $issuer, string $subject): ?int
    {
        global $DB;

        $row = $DB->request([
            'SELECT' => ['users_id'],
            'FROM'   => Schema::IDENTITIES,
            'WHERE'  => ['identity_hash' => self::identityHash($issuer, $subject)],
            'LIMIT'  => 1,
        ])->current();

        // No row: null or false depending on the driver.
        return is_array($row) ? (int) $row['users_id'] : null;
    }

    /** True when the user is linked to an identity of this issuer. */
    public function isUserLinkedForIssuer(int $usersId, string $issuer): bool
    {
        global $DB;

        return count($DB->request([
            'SELECT' => ['id'],
            'FROM'   => Schema::IDENTITIES,
            'WHERE'  => ['users_id' => $usersId, 'issuer_hash' => self::issuerHash($issuer)],
            'LIMIT'  => 1,
        ])) > 0;
    }

    /**
     * Records the link. The unique keys decide between concurrent requests: when the identity was
     * linked meanwhile, the user it is linked to is returned instead of $usersId.
     *
     * @return int|null the user the identity is now linked to; null when $usersId got linked to
     *                  another identity of the same issuer meanwhile
     */
    public function create(
        int $providerId,
        string $issuer,
        string $subject,
        int $usersId,
        LinkMethod $method,
    ): ?int {
        global $DB;

        $now = $this->now();
        try {
            $DB->insert(Schema::IDENTITIES, [
                'identity_hash' => self::identityHash($issuer, $subject),
                'issuer'        => $issuer,
                'sub'           => $subject,
                'providers_id'  => $providerId,
                'users_id'      => $usersId,
                'issuer_hash'   => self::issuerHash($issuer),
                'link_method'   => $method->value,
                'date_creation' => $now,
                'last_login'    => $now,
            ]);
        } catch (\RuntimeException $e) {
            // The exception of a duplicate key differs between GLPI versions: look at the rows.
            $linked = $this->findUserId($issuer, $subject);
            if ($linked !== null) {
                return $linked;
            }
            if ($this->isUserLinkedForIssuer($usersId, $issuer)) {
                return null;
            }
            throw $e;
        }

        return $usersId;
    }

    /** Removes a link whose user no longer exists. */
    public function removeOrphan(string $issuer, string $subject, int $usersId): void
    {
        global $DB;

        $DB->delete(Schema::IDENTITIES, [
            'identity_hash' => self::identityHash($issuer, $subject),
            'users_id'      => $usersId,
        ]);
    }

    public function touch(string $issuer, string $subject): void
    {
        global $DB;

        $DB->update(
            Schema::IDENTITIES,
            ['last_login' => $this->now()],
            ['identity_hash' => self::identityHash($issuer, $subject)],
        );
    }

    /**
     * Time computed by the database from a Unix time, so that the stored value does not depend on
     * the PHP and database sessions using the same time zone (same practice as DbReplayStore).
     */
    public static function fromUnixtime(int $timestamp): QueryExpression
    {
        // Bounds of a TIMESTAMP column.
        $timestamp = max(1, min(2147483647, $timestamp));

        return QueryFunction::fromUnixtime(new QueryExpression((string) $timestamp));
    }

    private function now(): QueryExpression
    {
        return self::fromUnixtime($this->clock->now()->getTimestamp());
    }
}
