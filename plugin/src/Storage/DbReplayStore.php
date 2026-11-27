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

namespace GlpiPlugin\Oidcsso\Storage;

use Glpi\DBAL\QueryExpression;
use Glpi\DBAL\QueryFunction;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\Port\ReplayStore;
use Psr\Clock\ClockInterface;

/**
 * Logout token identifiers already seen. Only a hash of the identifier is stored, and the unique
 * key on (providers_id, jti_hash) decides between two concurrent requests carrying the same one.
 *
 * Times are converted by the database (FROM_UNIXTIME), so the result does not depend on the PHP
 * and database sessions using the same time zone.
 */
final class DbReplayStore implements ReplayStore
{
    /** Bounds of a TIMESTAMP column. */
    private const MIN_TIMESTAMP = 1;
    private const MAX_TIMESTAMP = 2147483647;

    public function __construct(private readonly ClockInterface $clock)
    {
    }

    public function remember(int $providerId, string $jti, int $expiresAt): bool
    {
        global $DB;

        // Expired records are removed first: they no longer count.
        $DB->delete(Schema::LOGOUT_TOKENS, [
            'date_expiration' => ['<', $this->fromUnixtime($this->clock->now()->getTimestamp())],
        ]);

        $key = ['providers_id' => $providerId, 'jti_hash' => hash('sha256', $jti)];
        try {
            $DB->insert(Schema::LOGOUT_TOKENS, $key + ['date_expiration' => $this->fromUnixtime($expiresAt)]);
        } catch (\RuntimeException $e) {
            // The exception of a duplicate key differs between GLPI versions: look for the record.
            if (count($DB->request(['FROM' => Schema::LOGOUT_TOKENS, 'WHERE' => $key])) > 0) {
                return false;
            }
            throw $e;
        }

        return true;
    }

    private function fromUnixtime(int $timestamp): QueryExpression
    {
        $timestamp = max(self::MIN_TIMESTAMP, min(self::MAX_TIMESTAMP, $timestamp));

        return QueryFunction::fromUnixtime(new QueryExpression((string) $timestamp));
    }
}
