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

use GlpiPlugin\Oidcsso\Oidc\LogoutNotice;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use Psr\Clock\ClockInterface;

/**
 * OIDC sessions, table glpi_plugin_oidcsso_sessions.
 *
 * The session reference is random and kept in $_SESSION; only its sha256 is stored (session_ref),
 * as are the sha256 of the identity and of the OP "sid".
 */
final class SessionRegistry
{
    /** Closed or revoked rows are purged after this delay, in seconds. */
    public const PURGE_CLOSED_AFTER = 86400;

    /** Rows older than this are purged, in seconds. */
    public const PURGE_CREATED_AFTER = 30 * 86400;

    public function __construct(private readonly ClockInterface $clock)
    {
    }

    /**
     * @param ?string $coreSessionUid GLPI 12 login session UID (Compat::coreLoginSessionUid()), null on 11
     *
     * @return string session reference to keep in $_SESSION (never stored in clear)
     */
    public function register(int $usersId, VerifiedIdentity $identity, ?string $coreSessionUid): string
    {
        throw new \LogicException('not implemented');
    }

    public function close(#[\SensitiveParameter] string $sessionRef): void
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Marks as revoked the open sessions matching the notice: by sid when present, else by sub of
     * that issuer.
     *
     * @return list<array{session_ref:string, core_session_uid:?string}>
     */
    public function revokeMatching(LogoutNotice $notice): array
    {
        throw new \LogicException('not implemented');
    }

    public function isRevoked(#[\SensitiveParameter] string $sessionRef): bool
    {
        throw new \LogicException('not implemented');
    }

    /** Closed or revoked > 1 day, created > 30 days. */
    public function purge(): void
    {
        throw new \LogicException('not implemented');
    }
}
