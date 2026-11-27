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

use GlpiPlugin\Oidcsso\Identity\Exception\AccountRefusedException;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

/**
 * Finds or creates the GLPI user of a verified identity (ADR 004, ADR 005).
 *
 * Order: link on (iss, sub) in glpi_plugin_oidcsso_identities; then, when enabled, first link by
 * verified e-mail, by username, or transitional username link; then provisioning; then attribute
 * synchronisation and authorization rules (RuleRightCollection). Writes go through User,
 * Profile_User and Group_User so that rules, history and hooks apply. Claims are untrusted.
 */
final class AccountResolver
{
    /** Rights that make an account privileged when granted with UPDATE by any assigned profile (ADR 004). */
    public const PRIVILEGED_RIGHTS = ['config', 'profile', 'user', 'rule_ldap'];

    /** Claim bounds (ADR 005): scalars or lists of scalars only. */
    public const MAX_CLAIM_STRING_LENGTH = 255;
    public const MAX_CLAIM_LIST_ITEMS = 100;

    public function __construct(
        private readonly ClockInterface $clock,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * Link lookup, optional first link, provisioning, attribute sync, authorization rules.
     * Concurrent first logins: the unique index on identities decides; the loser re-reads.
     *
     * @throws AccountRefusedException
     */
    public function resolve(VerifiedIdentity $identity, ProviderPolicy $policy): ResolvedAccount
    {
        throw new \LogicException('not implemented');
    }
}
