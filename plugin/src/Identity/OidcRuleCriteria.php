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

/**
 * OIDC criteria of the GLPI authorization rules (RuleRight), moved from GlpiPlugin\Oidcsso\Rights
 * with the same criteria names and input contract (ADR 005). Used by the hook.php rule hooks
 * (use_rules, getRuleCriteria, ruleCollectionPrepareInputDataForProcess) and the provider screen.
 * Static methods only.
 */
final class OidcRuleCriteria
{
    public const CRITERION_PROVIDER = 'oidc_provider';
    public const CRITERION_PREFIX = 'oidc_claim_';

    /**
     * Claim names of an input such as "a, b c" (no duplicate).
     *
     * @return list<string>
     */
    public static function parseClaims(string $list): array
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Claims declared by all providers, sorted.
     *
     * @return list<string>
     */
    public static function declaredClaims(): array
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Criteria added to the authorization rules (hook getRuleCriteria).
     *
     * @return array<string,mixed>
     */
    public static function criteria(): array
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Authorization rules that use at least one OIDC criterion, for the provider screen.
     *
     * @return list<array{id:int,name:string,is_active:bool,has_action:bool}>
     */
    public static function oidcRules(): array
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Values of the OIDC criteria when rules are evaluated (hook
     * ruleCollectionPrepareInputDataForProcess). Empty outside an OIDC login.
     *
     * @param array<string,mixed> $params
     *
     * @return array<string,string|int|list<string>>
     */
    public static function ruleInput(array $params): array
    {
        throw new \LogicException('not implemented');
    }
}
