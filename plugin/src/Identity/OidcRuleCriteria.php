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

use GlpiPlugin\Oidcsso\Install\Schema;

/**
 * OIDC criteria of the GLPI authorization rules (RuleRight), moved from GlpiPlugin\Oidcsso\Rights
 * with the same criteria names and input contract (ADR 005). Used by the hook.php rule hooks
 * (use_rules, getRuleCriteria, ruleCollectionPrepareInputDataForProcess) and the provider screen.
 * Static methods only.
 *
 * Every method works when the plugin tables are missing (plugin not installed yet, or the
 * uninstall request after the tables were dropped): the rule hooks are called for any rule
 * operation, deletion included, and must never raise an SQL error there.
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
        $claims = preg_split('/[\s,;]+/', $list, -1, PREG_SPLIT_NO_EMPTY);

        return array_values(array_unique($claims === false ? [] : $claims));
    }

    /**
     * Claims declared by all providers, sorted. Empty when the providers table does not exist.
     *
     * @return list<string>
     */
    public static function declaredClaims(): array
    {
        global $DB;

        if (!self::providersTableExists()) {
            return [];
        }
        $claims = [];
        foreach ($DB->request(['SELECT' => ['rule_claims'], 'FROM' => Schema::PROVIDERS]) as $row) {
            $claims = array_merge($claims, self::parseClaims((string) ($row['rule_claims'] ?? '')));
        }
        $claims = array_values(array_unique($claims));
        sort($claims);

        return $claims;
    }

    /**
     * Criteria added to the authorization rules (hook getRuleCriteria). Empty when the providers
     * table does not exist: the provider criterion is a dropdown on that table.
     *
     * @return array<string,mixed>
     */
    public static function criteria(): array
    {
        if (!self::providersTableExists()) {
            return [];
        }
        $criteria = [
            'oidcsso' => 'OpenID Connect', // title of the criteria group
            self::CRITERION_PROVIDER => [
                'table'     => Schema::PROVIDERS,
                'field'     => 'name',
                'name'      => __('OIDC provider', 'oidcsso'),
                'linkfield' => '',
                'type'      => 'dropdown',
                'virtual'   => true,
                'id'        => self::CRITERION_PROVIDER,
            ],
        ];
        foreach (self::declaredClaims() as $claim) {
            $criteria[self::CRITERION_PREFIX . $claim] = [
                'table'     => '',
                'field'     => self::CRITERION_PREFIX . $claim,
                'name'      => sprintf(__('OIDC claim: %s', 'oidcsso'), $claim),
                'linkfield' => '',
            ];
        }

        return $criteria;
    }

    /**
     * Authorization rules that use at least one OIDC criterion, for the provider screen.
     *
     * @return list<array{id:int,name:string,is_active:bool,has_action:bool}>
     */
    public static function oidcRules(): array
    {
        global $DB;

        $rules = [];
        $iterator = $DB->request([
            'SELECT'     => ['r.id', 'r.name', 'r.is_active'],
            'DISTINCT'   => true,
            'FROM'       => \Rule::getTable() . ' AS r',
            'INNER JOIN' => [\RuleCriteria::getTable() . ' AS c' => ['ON' => ['c' => 'rules_id', 'r' => 'id']]],
            'WHERE'      => [
                'r.sub_type' => \RuleRight::class,
                'OR'         => [
                    'c.criteria' => self::CRITERION_PROVIDER,
                    ['c.criteria' => ['LIKE', str_replace('_', '\\_', self::CRITERION_PREFIX) . '%']],
                ],
            ],
            'ORDER'      => 'r.name',
        ]);
        foreach ($iterator as $row) {
            $rules[] = [
                'id'         => (int) $row['id'],
                'name'       => (string) $row['name'],
                'is_active'  => (bool) $row['is_active'],
                'has_action' => countElementsInTable(\RuleAction::getTable(), ['rules_id' => $row['id']]) > 0,
            ];
        }

        return $rules;
    }

    /**
     * Values of the OIDC criteria when rules are evaluated (hook
     * ruleCollectionPrepareInputDataForProcess). Empty outside an OIDC login: the other
     * authentication methods provide no "oidc_provider" parameter. A multi-valued claim is passed
     * as a list. Only claims declared on a provider are read; values were already checked by
     * AccountResolver, and non-scalar items are dropped again here.
     *
     * @param array<string,mixed> $params
     *
     * @return array<string,string|int|list<string>>
     */
    public static function ruleInput(array $params): array
    {
        if (!isset($params['oidc_provider']) || !is_scalar($params['oidc_provider'])) {
            return [];
        }
        $input  = [self::CRITERION_PROVIDER => (int) $params['oidc_provider']];
        $claims = is_array($params['oidc_claims'] ?? null) ? $params['oidc_claims'] : [];
        foreach (self::declaredClaims() as $claim) {
            if (!array_key_exists($claim, $claims)) {
                continue;
            }
            $value = $claims[$claim];
            if (is_array($value)) {
                $input[self::CRITERION_PREFIX . $claim] = array_map(
                    'strval',
                    array_values(array_filter($value, 'is_scalar')),
                );
            } elseif (is_scalar($value)) {
                $input[self::CRITERION_PREFIX . $claim] = (string) $value;
            }
        }

        return $input;
    }

    private static function providersTableExists(): bool
    {
        global $DB;

        // No cache: the table is dropped during the uninstall request.
        return $DB->tableExists(Schema::PROVIDERS, false);
    }
}
