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
use GlpiPlugin\Oidcsso\Identity\OidcRuleCriteria;

/** Authorizations granted by the GLPI assignment rules from the OIDC claims. */
final class GlpiRulesTest extends IntegrationTestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        // Active rules of the instance are disabled (rolled back with the transaction) to isolate the tests.
        global $DB;
        $DB->update(\Rule::getTable(), ['is_active' => 0], ['sub_type' => 'RuleRight']);
        $this->reloadRules();
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        $this->reloadRules();
    }

    /** GLPI keeps the rule list in memory for the whole process. */
    private function reloadRules(): void
    {
        $list = \SingletonRuleList::getInstance('RuleRight', 0);
        $list->list = [];
        $list->load = 0;
    }

    private function profileId(string $name): int
    {
        return (int) array_key_first(getAllDataFromTable(\Profile::getTable(), ['name' => $name]));
    }

    /**
     * @param array<array{0:string,1:int,2:string}> $criteria [criterion, condition, pattern]
     * @param array<string,int|string>              $actions  field => value
     */
    private function rule(array $criteria, array $actions): void
    {
        $id = (new \RuleRight())->add([
            'name' => 'phpunit-' . uniqid(), 'sub_type' => 'RuleRight', 'match' => \Rule::AND_MATCHING,
            'is_active' => 1, 'entities_id' => 0, 'is_recursive' => 1,
        ]);
        $this->assertGreaterThan(0, $id);
        foreach ($criteria as [$criterion, $condition, $pattern]) {
            $this->assertNotFalse((new \RuleCriteria())->add(['rules_id' => $id, 'criteria' => $criterion, 'condition' => $condition, 'pattern' => $pattern]));
        }
        foreach ($actions as $field => $value) {
            $this->assertNotFalse((new \RuleAction())->add(['rules_id' => $id, 'action_type' => 'assign', 'field' => $field, 'value' => $value]));
        }
        $this->reloadRules();
    }

    private function rulesProvider(int $sync = 1, int $syncGroups = 0): Provider
    {
        return $this->createProvider([
            'rule_claims' => 'roles, organization',
            'sync_profiles' => $sync, 'sync_groups' => $syncGroups,
        ]);
    }

    /** @return string[] "profile@entity" of the user assignments */
    private function assignments(int $users_id): array
    {
        global $DB;
        $out = [];
        foreach ($DB->request(['FROM' => \Profile_User::getTable(), 'WHERE' => ['users_id' => $users_id]]) as $r) {
            $out[] = $r['profiles_id'] . '@' . $r['entities_id'];
        }
        sort($out);
        return $out;
    }

    public function testDeclaredClaimsBecomeRuleCriteria(): void
    {
        $this->rulesProvider();
        $criteria = (new \RuleRight())->getAllCriteria();
        $this->assertArrayHasKey(OidcRuleCriteria::CRITERION_PROVIDER, $criteria);
        $this->assertArrayHasKey(OidcRuleCriteria::CRITERION_PREFIX . 'roles', $criteria);
        $this->assertArrayHasKey(OidcRuleCriteria::CRITERION_PREFIX . 'organization', $criteria);
    }

    public function testOidcRulesAreListedForTheProviderScreen(): void
    {
        $this->rulesProvider();
        $this->rule([[OidcRuleCriteria::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'X']], ['profiles_id' => $this->profileId('Technician')]);
        $this->rule([['LOGIN', \Rule::PATTERN_IS, 'x']], ['profiles_id' => $this->profileId('Technician')]); // no OIDC criterion
        $this->rule([[OidcRuleCriteria::CRITERION_PROVIDER, \Rule::PATTERN_IS, '1']], []);

        $mine = array_values(array_filter(OidcRuleCriteria::oidcRules(), fn ($r) => str_starts_with($r['name'], 'phpunit-') && $r['is_active']));
        $this->assertCount(2, $mine);
        $this->assertEqualsCanonicalizing([true, false], array_column($mine, 'has_action'));
    }

    private function normalizeClaims(array $extra): array|false
    {
        $input = ['name' => 'phpunit', 'map_name' => 'sub', 'issuer' => 'https://op.example.org', 'client_id' => 'phpunit-' . uniqid(), 'client_secret' => 'x'] + $extra;
        return (new \ReflectionMethod(Provider::class, 'normalize'))->invoke(new Provider(), $input, null);
    }

    public function testClaimsFromTheTagFieldAreStoredWithoutDuplicates(): void
    {
        $out = $this->normalizeClaims(['rule_claims_submitted' => 1, 'rule_claims' => ['roles', 'organization', 'roles']]);
        $this->assertSame('roles, organization', $out['rule_claims']);
        $this->assertArrayNotHasKey('rule_claims_submitted', $out);
    }

    public function testRemovingEveryTagEmptiesTheClaims(): void
    {
        $this->assertSame('', $this->normalizeClaims(['rule_claims_submitted' => 1])['rule_claims']);
    }

    public function testClaimsGivenAsTextAreStillAccepted(): void
    {
        $this->assertSame('a, b', $this->normalizeClaims(['rule_claims' => 'a b,a'])['rule_claims']);
    }

    public function testInvalidOrTooLongClaimsAreRejected(): void
    {
        $this->assertFalse($this->normalizeClaims(['rule_claims_submitted' => 1, 'rule_claims' => ['<script>']]));
        $long = array_map(fn ($i) => str_repeat('c', 40) . $i, range(1, 8));
        $this->assertFalse($this->normalizeClaims(['rule_claims_submitted' => 1, 'rule_claims' => $long]));
    }

    /** @return array<int,array<string,mixed>> assignment rows of the user */
    private function rows(int $users_id): array
    {
        global $DB;
        return iterator_to_array($DB->request(['FROM' => \Profile_User::getTable(), 'WHERE' => ['users_id' => $users_id]]), false);
    }

}
