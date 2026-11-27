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
use GlpiPlugin\Oidcsso\Rights;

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
        $this->assertArrayHasKey(Rights::CRITERION_PROVIDER, $criteria);
        $this->assertArrayHasKey(Rights::CRITERION_PREFIX . 'roles', $criteria);
        $this->assertArrayHasKey(Rights::CRITERION_PREFIX . 'organization', $criteria);
    }

    public function testRuleOnAMultiValuedClaimGrantsProfileAndEntity(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-r1', 'entities_id' => 0]);
        $tech   = $this->profileId('Technician');
        $p      = $this->rulesProvider();
        $this->rule(
            [[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'MANAGER']],
            ['profiles_id' => $tech, 'entities_id' => $entity, 'is_recursive' => 1]
        );

        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r1', 'roles' => ['OTHER', 'MANAGER']]);
        $this->assertSame([$tech . '@' . $entity], $this->assignments($u->getID()));
    }

    public function testProfileIsWithdrawnWhenTheClaimValueDisappears(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-r2', 'entities_id' => 0]);
        $tech   = $this->profileId('Technician');
        $p      = $this->rulesProvider();
        $this->rule(
            [[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'MANAGER']],
            ['profiles_id' => $tech, 'entities_id' => $entity]
        );
        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r2', 'roles' => ['MANAGER']]);
        $this->assertContains($tech . '@' . $entity, $this->assignments($u->getID()));

        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r2', 'roles' => ['OTHER']]);
        $this->assertNotContains($tech . '@' . $entity, $this->assignments($u->getID()));
        $this->assertNotEmpty($this->assignments($u->getID()), 'without a rule, the GLPI default profile is given');
    }

    public function testWithoutSynchronizationTheRulesAreOnlyAppliedAtCreation(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-r3', 'entities_id' => 0]);
        $tech   = $this->profileId('Technician');
        $p      = $this->rulesProvider(0);
        $this->rule([[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'MANAGER']], ['profiles_id' => $tech, 'entities_id' => $entity]);

        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r3', 'roles' => ['MANAGER']]);
        Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r3', 'roles' => []]);
        $this->assertContains($tech . '@' . $entity, $this->assignments($u->getID()));
    }

    public function testGroupsDefaultProfileAndDefaultEntityActions(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-r4', 'entities_id' => 0]);
        $group  = (new \Group())->add(['name' => 'phpunit-rg', 'entities_id' => 0, 'is_recursive' => 1]);
        $tech   = $this->profileId('Technician');
        $p      = $this->rulesProvider(1, 1);
        $this->rule(
            [[Rights::CRITERION_PREFIX . 'organization', \Rule::PATTERN_IS, 'DSID']],
            ['profiles_id' => $tech, 'entities_id' => $entity, '_profiles_id_default' => $tech, '_entities_id_default' => $entity, 'specific_groups_id' => $group]
        );
        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r4', 'organization' => 'DSID']);
        $this->assertSame($tech, (int) $u->fields['profiles_id']);
        $this->assertSame($entity, (int) $u->fields['entities_id']);
        $this->assertSame(1, countElementsInTable(\Group_User::getTable(), ['users_id' => $u->getID(), 'groups_id' => $group, 'is_dynamic' => 1]));

        Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r4', 'organization' => 'OTHER']);
        $this->assertSame(0, countElementsInTable(\Group_User::getTable(), ['users_id' => $u->getID(), 'groups_id' => $group]));
    }

    public function testProviderCriterionSeparatesProviders(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-r5', 'entities_id' => 0]);
        $tech   = $this->profileId('Technician');
        $p1     = $this->rulesProvider();
        $p2     = $this->createProvider(['rule_claims' => 'roles', 'issuer' => 'https://op2.example.org']);
        $this->rule(
            [[Rights::CRITERION_PROVIDER, \Rule::PATTERN_IS, $p1->getID()], [Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'MANAGER']],
            ['profiles_id' => $tech, 'entities_id' => $entity]
        );
        $u2 = Provider::findOrCreateUser($p2, ['preferred_username' => 'phpunit.r5b', 'roles' => ['MANAGER']]);
        $this->assertNotContains($tech . '@' . $entity, $this->assignments($u2->getID()));
        $u1 = Provider::findOrCreateUser($p1, ['preferred_username' => 'phpunit.r5a', 'roles' => ['MANAGER']]);
        $this->assertContains($tech . '@' . $entity, $this->assignments($u1->getID()));
    }

    public function testDenyLoginRuleCreatesNoAccount(): void
    {
        $p = $this->rulesProvider();
        $this->rule([[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'BANNED']], ['_deny_login' => 1]);
        try {
            Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r6', 'roles' => ['BANNED']]);
            $this->fail('the login should have been refused');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('denied', $e->getMessage());
        }
        $this->assertFalse((new \User())->getFromDBbyName('phpunit.r6'));
    }

    public function testManualAssignmentsAndGroupsAreNeverRemoved(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-r7', 'entities_id' => 0]);
        $manual = (new \Group())->add(['name' => 'phpunit-manual', 'entities_id' => 0, 'is_recursive' => 1]);
        $tech   = $this->profileId('Technician');
        $viewer = $this->profileId('Observer');
        $p      = $this->rulesProvider(1, 1);
        $this->rule([[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'MANAGER']], ['profiles_id' => $tech, 'entities_id' => $entity]);

        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r7', 'roles' => ['MANAGER']]);
        (new \Profile_User())->add(['users_id' => $u->getID(), 'profiles_id' => $viewer, 'entities_id' => $entity, 'is_recursive' => 0, 'is_dynamic' => 0]);
        (new \Group_User())->add(['users_id' => $u->getID(), 'groups_id' => $manual]);

        Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.r7', 'roles' => []]);
        $this->assertContains($viewer . '@' . $entity, $this->assignments($u->getID()));
        $this->assertSame(1, countElementsInTable(\Group_User::getTable(), ['users_id' => $u->getID(), 'groups_id' => $manual]));
    }

    public function testOidcRulesAreListedForTheProviderScreen(): void
    {
        $this->rulesProvider();
        $this->rule([[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'X']], ['profiles_id' => $this->profileId('Technician')]);
        $this->rule([['LOGIN', \Rule::PATTERN_IS, 'x']], ['profiles_id' => $this->profileId('Technician')]); // no OIDC criterion
        $this->rule([[Rights::CRITERION_PROVIDER, \Rule::PATTERN_IS, '1']], []);

        $mine = array_values(array_filter(Rights::oidcRules(), fn ($r) => str_starts_with($r['name'], 'phpunit-') && $r['is_active']));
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

    public function testFallbackProfileIsDynamicAndNotRecursive(): void
    {
        $p = $this->rulesProvider();
        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.f1']);
        Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.f1']); // second login: no duplicate

        $rows = $this->rows($u->getID());
        $this->assertCount(1, $rows);
        $this->assertSame(0, (int) $rows[0]['is_recursive']);
        $this->assertSame(1, (int) $rows[0]['is_dynamic']);
    }

    public function testFallbackProfileDisappearsOnceARuleGrantsARight(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-f2', 'entities_id' => 0]);
        $tech   = $this->profileId('Technician');
        $p      = $this->rulesProvider();
        $this->rule([[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'MANAGER']], ['profiles_id' => $tech, 'entities_id' => $entity]);

        $u = Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.f2', 'roles' => []]);
        $this->assertCount(1, $this->rows($u->getID()), 'fallback profile');

        Provider::findOrCreateUser($p, ['preferred_username' => 'phpunit.f2', 'roles' => ['MANAGER']]);
        $this->assertSame([$tech . '@' . $entity], $this->assignments($u->getID()));
    }

    public function testFallbackAddedByThePluginAfterWithdrawalDisappearsToo(): void
    {
        $entity = (new \Entity())->add(['name' => 'phpunit-f3', 'entities_id' => 0]);
        $tech   = $this->profileId('Technician');
        $p      = $this->rulesProvider();
        $this->rule([[Rights::CRITERION_PREFIX . 'roles', \Rule::PATTERN_IS, 'MANAGER']], ['profiles_id' => $tech, 'entities_id' => $entity]);
        $claims = fn (array $roles) => ['preferred_username' => 'phpunit.f3', 'roles' => $roles];

        $u = Provider::findOrCreateUser($p, $claims(['MANAGER']));
        Provider::findOrCreateUser($p, $claims([]));           // right withdrawn: fallback added by the plugin
        $this->assertCount(1, $this->rows($u->getID()));
        Provider::findOrCreateUser($p, $claims(['MANAGER']));  // right given back: the fallback goes away
        $this->assertSame([$tech . '@' . $entity], $this->assignments($u->getID()));
    }
}
