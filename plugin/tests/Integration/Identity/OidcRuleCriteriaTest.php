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

use GlpiPlugin\Oidcsso\Identity\OidcRuleCriteria;
use PHPUnit\Framework\Attributes\DataProvider;

/** OIDC criteria of the authorization rules. */
final class OidcRuleCriteriaTest extends IdentityTestCase
{
    public function testClaimNamesAreSplitOnSpacesCommasAndSemicolonsWithoutDuplicates(): void
    {
        $this->assertSame(['a', 'b', 'c', 'd'], OidcRuleCriteria::parseClaims("a, b;c\td  a,,d"));
        $this->assertSame([], OidcRuleCriteria::parseClaims(''));
        $this->assertSame([], OidcRuleCriteria::parseClaims(" ,; \n"));
    }

    public function testDeclaredClaimsComeFromEveryProviderSortedWithoutDuplicates(): void
    {
        $this->declareRuleClaims('zeta, alpha');
        $this->declareRuleClaims('alpha, mid');

        $declared = OidcRuleCriteria::declaredClaims();

        $this->assertSame(array_values(array_unique($declared)), $declared);
        $sorted = $declared;
        sort($sorted);
        $this->assertSame($sorted, $declared);
        foreach (['alpha', 'mid', 'zeta'] as $claim) {
            $this->assertContains($claim, $declared);
        }
    }

    public function testTheCriteriaAreTheProviderAndOneByDeclaredClaim(): void
    {
        $this->declareRuleClaims('phpunit_roles');

        $criteria = OidcRuleCriteria::criteria();

        $this->assertArrayHasKey('oidc_provider', $criteria);
        $this->assertSame('dropdown', $criteria['oidc_provider']['type']);
        $this->assertArrayHasKey('oidc_claim_phpunit_roles', $criteria);
        $this->assertSame('oidc_claim_phpunit_roles', $criteria['oidc_claim_phpunit_roles']['field']);
        $this->assertSame('', $criteria['oidc_claim_phpunit_roles']['table']);
    }

    public function testRuleInputIsEmptyOutsideAnOidcLogin(): void
    {
        $this->declareRuleClaims('phpunit_roles');

        $this->assertSame([], OidcRuleCriteria::ruleInput([]));
        $this->assertSame([], OidcRuleCriteria::ruleInput(['login' => 'alice', 'oidc_claims' => ['phpunit_roles' => 'x']]));
        $this->assertSame([], OidcRuleCriteria::ruleInput(['oidc_provider' => ['7']]));
    }

    public function testRuleInputCarriesTheProviderAndOnlyDeclaredClaimsTyped(): void
    {
        $this->declareRuleClaims('phpunit_roles, phpunit_org, phpunit_flag, phpunit_missing');

        $input = OidcRuleCriteria::ruleInput(['oidc_provider' => '7', 'oidc_claims' => [
            'phpunit_roles'   => ['A', 3, true, ['nested'], null, 'B'],
            'phpunit_org'     => 'dsi',
            'phpunit_flag'    => 12,
            'phpunit_undeclared' => 'secret',
        ]]);

        $this->assertSame(7, $input['oidc_provider']);
        $this->assertSame(['A', '3', '1', 'B'], $input['oidc_claim_phpunit_roles'], 'A list of scalars, as strings');
        $this->assertSame('dsi', $input['oidc_claim_phpunit_org']);
        $this->assertSame('12', $input['oidc_claim_phpunit_flag']);
        $this->assertArrayNotHasKey('oidc_claim_phpunit_undeclared', $input, 'Only declared claims are criteria');
        $this->assertArrayNotHasKey('oidc_claim_phpunit_missing', $input, 'An absent claim is not given');
    }

    public function testRulesUsingAnOidcCriterionAreListedForTheProviderScreen(): void
    {
        $this->declareRuleClaims('phpunit_roles');
        $withAction    = $this->rule([['oidc_claim_phpunit_roles', \Rule::PATTERN_IS, 'X']], ['_deny_login' => 1]);
        $withoutAction = $this->rule([['oidc_provider', \Rule::PATTERN_IS, '1']], []);
        $core          = $this->rule([['LOGIN', \Rule::PATTERN_IS, 'x']], ['_deny_login' => 1]);
        $lookalike     = $this->rule([['oidcXclaimXroles', \Rule::PATTERN_IS, 'x']], ['_deny_login' => 1]);

        $listed = array_column(OidcRuleCriteria::oidcRules(), null, 'id');

        $this->assertTrue($listed[$withAction]['has_action']);
        $this->assertFalse($listed[$withoutAction]['has_action']);
        $this->assertTrue($listed[$withAction]['is_active']);
        $this->assertArrayNotHasKey($core, $listed);
        $this->assertArrayNotHasKey($lookalike, $listed, 'The underscores of the prefix are not wildcards');
    }

    // --- without the providers table (plugin not installed, or uninstall in progress) ----------

    public function testNothingQueriesTheProvidersTableWhenItDoesNotExist(): void
    {
        global $DB;

        $real = $DB;
        $DB   = new class () {
            public function tableExists(string $table, bool $usecache = true): bool
            {
                return false;
            }

            public function __call(string $name, array $arguments): never
            {
                throw new \LogicException("Unexpected database call: $name");
            }
        };
        try {
            $this->assertSame([], OidcRuleCriteria::declaredClaims());
            $this->assertSame([], OidcRuleCriteria::criteria());
            $this->assertSame(['oidc_provider' => 7], OidcRuleCriteria::ruleInput(['oidc_provider' => 7, 'oidc_claims' => ['roles' => 'x']]));
        } finally {
            $DB = $real;
        }
    }
}
