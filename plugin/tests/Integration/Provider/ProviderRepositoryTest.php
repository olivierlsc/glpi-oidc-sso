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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Provider;

use GlpiPlugin\Oidcsso\Identity\MfaPolicy;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Provider;
use GlpiPlugin\Oidcsso\Storage\ProviderPolicyRepository;
use GlpiPlugin\Oidcsso\Storage\ProviderRepository;
use PHPUnit\Framework\Attributes\DataProvider;

/** Providers as seen by the protocol and identity layers. */
final class ProviderRepositoryTest extends ProviderTestBase
{
    private function policies(): ProviderPolicyRepository
    {
        return new ProviderPolicyRepository(new ProviderRepository());
    }

    public function testTheConfigurationCarriesTheStoredValuesAndTheDecryptedSecret(): void
    {
        global $CFG_GLPI;

        $urlBase = $CFG_GLPI['url_base'];
        $host    = $_SERVER['HTTP_HOST'] ?? null;
        try {
            $CFG_GLPI['url_base']  = 'https://glpi.example.org/glpi/';
            $_SERVER['HTTP_HOST']  = 'evil.example.org';
            $provider = $this->add([
                'issuer' => 'https://op.example.org/tenant/', 'client_id' => 'the-client',
                'client_secret' => 's3cr+t :', 'scope' => 'email profile', 'signing_algs' => 'ES256 RS256', 'clock_skew' => 15,
            ]);

            $config = (new ProviderRepository())->get($provider->getID());

            $this->assertSame($provider->getID(), $config->id);
            $this->assertSame('https://op.example.org/tenant/', $config->issuer);
            $this->assertSame('the-client', $config->clientId);
            $this->assertSame('s3cr+t :', $config->clientSecret);
            $this->assertSame(['openid', 'email', 'profile'], $config->scopes);
            $this->assertSame(['ES256', 'RS256'], $config->allowedAlgorithms);
            $this->assertSame(15, $config->clockSkew);
            $this->assertSame('https://glpi.example.org/glpi/plugins/oidcsso/front/callback.php', $config->redirectUri);
            $this->assertSame('https://glpi.example.org/glpi/plugins/oidcsso/logout/complete', $config->postLogoutRedirectUri);
        } finally {
            $CFG_GLPI['url_base'] = $urlBase;
            if ($host === null) {
                unset($_SERVER['HTTP_HOST']);
            } else {
                $_SERVER['HTTP_HOST'] = $host;
            }
        }
    }

    public function testValuesWrittenOutsideTheModelStayWithinBounds(): void
    {
        global $DB;

        $id = $this->add()->getID();
        $DB->update(Provider::getTable(), ['scope' => 'email', 'clock_skew' => 9999, 'mfa_policy' => 'none'], ['id' => $id]);

        $config = (new ProviderRepository())->get($id);
        $this->assertSame(['openid', 'email'], $config->scopes);
        $this->assertSame(300, $config->clockSkew);
        $this->assertSame(MfaPolicy::GlpiTotp, $this->policies()->get($id)->mfaPolicy);

        $DB->update(Provider::getTable(), ['clock_skew' => -5], ['id' => $id]);
        $this->assertSame(0, (new ProviderRepository())->get($id)->clockSkew);
    }

    /** @return iterable<string,array{string,string}> column, policy property */
    public static function flags(): iterable
    {
        foreach ([
            'provision_users' => 'provisionUsers', 'link_by_email' => 'linkByEmail', 'link_by_username' => 'linkByUsername',
            'legacy_username_link' => 'legacyUsernameLink', 'link_privileged' => 'linkPrivileged',
            'sync_on_login' => 'syncAttributes', 'sync_profiles' => 'syncProfiles', 'sync_groups' => 'syncGroups',
            'logout_enabled' => 'rpLogout', 'reauth_enabled' => 'reauthEnabled', 'backchannel_logout_enabled' => 'backchannelLogout',
        ] as $column => $property) {
            yield $column => [$column, $property];
        }
    }

    #[DataProvider('flags')]
    public function testEachPolicyFlagComesFromItsOwnColumn(string $column, string $property): void
    {
        global $DB;

        $id      = $this->add()->getID();
        $columns = array_column(iterator_to_array(self::flags(), false), 0);

        foreach ([1, 0] as $value) {
            $DB->update(Provider::getTable(), array_fill_keys($columns, 1 - $value), ['id' => $id]);
            $DB->update(Provider::getTable(), [$column => $value], ['id' => $id]);
            $policy = $this->policies()->get($id);

            foreach (self::flags() as [$otherColumn, $otherProperty]) {
                $expected = $otherColumn === $column ? (bool) $value : !$value;
                $this->assertSame($expected, $policy->$otherProperty, "$otherProperty while $column = $value");
            }
        }
    }

    public function testThePolicyCarriesTheMappingTheRuleClaimsAndTheSecondFactorPolicy(): void
    {
        $provider = $this->add([
            'name' => 'Corporate', 'map_name' => 'upn', 'map_email' => 'mail', 'map_realname' => '',
            'rule_claims' => 'roles, org', 'mfa_policy' => 'trust_provider',
        ]);

        $policy = $this->policies()->get($provider->getID());

        $this->assertSame($provider->getID(), $policy->providerId);
        $this->assertSame('Corporate', $policy->providerName);
        $this->assertSame('upn', $policy->attributeMap['name']);
        $this->assertSame('mail', $policy->attributeMap['email']);
        $this->assertArrayNotHasKey('realname', $policy->attributeMap);
        $this->assertArrayNotHasKey('mobile', $policy->attributeMap);
        $this->assertSame(['roles', 'org'], $policy->ruleClaims);
        $this->assertSame(MfaPolicy::TrustProvider, $policy->mfaPolicy);
    }

    /** @return iterable<string,array{string}> */
    public static function unavailable(): iterable
    {
        yield 'inactive' => ['inactive'];
        yield 'deleted' => ['deleted'];
        yield 'zero' => ['zero'];
        yield 'negative' => ['negative'];
    }

    #[DataProvider('unavailable')]
    public function testAnUnavailableProviderIsUnknownToBothLayers(string $case): void
    {
        $provider = $this->add($case === 'inactive' ? ['is_active' => 0] : []);
        $id       = match ($case) {
            'inactive' => $provider->getID(),
            'deleted'  => $provider->getID(),
            'zero'     => 0,
            'negative' => -$provider->getID(),
        };
        if ($case === 'deleted') {
            $this->assertTrue($provider->delete(['id' => $id], true));
        }

        foreach ([new ProviderRepository(), $this->policies()] as $repository) {
            try {
                $repository->get($id);
                $this->fail($repository::class . ' returned an unavailable provider.');
            } catch (UnknownProviderException $e) {
                $this->assertSame('unknown_provider', $e->reason());
            }
        }
    }
}
