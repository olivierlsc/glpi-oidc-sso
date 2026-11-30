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

use GlpiPlugin\Oidcsso\Provider;
use PHPUnit\Framework\Attributes\DataProvider;

/** Checks applied to a provider when it is added or updated. */
final class ProviderValidationTest extends ProviderTestBase
{
    public function testANewProviderGetsTheSafeDefaults(): void
    {
        $fields = $this->add()->fields;

        $expected = [
            'provision_users' => 1, 'legacy_username_link' => 0, 'link_by_email' => 0, 'link_by_username' => 1,
            'link_privileged' => 0, 'is_auto_redirect' => 0, 'backchannel_logout_enabled' => 0, 'reauth_enabled' => 1,
            'clock_skew' => 60, 'signing_algs' => 'RS256', 'mfa_policy' => 'glpi_totp',
        ];
        foreach ($expected as $column => $value) {
            $this->assertEquals($value, $fields[$column], $column);
        }
    }

    /** @return iterable<string,array{int|string|bool}> */
    public static function truthyValues(): iterable
    {
        yield 'integer' => [1];
        yield 'string' => ['1'];
        yield 'boolean' => [true];
    }

    #[DataProvider('truthyValues')]
    public function testAddCannotEnableTheTransitionalUsernameLink(int|string|bool $value): void
    {
        $provider = $this->add(['legacy_username_link' => $value]);

        $this->assertSame(0, (int) $provider->fields['legacy_username_link']);
        $this->assertFalse($provider->toPolicy()->legacyUsernameLink);
    }

    #[DataProvider('truthyValues')]
    public function testUpdateCannotEnableTheTransitionalUsernameLink(int|string|bool $value): void
    {
        $id = $this->add()->getID();

        $this->assertTrue((new Provider())->update(['id' => $id, 'legacy_username_link' => $value, 'name' => 'renamed']));

        $provider = $this->load($id);
        $this->assertSame(0, (int) $provider->fields['legacy_username_link']);
        $this->assertSame('renamed', $provider->fields['name'], 'The rest of the update is applied');
        $this->assertStringContainsString('cannot be turned back on', $this->messages(WARNING));
    }

    /** @return iterable<string,array{mixed}> */
    public static function otherLinkValues(): iterable
    {
        yield 'two' => [2];
        yield 'yes' => ['yes'];
        yield 'padded' => [' 1'];
        yield 'decimal' => ['1.0'];
        yield 'array' => [[1]];
    }

    #[DataProvider('otherLinkValues')]
    public function testAnyOtherValueDoesNotEnableTheTransitionalLinkEither(mixed $value): void
    {
        $id = $this->add()->getID();

        (new Provider())->update(['id' => $id, 'legacy_username_link' => $value]);

        $this->assertSame(0, (int) $this->load($id)->fields['legacy_username_link']);
    }

    public function testAMigratedProviderKeepsTheLinkUntilItIsTurnedOffForGood(): void
    {
        global $DB;

        $id = $this->add()->getID();
        // As the upgrade does, without going through the model.
        $DB->update(Provider::getTable(), ['legacy_username_link' => 1], ['id' => $id]);

        $this->assertTrue((new Provider())->update(['id' => $id, 'name' => 'unrelated change']));
        $this->assertSame(1, (int) $this->load($id)->fields['legacy_username_link']);
        $this->assertTrue((new Provider())->update(['id' => $id, 'legacy_username_link' => '1']));
        $this->assertSame(1, (int) $this->load($id)->fields['legacy_username_link']);
        $this->assertSame('', $this->messages(WARNING));

        $this->assertTrue((new Provider())->update(['id' => $id, 'legacy_username_link' => '0']));
        $this->assertSame(0, (int) $this->load($id)->fields['legacy_username_link']);
        (new Provider())->update(['id' => $id, 'legacy_username_link' => '1']);
        $this->assertSame(0, (int) $this->load($id)->fields['legacy_username_link']);
    }

    /** @return iterable<string,array{string}> */
    public static function httpsIssuers(): iterable
    {
        yield 'plain' => ['https://op.example.org'];
        yield 'trailing slash' => ['https://op.example.org/tenant/'];
        yield 'port and path' => ['https://op.example.org:8443/realms/a'];
    }

    #[DataProvider('httpsIssuers')]
    public function testAnHttpsIssuerIsStoredExactlyAsEntered(string $issuer): void
    {
        $this->assertSame($issuer, $this->add(['issuer' => $issuer])->fields['issuer']);
    }

    /** @return iterable<string,array{array<string,mixed>,string}> submission, part of the expected message */
    public static function refusedFields(): iterable
    {
        $issuer = 'must be an HTTPS URL';
        yield 'ftp issuer' => [['issuer' => 'ftp://op.example.org'], $issuer];
        yield 'relative issuer' => [['issuer' => 'op.example.org'], $issuer];
        yield 'issuer with query' => [['issuer' => 'https://op.example.org/?a=1'], $issuer];
        yield 'issuer with empty query' => [['issuer' => 'https://op.example.org/?'], $issuer];
        yield 'issuer with fragment' => [['issuer' => 'https://op.example.org/#a'], $issuer];
        yield 'issuer with user' => [['issuer' => 'https://user@op.example.org'], $issuer];
        yield 'issuer with password' => [['issuer' => 'https://u:p@op.example.org'], $issuer];
        yield 'issuer with space' => [['issuer' => 'https://op.example.org/a b'], $issuer];
        yield 'issuer with newline' => [['issuer' => "https://op.example.org/a\nb"], $issuer];
        yield 'issuer with backslash' => [['issuer' => 'https://op.example.org\\@evil.example.org'], $issuer];
        yield 'discovery URL' => [['issuer' => 'https://op.example.org/.well-known/openid-configuration'], 'not the discovery URL'];
        foreach ([-1, 301, 'x', '1.5', '', true] as $skew) {
            yield 'clock skew ' . var_export($skew, true) => [['clock_skew' => $skew], 'clock skew'];
        }
        foreach (['none', 'HS256', 'HS512', 'rs256', 'RS128', 'RS256 none', 'EdDSA'] as $algorithm) {
            yield "algorithm $algorithm" => [['signing_algs' => $algorithm], 'Unsupported signature algorithm'];
        }
        yield 'no algorithm' => [['signing_algs' => ''], 'At least one signature algorithm'];
        yield 'unknown second factor policy' => [['mfa_policy' => 'none'], 'Second factor policy'];
        yield 'boolean out of range' => [['link_by_email' => 2], 'First link by verified e-mail'];
        yield 'boolean as word' => [['link_privileged' => 'on'], 'Allow linking privileged accounts'];
        yield 'list for a single value' => [['issuer' => ['https://op.example.org']], 'Issuer'];
        yield 'name too long' => [['name' => str_repeat('n', 256)], 'too long'];
    }

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function refusedOnAdd(): iterable
    {
        yield from self::refusedFields();
        // On update, an empty secret keeps the stored one (covered separately).
        yield 'empty secret' => [['client_secret' => ''], 'client secret is mandatory'];
    }

    /** @param array<string,mixed> $fields */
    #[DataProvider('refusedOnAdd')]
    public function testAnInvalidValueIsRefusedOnAddForTheExpectedReason(array $fields, string $message): void
    {
        $this->add(); // control: the same submission without the invalid value is accepted
        $before = countElementsInTable(Provider::getTable());

        $this->assertFalse((new Provider())->add($this->input($fields)));

        $this->assertStringContainsString($message, $this->messages());
        $this->assertSame($before, countElementsInTable(Provider::getTable()));
    }

    /** @param array<string,mixed> $fields */
    #[DataProvider('refusedFields')]
    public function testAnInvalidValueIsRefusedOnUpdateAndNothingChanges(array $fields, string $message): void
    {
        $provider = $this->add();

        $this->assertFalse((new Provider())->update(['id' => $provider->getID()] + $fields));

        $this->assertStringContainsString($message, $this->messages());
        $this->assertSame($provider->fields, $this->load($provider->getID())->fields);
    }

    public function testTheBoundsOfTheClockSkewAndSeveralAlgorithmsAreAccepted(): void
    {
        $this->assertSame(0, (int) $this->add(['clock_skew' => '0'])->fields['clock_skew']);
        $this->assertSame(300, (int) $this->add(['clock_skew' => 300])->fields['clock_skew']);
        $this->assertSame(
            'RS256 PS384 ES512',
            $this->add(['signing_algs' => 'RS256 PS384 ES512 RS256'])->fields['signing_algs'],
        );
    }

    public function testTheSecretIsEncryptedAndAnEmptyValueKeepsIt(): void
    {
        $provider = $this->add(['client_secret' => 'clear-secret-canary']);
        $stored   = $provider->fields['client_secret'];

        $this->assertStringNotContainsString('clear-secret-canary', $stored);
        $this->assertSame('clear-secret-canary', $provider->getClientSecret());

        $this->assertTrue((new Provider())->update(['id' => $provider->getID(), 'client_secret' => '', 'name' => 'x']));
        $this->assertSame($stored, $this->load($provider->getID())->fields['client_secret']);
    }

    public function testTheSecretIsNeverKeptForRefillingARefusedForm(): void
    {
        $_SESSION['saveInput'] = [];

        (new Provider())->add($this->input(['add' => 1, 'clock_skew' => 999, 'client_secret' => 'clear-secret-canary']));

        $this->assertArrayHasKey(Provider::class, $_SESSION['saveInput'], 'Precondition: the form was kept');
        $this->assertStringNotContainsString('clear-secret-canary', serialize($_SESSION['saveInput']));
    }

    public function testTheSecretIsNotDisclosedToTheApi(): void
    {
        $fields = $this->add()->fields;

        Provider::unsetUndisclosedFields($fields);

        $this->assertArrayNotHasKey('client_secret', $fields);
        $this->assertArrayHasKey('client_id', $fields);
    }

    public function testOnlyOneActiveProviderMayRedirectAutomatically(): void
    {
        $first    = $this->add(['is_auto_redirect' => 1]);
        $inactive = $this->add(['is_auto_redirect' => 1, 'is_active' => 0]);

        $this->assertFalse((new Provider())->add($this->input(['is_auto_redirect' => 1])));
        $this->assertStringContainsString('already redirects automatically', $this->messages());
        $this->assertFalse((new Provider())->update(['id' => $inactive->getID(), 'is_active' => 1]));
        $this->assertTrue((new Provider())->update(['id' => $first->getID(), 'is_auto_redirect' => 1]));
        $this->assertTrue((new Provider())->update(['id' => $first->getID(), 'is_active' => 0]));
        $this->assertTrue((new Provider())->update(['id' => $inactive->getID(), 'is_active' => 1]));
    }

    public function testProvidersRequireReAuthenticationOnGlpi12(): void
    {
        $method = new \ReflectionMethod(Provider::class, 'itemTypeRequiresReauthentication');

        $this->assertTrue($method->invoke(null));
        $this->assertSame('config', Provider::$rightname);
    }
}
