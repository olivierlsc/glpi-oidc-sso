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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Oidc\Client;

use GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
use GlpiPlugin\Oidcsso\Oidc\ProviderConfig;
use GlpiPlugin\Oidcsso\Oidc\ProviderMetadata;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\ExpectsReasons;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Discovery document: validation, defaults and cache. */
final class DiscoveryTest extends TestCase
{
    use ExpectsReasons;

    public function testTheMetadataCarriesTheDocumentAndTheDefaultsOfTheSpecification(): void
    {
        $op = new FakeOp();

        $metadata = $op->client->discover($op->config);

        $this->assertSame(FakeOp::ISSUER, $metadata->issuer);
        $this->assertSame(FakeOp::AUTHORIZATION, $metadata->authorizationEndpoint);
        $this->assertSame(FakeOp::TOKEN, $metadata->tokenEndpoint);
        $this->assertSame(FakeOp::JWKS, $metadata->jwksUri);
        $this->assertSame(FakeOp::USERINFO, $metadata->userinfoEndpoint);
        $this->assertSame(FakeOp::END_SESSION, $metadata->endSessionEndpoint);
        $this->assertSame(['client_secret_basic'], $metadata->tokenEndpointAuthMethods, 'Discovery 1.0 §3 default');
        $this->assertNull($metadata->codeChallengeMethods);
        $this->assertSame([], $metadata->idTokenSigningAlgorithms);
        $this->assertFalse($metadata->issParameterSupported);
        $this->assertFalse($metadata->backchannelLogoutSupported);
        $this->assertFalse($metadata->backchannelLogoutSessionSupported);
        $this->assertSame(['Accept' => 'application/json'], $op->http->last(FakeOp::DISCOVERY)['headers']);
    }

    public function testTheOptionalMembersAreRead(): void
    {
        $op = new FakeOp([
            'userinfo_endpoint'                               => null,
            'end_session_endpoint'                            => null,
            'token_endpoint_auth_methods_supported'           => ['client_secret_post'],
            'code_challenge_methods_supported'                => ['S256', 'plain'],
            'id_token_signing_alg_values_supported'           => ['RS256'],
            'authorization_response_iss_parameter_supported'  => true,
            'backchannel_logout_supported'                    => true,
            'backchannel_logout_session_supported'            => true,
        ]);

        $metadata = $op->client->discover($op->config);

        $this->assertNull($metadata->userinfoEndpoint);
        $this->assertNull($metadata->endSessionEndpoint);
        $this->assertSame(['client_secret_post'], $metadata->tokenEndpointAuthMethods);
        $this->assertSame(['S256', 'plain'], $metadata->codeChallengeMethods);
        $this->assertSame(['RS256'], $metadata->idTokenSigningAlgorithms);
        $this->assertTrue($metadata->issParameterSupported);
        $this->assertTrue($metadata->backchannelLogoutSupported);
        $this->assertTrue($metadata->backchannelLogoutSessionSupported);
    }

    public function testAnIssuerWithATrailingSlashIsComparedExactly(): void
    {
        $issuer = 'https://op.example.org/tenant/';
        $op     = new FakeOp(['issuer' => $issuer], ['issuer' => $issuer]);
        $url    = 'https://op.example.org/tenant/.well-known/openid-configuration';
        $op->http->json($url, $op->discovery);

        $this->assertSame($issuer, $op->client->discover($op->config)->issuer);
        $this->assertSame(1, $op->http->count($url), 'The trailing slash is removed once (Discovery 1.0 §4)');
    }

    public function testTheIssuerOfTheDocumentMustBeTheConfiguredOneExactly(): void
    {
        foreach (['https://op.example.org/', 'https://OP.example.org', 'https://op.example.org/other', 'http://op.example.org'] as $published) {
            $op = new FakeOp(['issuer' => $published]);
            $this->assertReason(
                ConfigurationException::class,
                'issuer_mismatch_discovery',
                fn() => $op->client->discover($op->config),
            );
        }
    }

    public function testADocumentIsCachedForOneHour(): void
    {
        $op = new FakeOp();

        $op->client->discover($op->config);
        $op->client->discover($op->config);
        $this->assertSame(1, $op->http->count(FakeOp::DISCOVERY));

        $op->clock->time += 3599;
        $op->client->discover($op->config);
        $this->assertSame(1, $op->http->count(FakeOp::DISCOVERY));

        $op->clock->time += 1;
        $op->client->discover($op->config);
        $this->assertSame(2, $op->http->count(FakeOp::DISCOVERY));
    }

    public function testARefreshBypassesTheCache(): void
    {
        $op = new FakeOp();
        $op->client->discover($op->config);

        $op->client->discover($op->config, true);

        $this->assertSame(2, $op->http->count(FakeOp::DISCOVERY));
    }

    public function testACachedDocumentIsValidatedAgainOnEveryRead(): void
    {
        $op = new FakeOp();
        $op->client->discover($op->config);
        $key = array_key_first($op->cache->items);
        $op->cache->items[$key][0]['token_endpoint'] = 'http://attacker.example.org/token';

        $metadata = $op->client->discover($op->config);

        $this->assertSame(FakeOp::TOKEN, $metadata->tokenEndpoint, 'The tampered entry is dropped and fetched again');
        $this->assertSame(2, $op->http->count(FakeOp::DISCOVERY));
    }

    public function testTheCacheKeyDependsOnTheInsecureHttpSwitch(): void
    {
        $issuer = 'http://keycloak.test:18080/realms/a';
        $op     = new FakeOp(['issuer' => $issuer, 'authorization_endpoint' => $issuer . '/auth', 'token_endpoint' => $issuer . '/token', 'jwks_uri' => $issuer . '/certs', 'userinfo_endpoint' => null, 'end_session_endpoint' => null], ['issuer' => $issuer, 'allowInsecureHttp' => true]);
        $op->http->json($issuer . '/.well-known/openid-configuration', $op->discovery);
        $op->client->discover($op->config);

        $strict = new ProviderConfig(...array_merge(get_object_vars($op->config), ['allowInsecureHttp' => false]));

        $this->assertReason(ConfigurationException::class, 'insecure_url', fn() => $op->client->discover($strict));
    }

    public function testACacheBackendThatFailsNeverBlocksTheLogin(): void
    {
        $op = new FakeOp();
        $op->cache->broken = true;

        $this->assertInstanceOf(ProviderMetadata::class, $op->client->discover($op->config));
        $this->assertStringContainsString('Cache read failed', $op->logger->text());
        $this->assertStringContainsString('Cache write failed', $op->logger->text());
    }

    /** @return iterable<string,array{int}> */
    public static function badStatuses(): iterable
    {
        foreach ([204, 301, 400, 401, 403, 404, 500, 503] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('badStatuses')]
    public function testAStatusOtherThan200IsAnError(int $status): void
    {
        $op = new FakeOp();
        $op->http->json(FakeOp::DISCOVERY, $op->discovery, $status);

        $this->assertReason(ConfigurationException::class, 'discovery_http_error', fn() => $op->client->discover($op->config));
    }

    /** @return iterable<string,array{string}> */
    public static function notJsonObjects(): iterable
    {
        yield 'empty' => [''];
        yield 'text' => ['<html>Welcome</html>'];
        yield 'truncated' => ['{"issuer":'];
        yield 'array' => ['[]'];
        yield 'list' => ['[{"issuer":"x"}]'];
        yield 'string' => ['"https://op.example.org"'];
        yield 'number' => ['1'];
        yield 'null' => ['null'];
        yield 'too deep' => [str_repeat('{"a":', 80) . '1' . str_repeat('}', 80)];
    }

    #[DataProvider('notJsonObjects')]
    public function testADocumentThatIsNotAJsonObjectIsRefused(string $body): void
    {
        $op = new FakeOp();
        $op->http->json(FakeOp::DISCOVERY, $body);

        $this->assertReason(ConfigurationException::class, 'discovery_invalid_json', fn() => $op->client->discover($op->config));
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function invalidMetadata(): iterable
    {
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $member) {
            yield "$member missing" => [[$member => null]];
            yield "$member empty" => [[$member => '']];
            yield "$member not a string" => [[$member => 12]];
            yield "$member relative" => [[$member => '/token']];
            yield "$member without host" => [[$member => 'https:///token']];
            yield "$member other scheme" => [[$member => 'ftp://op.example.org/x']];
            yield "$member with user" => [[$member => 'https://user:pass@op.example.org/x']];
            yield "$member with fragment" => [[$member => 'https://op.example.org/x#a']];
            yield "$member with space" => [[$member => 'https://op.example.org/a b']];
            yield "$member with newline" => [[$member => "https://op.example.org/a\nb"]];
        }
        yield 'issuer missing' => [['issuer' => null]];
        yield 'issuer not a string' => [['issuer' => ['https://op.example.org']]];
        yield 'userinfo not a string' => [['userinfo_endpoint' => ['x']]];
        yield 'end session relative' => [['end_session_endpoint' => '/logout']];
        yield 'auth methods as string' => [['token_endpoint_auth_methods_supported' => 'client_secret_basic']];
        yield 'auth methods with int' => [['token_endpoint_auth_methods_supported' => ['client_secret_basic', 1]]];
        yield 'auth methods as object' => [['token_endpoint_auth_methods_supported' => ['a' => 'client_secret_basic']]];
        yield 'challenge methods as string' => [['code_challenge_methods_supported' => 'S256']];
        yield 'algorithms as string' => [['id_token_signing_alg_values_supported' => 'RS256']];
        yield 'iss parameter as string' => [['authorization_response_iss_parameter_supported' => 'true']];
        yield 'iss parameter as int' => [['authorization_response_iss_parameter_supported' => 1]];
        yield 'back-channel as string' => [['backchannel_logout_supported' => 'yes']];
    }

    /** @param array<string,mixed> $document */
    #[DataProvider('invalidMetadata')]
    public function testInvalidMetadataIsRefused(array $document): void
    {
        $op = new FakeOp($document);

        $e = $this->assertReason(ConfigurationException::class, 'discovery_invalid_metadata', fn() => $op->client->discover($op->config));
        $this->assertStringNotContainsString('attacker', $e->getMessage());
    }

    /** @return iterable<string,array{string}> */
    public static function endpoints(): iterable
    {
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'userinfo_endpoint', 'end_session_endpoint'] as $member) {
            yield $member => [$member];
        }
    }

    #[DataProvider('endpoints')]
    public function testAnHttpEndpointIsRefusedWithoutTheServerSwitch(string $member): void
    {
        $op = new FakeOp([$member => 'http://op.example.org/endpoint']);

        $this->assertReason(ConfigurationException::class, 'insecure_url', fn() => $op->client->discover($op->config));
    }

    public function testAnHttpIssuerIsRefusedBeforeAnyRequest(): void
    {
        $op = new FakeOp([], ['issuer' => 'http://op.example.org']);

        $this->assertReason(ConfigurationException::class, 'insecure_url', fn() => $op->client->discover($op->config));
        $this->assertSame([], $op->http->requests);
    }

    /** @return iterable<string,array{string}> */
    public static function unusableIssuers(): iterable
    {
        yield 'no scheme' => ['op.example.org'];
        yield 'file' => ['file:///etc/passwd'];
        yield 'ftp' => ['ftp://op.example.org'];
        yield 'empty' => [''];
        yield 'no host' => ['https://'];
    }

    #[DataProvider('unusableIssuers')]
    public function testAnUnusableConfiguredIssuerIsRefusedBeforeAnyRequest(string $issuer): void
    {
        $op = new FakeOp([], ['issuer' => $issuer]);

        $this->assertReason(ConfigurationException::class, 'insecure_url', fn() => $op->client->discover($op->config));
        $this->assertSame([], $op->http->requests);
    }

    public function testHttpEndpointsAreAcceptedWithTheServerSwitch(): void
    {
        $issuer = 'http://keycloak.test:18080/realms/a';
        $op     = new FakeOp([
            'issuer' => $issuer, 'authorization_endpoint' => $issuer . '/auth', 'token_endpoint' => $issuer . '/token',
            'jwks_uri' => $issuer . '/certs', 'userinfo_endpoint' => $issuer . '/userinfo', 'end_session_endpoint' => $issuer . '/logout',
        ], ['issuer' => $issuer, 'allowInsecureHttp' => true]);
        $op->http->json($issuer . '/.well-known/openid-configuration', $op->discovery);

        $this->assertSame($issuer . '/token', $op->client->discover($op->config)->tokenEndpoint);
    }

    public function testAnOpThatIsDownRaisesTheTransportFailureUnchanged(): void
    {
        foreach ([TransportException::TIMEOUT, TransportException::CONNECT_FAILED, TransportException::TLS, TransportException::TOO_LARGE] as $reason) {
            $op = new FakeOp();
            $op->http->fail(FakeOp::DISCOVERY, $reason);

            $this->assertReason(TransportException::class, $reason, fn() => $op->client->discover($op->config));
        }
    }

    public function testAnOversizedAnswerIsAnError(): void
    {
        $op = new FakeOp();
        $op->http->route(FakeOp::DISCOVERY, static fn(): \Throwable => new TransportException(TransportException::TOO_LARGE, 'too large'));

        $this->assertReason(TransportException::class, 'too_large', fn() => $op->client->discover($op->config));
    }

    public function testTheAnswerIsNotCachedWhenItIsRefused(): void
    {
        $op = new FakeOp(['token_endpoint' => null]);
        $this->assertReason(ConfigurationException::class, 'discovery_invalid_metadata', fn() => $op->client->discover($op->config));

        $this->assertSame([], $op->cache->items);
        $op->http->route(FakeOp::DISCOVERY, fn(): HttpResponse => $op->json([
            'issuer' => FakeOp::ISSUER, 'authorization_endpoint' => FakeOp::AUTHORIZATION, 'token_endpoint' => FakeOp::TOKEN, 'jwks_uri' => FakeOp::JWKS,
        ]));
        $this->assertSame(FakeOp::TOKEN, $op->client->discover($op->config)->tokenEndpoint);
    }
}
