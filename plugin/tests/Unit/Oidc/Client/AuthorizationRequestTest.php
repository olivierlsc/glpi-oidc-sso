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

use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\AuthorizationOptions;
use GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Oidc\Jose\JwtVerifier;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\ExpectsReasons;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** OidcClient::startAuthorization() and buildEndSessionUrl(). */
final class AuthorizationRequestTest extends TestCase
{
    use ExpectsReasons;

    public function testTheRequestIsACodeFlowWithPkceS256(): void
    {
        $op = new FakeOp();

        $started = $op->start();

        $this->assertStringStartsWith(FakeOp::AUTHORIZATION . '?', $started['url']);
        $query = $started['query'];
        $this->assertSame('code', $query['response_type']);
        $this->assertSame(FakeOp::CLIENT_ID, $query['client_id']);
        $this->assertSame(FakeOp::REDIRECT_URI, $query['redirect_uri']);
        $this->assertSame('openid profile email', $query['scope']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertArrayNotHasKey('response_mode', $query);
        $this->assertArrayNotHasKey('prompt', $query);
        $this->assertArrayNotHasKey('max_age', $query);
        $this->assertArrayNotHasKey('client_secret', $query);
        $this->assertArrayNotHasKey('code_verifier', $query);
        foreach (['state', 'nonce'] as $member) {
            $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]{43}$/D', $query[$member], "$member: 32 random bytes, base64url");
        }
        $this->assertNotSame($query['state'], $query['nonce']);
    }

    public function testTheFlowIsKeptUnderTheHashOfTheStateWithItsSecrets(): void
    {
        $op = new FakeOp();

        $started = $op->start(new AuthorizationOptions(FlowPurpose::Login, '/front/ticket.php?id=3'));

        $this->assertSame([hash('sha256', $started['state'])], array_keys($op->flows->flows));
        $flow = $op->flows->flows[hash('sha256', $started['state'])];
        $this->assertInstanceOf(AuthorizationFlow::class, $flow);
        $this->assertSame(FakeOp::PROVIDER_ID, $flow->providerId);
        $this->assertSame($started['nonce'], $flow->nonce);
        $this->assertSame('/front/ticket.php?id=3', $flow->returnTo);
        $this->assertSame(FlowPurpose::Login, $flow->purpose);
        $this->assertSame(FakeOp::NOW, $flow->createdAt);
        $this->assertSame(FakeOp::NOW + 600, $flow->expiresAt);
        $this->assertMatchesRegularExpression('/^[A-Za-z0-9_-]{86}$/D', $flow->codeVerifier, '64 random bytes, base64url');
        $this->assertSame(
            rtrim(strtr(base64_encode(hash('sha256', $flow->codeVerifier, true)), '+/', '-_'), '='),
            $started['query']['code_challenge'],
            'RFC 7636 §4.2: BASE64URL(SHA256(verifier))',
        );
        $this->assertStringNotContainsString($started['state'], serialize($flow->toArray()), 'The state itself is not stored');
        $this->assertStringNotContainsString($flow->codeVerifier, $started['url']);
    }

    public function testEveryRequestGetsNewRandomValues(): void
    {
        $op = new FakeOp();

        $first  = $op->start();
        $second = $op->start();

        foreach (['state', 'nonce', 'code_challenge'] as $member) {
            $this->assertNotSame($first['query'][$member], $second['query'][$member], $member);
        }
        $this->assertCount(2, $op->flows->flows);
    }

    public function testReAuthenticationAsksTheProviderToAuthenticateAgain(): void
    {
        $op = new FakeOp();

        $started = $op->start(new AuthorizationOptions(FlowPurpose::ReAuth, '', 'login', 0, 42, 'user-1'));

        $this->assertSame('login', $started['query']['prompt']);
        $this->assertSame('0', $started['query']['max_age']);
        $flow = $op->flows->flows[hash('sha256', $started['state'])];
        $this->assertSame([FlowPurpose::ReAuth, 42, 'user-1', 0], [$flow->purpose, $flow->usersId, $flow->expectedSubject, $flow->maxAge]);
    }

    public function testTheScopesAlwaysStartWithOpenidWithoutDuplicate(): void
    {
        $op = new FakeOp([], ['scopes' => ['email', 'openid', 'email', '', 'groups']]);

        $this->assertSame('openid email groups', $op->start()['query']['scope']);
    }

    /** @return iterable<string,array{string}> */
    public static function badPrompts(): iterable
    {
        yield 'unknown' => ['other'];
        yield 'empty' => [''];
        yield 'duplicated' => ['login login'];
        yield 'injection' => ['login&redirect_uri=https://evil.example.org'];
    }

    #[DataProvider('badPrompts')]
    public function testAnUnsupportedPromptIsAProgrammingError(string $prompt): void
    {
        $op = new FakeOp();

        $this->expectException(\InvalidArgumentException::class);
        try {
            $op->client->startAuthorization($op->config, new AuthorizationOptions(prompt: $prompt));
        } finally {
            $this->assertSame([], $op->flows->flows, 'No flow is kept');
        }
    }

    public function testANegativeMaxAgeIsAProgrammingError(): void
    {
        $op = new FakeOp();

        $this->expectException(\InvalidArgumentException::class);
        $op->client->startAuthorization($op->config, new AuthorizationOptions(maxAge: -1));
    }

    public function testAProviderWithoutS256IsRefusedAndNoFlowIsKept(): void
    {
        foreach ([['plain'], []] as $methods) {
            $op = new FakeOp(['code_challenge_methods_supported' => $methods]);

            $this->assertReason(ConfigurationException::class, 'pkce_s256_unsupported', fn () => $op->start());
            $this->assertSame([], $op->flows->flows);
        }
    }

    public function testAProviderThatDoesNotAdvertiseItsChallengeMethodsIsAccepted(): void
    {
        $this->assertNotEmpty((new FakeOp())->start());
        $this->assertNotEmpty((new FakeOp(['code_challenge_methods_supported' => ['plain', 'S256']]))->start());
    }

    public function testAProviderWithoutAUsableClientAuthenticationMethodIsRefused(): void
    {
        foreach ([['private_key_jwt'], ['none'], []] as $methods) {
            $op = new FakeOp(['token_endpoint_auth_methods_supported' => $methods]);

            $this->assertReason(ConfigurationException::class, 'no_client_auth_method', fn () => $op->start());
        }
    }

    public function testNothingIsSentToTheProviderWhenNoTokenCouldBeVerified(): void
    {
        $op = new FakeOp([], ['allowedAlgorithms' => ['HS256', 'none', 'PS512']]);

        $this->assertReason(ConfigurationException::class, 'alg_unsupported', fn () => $op->start());
        $this->assertSame([], $op->http->requests, 'Fails before the discovery');
    }

    public function testNoVerificationLibraryIsReportedAsSuch(): void
    {
        $verifier = new class () implements JwtVerifier {
            public function supportedAlgorithms(): array
            {
                return [];
            }

            public function verify(string $jwt, array $jwks, array $allowedAlgorithms, int $clockSkew, int $now, ?string $expectedTyp = null): array
            {
                throw new \LogicException('not used');
            }
        };
        $op = new FakeOp([], [], $verifier);

        $this->assertReason(ConfigurationException::class, 'jose_unavailable', fn () => $op->start());
    }

    public function testADiscoveryFailureFailsTheRequest(): void
    {
        $op = new FakeOp();
        $op->http->fail(FakeOp::DISCOVERY, TransportException::TIMEOUT);

        $this->assertReason(TransportException::class, 'timeout', fn () => $op->start());
        $this->assertSame([], $op->flows->flows);
    }

    public function testAQueryAlreadyPresentInTheEndpointIsKept(): void
    {
        foreach (['?tenant=a', '?tenant=a&', '?'] as $suffix) {
            $op = new FakeOp(['authorization_endpoint' => FakeOp::AUTHORIZATION . $suffix]);

            $url = $op->start()['url'];

            $this->assertSame(1, substr_count($url, '?'));
            $this->assertStringNotContainsString('&&', $url);
            $this->assertStringNotContainsString('?&', $url);
            $this->assertStringContainsString('response_type=code', $url);
        }
    }

    public function testTheEndSessionUrlCarriesTheHintTheClientAndTheReturnAddress(): void
    {
        $op = new FakeOp();

        $url = $op->client->buildEndSessionUrl($op->config, 'the.id.token');

        $this->assertStringStartsWith(FakeOp::END_SESSION . '?', $url);
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertSame([
            'id_token_hint'            => 'the.id.token',
            'client_id'                => FakeOp::CLIENT_ID,
            'post_logout_redirect_uri' => 'https://glpi.example.org/plugins/oidcsso/logout/complete',
        ], $query);
    }

    public function testEmptyValuesAreLeftOutOfTheEndSessionUrl(): void
    {
        $op = new FakeOp([], ['postLogoutRedirectUri' => '']);

        parse_str((string) parse_url($op->client->buildEndSessionUrl($op->config, ''), PHP_URL_QUERY), $query);

        $this->assertSame(['client_id' => FakeOp::CLIENT_ID], $query);
    }

    public function testThereIsNoEndSessionUrlWithoutAnEndpoint(): void
    {
        $op = new FakeOp(['end_session_endpoint' => null]);

        $this->assertNull($op->client->buildEndSessionUrl($op->config, 'the.id.token'));
    }

    public function testTheEndSessionUrlReportsADiscoveryFailure(): void
    {
        $op = new FakeOp();
        $op->http->fail(FakeOp::DISCOVERY);

        $this->assertReason(TransportException::class, 'connect_failed', fn () => $op->client->buildEndSessionUrl($op->config, 'x'));
    }
}
