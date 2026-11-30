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
use GlpiPlugin\Oidcsso\Oidc\Exception\AuthorizationResponseException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidStateException;
use GlpiPlugin\Oidcsso\Oidc\Exception\IssuerMismatchException;
use GlpiPlugin\Oidcsso\Oidc\Exception\ProviderErrorException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TokenEndpointException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\ExpectsReasons;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** OidcClient::completeAuthorization(): state, RFC 9207 issuer, provider error, code and token endpoint. */
final class CallbackTest extends TestCase
{
    use ExpectsReasons;

    public function testAValidCallbackGivesTheVerifiedIdentity(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started);

        $result = $op->complete($started);

        $this->assertSame(FakeOp::PROVIDER_ID, $result->identity->providerId);
        $this->assertSame(FakeOp::ISSUER, $result->identity->issuer);
        $this->assertSame('user-1', $result->identity->subject);
        $this->assertSame($started['nonce'], $result->flow->nonce);
        $this->assertStringContainsString('.', $result->idToken);
    }

    // --- state -------------------------------------------------------------------------------

    /** @return iterable<string,array{mixed}> */
    public static function unusableStates(): iterable
    {
        yield 'empty' => [''];
        yield 'array' => [['a']];
        yield 'integer' => [12];
        yield 'null' => [null];
        yield 'boolean' => [true];
    }

    #[DataProvider('unusableStates')]
    public function testAMissingOrUnusableStateIsRefusedBeforeAnythingElse(mixed $state): void
    {
        $op       = new FakeOp();
        $op->start();
        $requests = count($op->http->requests);
        $query   = ['code' => FakeOp::CODE, 'iss' => 'https://evil.example.org', 'error' => 'access_denied'];
        if ($state !== null) {
            $query['state'] = $state;
        }

        $this->assertReason(InvalidStateException::class, 'state_missing', fn () => $op->client->completeAuthorization($query, $op->resolver()));

        $this->assertCount(1, $op->flows->flows, 'The pending flow is not consumed by a request without state');
        $this->assertCount($requests, $op->http->requests);
    }

    public function testAnAbsentStateIsRefused(): void
    {
        $op = new FakeOp();

        $this->assertReason(InvalidStateException::class, 'state_missing', fn () => $op->client->completeAuthorization(['code' => 'x'], $op->resolver()));
    }

    /** @return iterable<string,array{\Closure(string):string}> */
    public static function wrongStates(): iterable
    {
        yield 'invented' => [static fn (string $state): string => 'invented-state'];
        yield 'one character changed' => [static fn (string $state): string => substr($state, 0, -1) . ($state[-1] === 'A' ? 'B' : 'A')];
        yield 'truncated' => [static fn (string $state): string => substr($state, 0, 20)];
        yield 'extended' => [static fn (string $state): string => $state . 'x'];
        yield 'upper case' => [static fn (string $state): string => strtoupper($state)];
        yield 'hash of the state' => [static fn (string $state): string => hash('sha256', $state)];
    }

    /** @param \Closure(string):string $forge */
    #[DataProvider('wrongStates')]
    public function testAWrongStateMatchesNoFlow(\Closure $forge): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started);

        $this->assertReason(InvalidStateException::class, 'state_unknown', fn () => $op->complete($started, ['state' => $forge($started['state'])]));

        $this->assertSame([], array_filter($op->http->requests, static fn (array $r): bool => $r['url'] === FakeOp::TOKEN), 'No code is exchanged');
        $this->assertCount(1, $op->flows->flows, 'The real flow stays available to its own browser');
    }

    public function testAReplayedStateIsRefused(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started);

        $op->complete($started);

        $this->assertReason(InvalidStateException::class, 'state_unknown', fn () => $op->complete($started));
        $this->assertSame(1, $op->http->count(FakeOp::TOKEN), 'The code is exchanged once');
    }

    /** @return iterable<string,array{\Closure(FakeOp,array<string,mixed>):void}> */
    public static function failingCallbacks(): iterable
    {
        yield 'issuer mismatch' => [static fn (FakeOp $op, array $s) => $op->complete($s, ['iss' => 'https://evil.example.org'])];
        yield 'provider error' => [static fn (FakeOp $op, array $s) => $op->complete($s, ['error' => 'access_denied', 'code' => null])];
        yield 'no code' => [static fn (FakeOp $op, array $s) => $op->complete($s, ['code' => null])];
        yield 'token endpoint refusal' => [static function (FakeOp $op, array $s): void {
            $op->http->json(FakeOp::TOKEN, ['error' => 'invalid_grant'], 400);
            $op->complete($s);
        }];
        yield 'bad ID token' => [static function (FakeOp $op, array $s): void {
            $op->serveToken($s, 'not-a-jwt');
            $op->complete($s);
        }];
    }

    /** @param \Closure(FakeOp,array<string,mixed>):void $fail */
    #[DataProvider('failingCallbacks')]
    public function testTheStateIsSingleUseEvenWhenTheCallbackFails(\Closure $fail): void
    {
        $op      = new FakeOp();
        $started = $op->start();

        try {
            $fail($op, $started);
            $this->fail('The callback must fail.');
        } catch (\GlpiPlugin\Oidcsso\Oidc\Exception\OidcException) {
        }
        $op->serveToken($started);

        $this->assertReason(InvalidStateException::class, 'state_unknown', fn () => $op->complete($started));
        $this->assertSame([], $op->flows->flows);
    }

    /** @return iterable<string,array{int}> seconds after the start of the flow */
    public static function expiredDelays(): iterable
    {
        yield 'exactly at the expiry' => [AuthorizationFlow::LIFETIME];
        yield 'one second later' => [AuthorizationFlow::LIFETIME + 1];
        yield 'a day later' => [86400];
    }

    #[DataProvider('expiredDelays')]
    public function testAnExpiredFlowIsReportedThenForgotten(int $delay): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started);
        $op->clock->time += $delay;

        $this->assertReason(InvalidStateException::class, 'state_expired', fn () => $op->complete($started));
        $this->assertReason(InvalidStateException::class, 'state_unknown', fn () => $op->complete($started));
        $this->assertSame(0, $op->http->count(FakeOp::TOKEN), 'No code is exchanged for an expired flow');
    }

    public function testAFlowIsValidUntilItsLastSecond(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->clock->time += AuthorizationFlow::LIFETIME - 1;
        $op->serveToken($started, \GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\Jwt::sign($op->claims($started, ['iat' => FakeOp::NOW, 'exp' => FakeOp::NOW + 900]), $op->key));

        $this->assertSame('user-1', $op->complete($started)->identity->subject);
    }

    public function testAFlowOfAnotherProviderIsNotAccepted(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $hash    = hash('sha256', $started['state']);
        $flow    = $op->flows->flows[$hash];
        $op->flows->flows[$hash] = new AuthorizationFlow(99, $flow->nonce, $flow->codeVerifier, FlowPurpose::Login, '', null, null, null, $flow->createdAt, $flow->expiresAt);

        $this->assertReason(UnknownProviderException::class, 'unknown_provider', fn () => $op->complete($started));
    }

    public function testAResolverThatReturnsAnotherProviderIsRefused(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $resolver = new class ($op->config) implements \GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver {
            public function __construct(private readonly \GlpiPlugin\Oidcsso\Oidc\ProviderConfig $config)
            {
            }

            public function get(int $providerId): \GlpiPlugin\Oidcsso\Oidc\ProviderConfig
            {
                return new \GlpiPlugin\Oidcsso\Oidc\ProviderConfig(...array_merge(get_object_vars($this->config), ['id' => 8]));
            }
        };

        $this->assertReason(UnknownProviderException::class, 'unknown_provider', fn () => $op->client->completeAuthorization($op->callback($started), $resolver));
    }

    // --- RFC 9207 issuer ---------------------------------------------------------------------

    /** @return iterable<string,array{mixed}> */
    public static function wrongIssuers(): iterable
    {
        yield 'another issuer' => ['https://evil.example.org'];
        yield 'trailing slash' => [FakeOp::ISSUER . '/'];
        yield 'different case' => ['https://OP.example.org'];
        yield 'empty' => [''];
        yield 'array' => [[FakeOp::ISSUER]];
        yield 'integer' => [1];
    }

    #[DataProvider('wrongIssuers')]
    public function testAnIssuerThatIsNotTheProviderOneIsRefusedWhetherAdvertisedOrNot(mixed $iss): void
    {
        foreach ([[], ['authorization_response_iss_parameter_supported' => true]] as $discovery) {
            $op      = new FakeOp($discovery);
            $started = $op->start();
            $op->serveToken($started);

            $this->assertReason(IssuerMismatchException::class, 'iss_mismatch', fn () => $op->complete($started, ['iss' => $iss]));
            $this->assertSame(0, $op->http->count(FakeOp::TOKEN), 'The code is not sent to the token endpoint');
        }
    }

    public function testAnIssuerIsRequiredWhenTheProviderAdvertisesIt(): void
    {
        $op      = new FakeOp(['authorization_response_iss_parameter_supported' => true]);
        $started = $op->start();
        $op->serveToken($started);

        $this->assertReason(IssuerMismatchException::class, 'iss_missing', fn () => $op->complete($started));
    }

    public function testAnIssuerIsOptionalWhenTheProviderDoesNotAdvertiseIt(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started);

        $this->assertSame('user-1', $op->complete($started)->identity->subject);

        $started = $op->start();
        $op->serveToken($started);
        $this->assertSame('user-1', $op->complete($started, ['iss' => FakeOp::ISSUER])->identity->subject);
    }

    public function testTheIssuerIsCheckedBeforeTheErrorOfTheProvider(): void
    {
        $op      = new FakeOp();
        $started = $op->start();

        $this->assertReason(IssuerMismatchException::class, 'iss_mismatch', fn () => $op->complete($started, ['iss' => 'https://evil.example.org', 'error' => 'access_denied']));
    }

    // --- error and code ----------------------------------------------------------------------

    /** @return iterable<string,array{mixed,string}> */
    public static function providerErrors(): iterable
    {
        yield 'standard' => ['access_denied', 'access_denied'];
        yield 'extension code' => ['urn:custom', 'unrecognized'];
        yield 'with dots and dashes' => ['a.b-c_d', 'a.b-c_d'];
        yield 'with a space' => ['access denied', 'unrecognized'];
        yield 'markup' => ['<script>alert(1)</script>', 'unrecognized'];
        yield 'line break' => ["x\nforged log line", 'unrecognized'];
        yield 'too long' => [str_repeat('e', 65), 'unrecognized'];
        yield 'empty' => ['', 'unrecognized'];
        yield 'array' => [['access_denied'], 'unrecognized'];
        yield 'integer' => [5, 'unrecognized'];
    }

    #[DataProvider('providerErrors')]
    public function testAnErrorOfTheProviderIsSanitisedAndNeverExchangesTheCode(mixed $error, string $expected): void
    {
        $op      = new FakeOp();
        $started = $op->start();

        $e = $this->assertReason(ProviderErrorException::class, 'op_error', fn () => $op->complete($started, [
            'error' => $error, 'error_description' => 'description-canary', 'error_uri' => 'https://evil.example.org/', 'code' => FakeOp::CODE,
        ]));

        $this->assertInstanceOf(ProviderErrorException::class, $e);
        $this->assertSame($expected, $e->error);
        $this->assertStringNotContainsString('description-canary', $e->getMessage() . $op->logger->text());
        foreach ($op->logger->lines as $line) {
            $this->assertStringNotContainsString("\n", $line, 'A value of the provider cannot forge a log line');
        }
        $this->assertSame(0, $op->http->count(FakeOp::TOKEN));
    }

    /** @return iterable<string,array{mixed}> */
    public static function missingCodes(): iterable
    {
        yield 'absent' => [null];
        yield 'empty' => [''];
        yield 'array' => [['x']];
        yield 'integer' => [1];
    }

    #[DataProvider('missingCodes')]
    public function testAResponseWithoutUsableCodeIsRefused(mixed $code): void
    {
        $op      = new FakeOp();
        $started = $op->start();

        $this->assertReason(AuthorizationResponseException::class, 'code_missing', fn () => $op->complete($started, ['code' => $code]));
        $this->assertSame(0, $op->http->count(FakeOp::TOKEN));
    }

    // --- token request -----------------------------------------------------------------------

    public function testTheCodeIsExchangedWithTheVerifierTheRedirectUriAndBasicAuthentication(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started);
        $verifier = $op->flows->flows[hash('sha256', $started['state'])]->codeVerifier;

        $op->complete($started);

        $request = $op->tokenRequest();
        $this->assertSame('POST', $request['method']);
        $this->assertSame([
            'grant_type' => 'authorization_code', 'code' => FakeOp::CODE, 'redirect_uri' => FakeOp::REDIRECT_URI, 'code_verifier' => $verifier,
        ], $request['form']);
        $this->assertSame(
            'Basic ' . base64_encode(urlencode(FakeOp::CLIENT_ID) . ':' . urlencode(FakeOp::CLIENT_SECRET)),
            $request['headers']['Authorization'],
            'RFC 6749 §2.3.1: both values are form-encoded before the Basic encoding',
        );
        $this->assertSame('client-1:s3cr%2Bt+%3A', base64_decode(substr($request['headers']['Authorization'], 6)));
        $this->assertSame('application/json', $request['headers']['Accept']);
        $this->assertSame(
            $started['query']['code_challenge'],
            rtrim(strtr(base64_encode(hash('sha256', $request['form']['code_verifier'], true)), '+/', '-_'), '='),
            'The verifier sent matches the challenge of the authorization request',
        );
    }

    public function testClientSecretPostIsUsedWhenBasicIsNotAdvertised(): void
    {
        $op      = new FakeOp(['token_endpoint_auth_methods_supported' => ['private_key_jwt', 'client_secret_post']]);
        $started = $op->start();
        $op->serveToken($started);

        $op->complete($started);

        $request = $op->tokenRequest();
        $this->assertSame(FakeOp::CLIENT_ID, $request['form']['client_id']);
        $this->assertSame(FakeOp::CLIENT_SECRET, $request['form']['client_secret']);
        $this->assertArrayNotHasKey('Authorization', $request['headers']);
    }

    public function testBasicIsPreferredWhenBothAreAdvertised(): void
    {
        $op      = new FakeOp(['token_endpoint_auth_methods_supported' => ['client_secret_post', 'client_secret_basic']]);
        $started = $op->start();
        $op->serveToken($started);

        $op->complete($started);

        $this->assertArrayHasKey('Authorization', $op->tokenRequest()['headers']);
        $this->assertArrayNotHasKey('client_secret', $op->tokenRequest()['form']);
    }

    /** @return iterable<string,array{int}> */
    public static function refusedStatuses(): iterable
    {
        foreach ([201, 204, 302, 400, 401, 403, 404, 429, 500, 502, 503] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('refusedStatuses')]
    public function testAStatusOtherThan200IsNamedInTheReason(int $status): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->http->json(FakeOp::TOKEN, ['error' => 'invalid_grant', 'error_description' => 'description-canary'], $status);

        $e = $this->assertReason(TokenEndpointException::class, 'token_http_' . $status, fn () => $op->complete($started));

        $this->assertStringNotContainsString('description-canary', $e->getMessage() . $op->logger->text(), 'The body is never quoted');
        $this->assertStringContainsString('invalid_grant', $op->logger->text(), 'The sanitised OAuth error is logged');
    }

    public function testAnUnrecognisedOauthErrorIsNotLoggedRaw(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->http->json(FakeOp::TOKEN, ['error' => "x\nforged <b>line</b>"], 400);

        $this->assertReason(TokenEndpointException::class, 'token_http_400', fn () => $op->complete($started));

        $this->assertStringContainsString('unrecognized', $op->logger->text());
        $this->assertStringNotContainsString('forged', $op->logger->text());
    }

    /** @return iterable<string,array{string}> */
    public static function notJsonTokenResponses(): iterable
    {
        yield 'empty' => [''];
        yield 'text' => ['OK'];
        yield 'array' => ['[]'];
        yield 'string' => ['"id_token"'];
        yield 'truncated' => ['{"id_token":'];
    }

    #[DataProvider('notJsonTokenResponses')]
    public function testATokenResponseThatIsNotAJsonObjectIsRefused(string $body): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->http->json(FakeOp::TOKEN, $body);

        $this->assertReason(TokenEndpointException::class, 'token_invalid_json', fn () => $op->complete($started));
    }

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function badTokenResponses(): iterable
    {
        yield 'no token type' => [['token_type' => null], 'token_type_invalid'];
        yield 'MAC' => [['token_type' => 'MAC'], 'token_type_invalid'];
        yield 'padded' => [['token_type' => 'Bearer '], 'token_type_invalid'];
        yield 'type not a string' => [['token_type' => ['Bearer']], 'token_type_invalid'];
        yield 'no id_token' => [['id_token' => null], 'no_id_token'];
        yield 'empty id_token' => [['id_token' => ''], 'no_id_token'];
        yield 'id_token not a string' => [['id_token' => 12], 'no_id_token'];
        yield 'id_token as list' => [['id_token' => ['a.b.c']], 'no_id_token'];
        yield 'no access_token' => [['access_token' => null], 'no_access_token'];
        yield 'empty access_token' => [['access_token' => ''], 'no_access_token'];
        yield 'access_token not a string' => [['access_token' => 5], 'no_access_token'];
    }

    /** @param array<string,mixed> $response */
    #[DataProvider('badTokenResponses')]
    public function testAnIncompleteTokenResponseIsRefusedForTheExpectedReason(array $response, string $reason): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started, null, $response);

        $this->assertReason(TokenEndpointException::class, $reason, fn () => $op->complete($started));
    }

    /** @return iterable<string,array{string}> */
    public static function bearerSpellings(): iterable
    {
        foreach (['Bearer', 'bearer', 'BEARER', 'bEaReR'] as $type) {
            yield $type => [$type];
        }
    }

    #[DataProvider('bearerSpellings')]
    public function testTheTokenTypeIsCaseInsensitive(string $type): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started, null, ['token_type' => $type]);

        $this->assertSame('user-1', $op->complete($started)->identity->subject);
    }

    public function testAnOpThatDiesDuringTheExchangeRaisesTheTransportFailure(): void
    {
        foreach ([TransportException::TIMEOUT, TransportException::CONNECT_FAILED, TransportException::TLS, TransportException::TOO_LARGE, TransportException::HTTP_REDIRECT] as $reason) {
            $op      = new FakeOp();
            $started = $op->start();
            $op->http->fail(FakeOp::TOKEN, $reason);

            $this->assertReason(TransportException::class, $reason, fn () => $op->complete($started));
        }
    }

    public function testADiscoveryFailureDuringTheCallbackIsReportedAfterTheFlowWasTaken(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->cache->clear();
        $op->http->fail(FakeOp::DISCOVERY);

        $this->assertReason(TransportException::class, 'connect_failed', fn () => $op->complete($started));
        $this->assertSame([], $op->flows->flows);
    }

    public function testAJwksThatCannotBeDownloadedFailsTheLoginNotTheVerification(): void
    {
        foreach ([[500, '{}', 'jwks_http_error'], [200, '[]', 'jwks_invalid'], [200, '{"keys":"x"}', 'jwks_invalid'], [200, '{"keys":{"a":1}}', 'jwks_invalid'], [200, 'nope', 'jwks_invalid']] as [$status, $body, $reason]) {
            $op      = new FakeOp();
            $started = $op->start();
            $op->serveToken($started);
            $op->http->route(FakeOp::JWKS, static fn (): HttpResponse => new HttpResponse($status, [], $body));

            $this->assertReason(\GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException::class, $reason, fn () => $op->complete($started));
        }
    }
}
