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
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidLogoutTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\ExpectsReasons;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\Jwt;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\TestKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Back-Channel Logout 1.0 §2.6: validation of the logout token and replay protection. */
final class LogoutTokenTest extends TestCase
{
    use ExpectsReasons;

    private const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /**
     * @param array<string,mixed> $overrides replaces a claim; null removes it
     * @return array<string,mixed>
     */
    private function claims(FakeOp $op, array $overrides = []): array
    {
        return array_filter($overrides + [
            'iss'    => FakeOp::ISSUER,
            'aud'    => FakeOp::CLIENT_ID,
            'iat'    => $op->clock->time,
            'exp'    => $op->clock->time + 120,
            'jti'    => 'jti-' . bin2hex(random_bytes(4)),
            'sub'    => 'user-1',
            'events' => [self::EVENT => new \stdClass()],
        ], static fn(mixed $value): bool => $value !== null);
    }

    /**
     * @param array<string,mixed> $overrides
     * @param array<string,mixed> $header
     */
    private function token(FakeOp $op, array $overrides = [], array $header = ['typ' => 'logout+jwt']): string
    {
        return Jwt::sign($this->claims($op, $overrides), $op->key, $header);
    }

    public function testAValidTokenGivesTheNoticeAndRecordsTheIdentifier(): void
    {
        $op = new FakeOp();

        $notice = $op->client->validateLogoutToken($op->config, $this->token($op, ['jti' => 'jti-1', 'sid' => 'sid-1']));

        $this->assertSame([FakeOp::PROVIDER_ID, FakeOp::ISSUER, 'user-1', 'sid-1', 'jti-1'], [
            $notice->providerId, $notice->issuer, $notice->subject, $notice->sessionId, $notice->jti,
        ]);
        $this->assertSame([[FakeOp::PROVIDER_ID, 'jti-1', FakeOp::NOW + 120 + 60]], $op->replay->accepted, 'Kept until exp plus the skew');
    }

    public function testSubjectOnlyAndSessionOnlyTokensAreAccepted(): void
    {
        $op = new FakeOp();

        $bySubject = $op->client->validateLogoutToken($op->config, $this->token($op));
        $bySession = $op->client->validateLogoutToken($op->config, $this->token($op, ['sub' => null, 'sid' => 'sid-1']));

        $this->assertSame(['user-1', null], [$bySubject->subject, $bySubject->sessionId]);
        $this->assertSame([null, 'sid-1'], [$bySession->subject, $bySession->sessionId]);
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function acceptedTypes(): iterable
    {
        yield 'logout+jwt' => [['typ' => 'logout+jwt']];
        yield 'application/logout+jwt' => [['typ' => 'application/logout+jwt']];
        yield 'LOGOUT+JWT' => [['typ' => 'LOGOUT+JWT']];
        yield 'JWT' => [['typ' => 'JWT']];
        yield 'jwt' => [['typ' => 'jwt']];
        yield 'absent' => [['typ' => null]];
    }

    /** @param array<string,mixed> $header */
    #[DataProvider('acceptedTypes')]
    public function testTheTypeOfAnExplicitlyTypedOrPlainTokenIsAccepted(array $header): void
    {
        $op = new FakeOp();

        $this->assertSame('user-1', $op->client->validateLogoutToken($op->config, $this->token($op, [], $header))->subject);
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function refusedTypes(): iterable
    {
        yield 'access token' => [['typ' => 'at+jwt']];
        yield 'secevent' => [['typ' => 'secevent+jwt']];
        yield 'empty' => [['typ' => '']];
        yield 'a number' => [['typ' => 1]];
        yield 'a list' => [['typ' => ['logout+jwt']]];
    }

    /** @param array<string,mixed> $header */
    #[DataProvider('refusedTypes')]
    public function testAnotherTypeIsRefused(array $header): void
    {
        $op = new FakeOp();

        $this->assertReason(InvalidLogoutTokenException::class, 'typ', fn() => $op->client->validateLogoutToken($op->config, $this->token($op, [], $header)));
        $this->assertSame([], $op->replay->accepted);
    }

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function badClaims(): iterable
    {
        $other = 'https://evil.example.org';
        yield 'iss of another provider' => [['iss' => $other], 'iss'];
        yield 'iss missing' => [['iss' => null], 'iss'];
        yield 'aud of another client' => [['aud' => 'other-client'], 'aud'];
        yield 'aud missing' => [['aud' => null], 'aud'];
        yield 'aud list without the client' => [['aud' => ['a', 'b']], 'aud'];
        yield 'iat missing' => [['iat' => null], 'iat'];
        yield 'iat as string' => [['iat' => 'now'], 'iat'];
        yield 'iat in the future' => [['iat' => FakeOp::NOW + 61], 'iat'];
        yield 'exp missing' => [['exp' => null], 'exp'];
        yield 'exp expired' => [['exp' => FakeOp::NOW - 60], 'exp'];
        yield 'neither sub nor sid' => [['sub' => null], 'no_sub_or_sid'];
        yield 'empty sub' => [['sub' => ''], 'no_sub_or_sid'];
        yield 'sub too long' => [['sub' => str_repeat('s', 256)], 'no_sub_or_sid'];
        yield 'sub not a string' => [['sub' => 12], 'no_sub_or_sid'];
        yield 'sid not a string' => [['sub' => null, 'sid' => ['a']], 'no_sub_or_sid'];
        yield 'valid sub with an empty sid' => [['sid' => ''], 'no_sub_or_sid'];
        yield 'no events' => [['events' => null], 'events'];
        yield 'events not an object' => [['events' => 'backchannel-logout'], 'events'];
        yield 'events with another event' => [['events' => ['http://schemas.openid.net/event/other' => new \stdClass()]], 'events'];
        yield 'event value not an object' => [['events' => [self::EVENT => 'yes']], 'events'];
        yield 'events as list' => [['events' => [self::EVENT]], 'events'];
        yield 'nonce present' => [['nonce' => 'abc'], 'nonce_present'];
        yield 'empty nonce present' => [['nonce' => ''], 'nonce_present'];
        yield 'no jti' => [['jti' => null], 'jti_missing'];
        yield 'empty jti' => [['jti' => ''], 'jti_missing'];
        yield 'jti not a string' => [['jti' => 12], 'jti_missing'];
    }

    /** @param array<string,mixed> $claims */
    #[DataProvider('badClaims')]
    public function testAClaimThatBreaksTheRulesIsRefusedForItsReasonAndTheIdentifierIsNotConsumed(array $claims, string $reason): void
    {
        $op = new FakeOp();

        $this->assertReason(InvalidLogoutTokenException::class, $reason, fn() => $op->client->validateLogoutToken($op->config, $this->token($op, $claims + ['jti' => 'jti-fixed'])));

        $this->assertSame([], $op->replay->accepted, 'A refused token never consumes its jti');
        $this->assertNotNull($op->client->validateLogoutToken($op->config, $this->token($op, ['jti' => 'jti-fixed'])));
    }

    public function testAReplayedIdentifierIsRefused(): void
    {
        $op = new FakeOp();
        $op->client->validateLogoutToken($op->config, $this->token($op, ['jti' => 'jti-1']));

        $this->assertReason(
            InvalidLogoutTokenException::class,
            'replay',
            fn() => $op->client->validateLogoutToken($op->config, $this->token($op, ['jti' => 'jti-1', 'sub' => 'user-2'])),
        );
    }

    public function testTheSameTokenCannotBePlayedTwice(): void
    {
        $op    = new FakeOp();
        $token = $this->token($op);

        $op->client->validateLogoutToken($op->config, $token);

        $this->assertReason(InvalidLogoutTokenException::class, 'replay', fn() => $op->client->validateLogoutToken($op->config, $token));
    }

    public function testAnIdTokenIsNotAcceptedAsALogoutToken(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $idToken = Jwt::sign($op->claims($started, ['jti' => 'jti-1']), $op->key);

        $this->assertReason(InvalidLogoutTokenException::class, 'events', fn() => $op->client->validateLogoutToken($op->config, $idToken));
        $withoutNonce = Jwt::sign($op->claims($started, ['nonce' => null, 'jti' => 'jti-1']), $op->key);
        $this->assertReason(InvalidLogoutTokenException::class, 'events', fn() => $op->client->validateLogoutToken($op->config, $withoutNonce));
    }

    public function testAnUnsecuredAnAlteredAndAForeignTokenAreRefusedBeforeAnyClaim(): void
    {
        $op      = new FakeOp();
        $claims  = $this->claims($op);
        $attacks = [
            'alg' => Jwt::raw(['alg' => 'none', 'typ' => 'logout+jwt'], $claims),
            'signature' => Jwt::tamperSignature($this->token($op)),
        ];
        foreach ($attacks as $reason => $token) {
            $this->assertReason(InvalidLogoutTokenException::class, $reason, fn() => $op->client->validateLogoutToken($op->config, $token));
        }
        $this->assertReason(
            InvalidLogoutTokenException::class,
            'signature',
            fn() => $op->client->validateLogoutToken($op->config, Jwt::sign($claims, TestKey::rsa('attacker'), ['kid' => $op->key->kid, 'typ' => 'logout+jwt'])),
        );
        $this->assertReason(
            InvalidLogoutTokenException::class,
            'alg',
            fn() => $op->client->validateLogoutToken($op->config, Jwt::hmac($claims, $op->key->publicPem(), ['kid' => $op->key->kid])),
        );
        $this->assertSame([], $op->replay->accepted);
    }

    public function testAnUnknownKeyIsReportedWithTheReasonOfTheTokenFailure(): void
    {
        $op = new FakeOp();

        $e = $this->assertReason(
            InvalidLogoutTokenException::class,
            'kid',
            fn() => $op->client->validateLogoutToken($op->config, Jwt::sign($this->claims($op), TestKey::rsa('unknown'), ['typ' => 'logout+jwt'])),
        );

        $this->assertInstanceOf(InvalidTokenException::class, $e->getPrevious());
    }

    /** @return iterable<string,array{string}> */
    public static function malformedTokens(): iterable
    {
        yield 'empty' => [''];
        yield 'two parts' => ['a.b'];
        yield 'not base64url' => ['a+b.c.d'];
    }

    #[DataProvider('malformedTokens')]
    public function testAMalformedTokenIsRefused(string $token): void
    {
        $op = new FakeOp();

        $this->assertReason(InvalidLogoutTokenException::class, 'malformed', fn() => $op->client->validateLogoutToken($op->config, $token));
    }

    public function testTheKeysOfTheProviderRotateForLogoutTokensToo(): void
    {
        $op = new FakeOp();
        $op->client->validateLogoutToken($op->config, $this->token($op));
        $rotated  = TestKey::rsa('rotated');
        $op->keys = [$rotated->jwk()];

        $notice = $op->client->validateLogoutToken($op->config, Jwt::sign($this->claims($op), $rotated, ['typ' => 'logout+jwt']));

        $this->assertSame('user-1', $notice->subject);
        $this->assertSame(2, $op->http->count(FakeOp::JWKS));
    }

    public function testADownProviderIsReported(): void
    {
        $op = new FakeOp();
        $op->http->fail(FakeOp::DISCOVERY, TransportException::TIMEOUT);

        $this->assertReason(TransportException::class, 'timeout', fn() => $op->client->validateLogoutToken($op->config, $this->token($op)));

        $op = new FakeOp();
        $op->http->json(FakeOp::JWKS, [], 500);
        $this->assertReason(ConfigurationException::class, 'jwks_http_error', fn() => $op->client->validateLogoutToken($op->config, $this->token($op)));
    }

    public function testNoJwtMemberOfTheTokenReachesTheLogs(): void
    {
        $op    = new FakeOp();
        $token = $this->token($op, ['events' => null, 'sub' => 'secret-subject-canary']);

        try {
            $op->client->validateLogoutToken($op->config, $token);
        } catch (InvalidLogoutTokenException) {
        }

        $this->assertStringNotContainsString($token, $op->logger->text());
        $this->assertStringNotContainsString('secret-subject-canary', $op->logger->text());
    }
}
