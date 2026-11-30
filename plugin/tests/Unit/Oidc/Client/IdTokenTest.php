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

use GlpiPlugin\Oidcsso\Oidc\AuthorizationOptions;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownKeyIdException;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\ExpectsReasons;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\Jwt;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\TestKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** ID token validation through OidcClient (ADR 012), with the real verifier and generated keys. */
final class IdTokenTest extends TestCase
{
    use ExpectsReasons;

    private const NOW = FakeOp::NOW;

    private function rejects(FakeOp $op, string $reason, \Closure $login): InvalidTokenException
    {
        $e = $this->assertReason(InvalidTokenException::class, $reason, $login);
        $this->assertInstanceOf(InvalidTokenException::class, $e);

        return $e;
    }

    public function testAValidTokenGivesTheIdentity(): void
    {
        $op = new FakeOp();

        $result = $op->login([
            'sid' => 'sid-1', 'acr' => 'urn:mfa', 'amr' => ['pwd', 'otp'], 'auth_time' => self::NOW - 5, 'email' => 'a@example.org',
            'email_verified' => true, 'groups' => ['a', 'b'],
        ]);

        $identity = $result->identity;
        $this->assertSame([FakeOp::PROVIDER_ID, FakeOp::ISSUER, 'user-1'], [$identity->providerId, $identity->issuer, $identity->subject]);
        $this->assertSame('sid-1', $identity->sessionId);
        $this->assertSame('urn:mfa', $identity->acr);
        $this->assertSame(['pwd', 'otp'], $identity->amr);
        $this->assertSame(self::NOW - 5, $identity->authTime);
        $this->assertSame(self::NOW + 300, $identity->expiresAt);
        $this->assertTrue($identity->emailVerified);
        $this->assertSame(['a', 'b'], $identity->claims['groups']);
        $this->assertArrayNotHasKey('nonce', $identity->claims, 'ADR 014, 17');
        $this->assertSame(1, $op->http->count(FakeOp::JWKS));
    }

    public function testOptionalIdentityMembersDefaultToNothing(): void
    {
        $op = new FakeOp();

        $identity = $op->login(['sid' => '', 'acr' => 5, 'amr' => 'pwd', 'auth_time' => 'yesterday'])->identity;

        $this->assertNull($identity->sessionId);
        $this->assertNull($identity->acr);
        $this->assertSame([], $identity->amr);
        $this->assertNull($identity->authTime);
        $this->assertFalse($identity->emailVerified);
    }

    /** @return iterable<string,array{mixed,bool}> */
    public static function emailVerifiedValues(): iterable
    {
        yield 'true' => [true, true];
        yield 'false' => [false, false];
        yield 'absent' => [null, false];
        yield 'string true' => ['true', false];
        yield 'one' => [1, false];
        yield 'yes' => ['yes', false];
        yield 'list' => [[true], false];
    }

    #[DataProvider('emailVerifiedValues')]
    public function testEmailVerifiedIsTrueOnlyForTheBooleanTrue(mixed $value, bool $expected): void
    {
        $op = new FakeOp();

        $this->assertSame($expected, $op->login(['email' => 'a@example.org', 'email_verified' => $value])->identity->emailVerified);
    }

    // --- claims ------------------------------------------------------------------------------

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function badClaims(): iterable
    {
        yield 'iss of another provider' => [['iss' => 'https://evil.example.org'], 'iss'];
        yield 'iss with a trailing slash' => [['iss' => FakeOp::ISSUER . '/'], 'iss'];
        yield 'iss missing' => [['iss' => null], 'iss'];
        yield 'iss as list' => [['iss' => [FakeOp::ISSUER]], 'iss'];
        yield 'aud of another client' => [['aud' => 'other-client'], 'aud'];
        yield 'aud missing' => [['aud' => null], 'aud'];
        yield 'aud empty list' => [['aud' => []], 'aud'];
        yield 'aud list without the client' => [['aud' => ['other-client', 'third']], 'aud'];
        yield 'aud case differs' => [['aud' => 'CLIENT-1'], 'aud'];
        yield 'aud not a string' => [['aud' => 12], 'aud'];
        yield 'several audiences without azp' => [['aud' => [FakeOp::CLIENT_ID, 'api']], 'azp'];
        yield 'several audiences with another azp' => [['aud' => [FakeOp::CLIENT_ID, 'api'], 'azp' => 'api'], 'azp'];
        yield 'azp of another client' => [['azp' => 'other-client'], 'azp'];
        yield 'azp not a string' => [['azp' => ['client-1']], 'azp'];
        yield 'azp empty' => [['azp' => ''], 'azp'];
        yield 'nonce of another flow' => [['nonce' => 'another-nonce'], 'nonce'];
        yield 'nonce missing' => [['nonce' => null], 'nonce'];
        yield 'nonce empty' => [['nonce' => ''], 'nonce'];
        yield 'nonce as list' => [['nonce' => ['x']], 'nonce'];
        yield 'sub missing' => [['sub' => null], 'sub'];
        yield 'sub empty' => [['sub' => ''], 'sub'];
        yield 'sub too long' => [['sub' => str_repeat('s', 256)], 'sub'];
        yield 'sub as integer' => [['sub' => 12], 'sub'];
        yield 'sub as list' => [['sub' => ['user-1']], 'sub'];
        yield 'exp missing' => [['exp' => null], 'exp'];
        yield 'exp expired' => [['exp' => self::NOW - 60], 'exp'];
        yield 'exp long expired' => [['exp' => self::NOW - 86400], 'exp'];
        yield 'exp as string' => [['exp' => (string) (self::NOW + 300)], 'exp'];
        yield 'exp negative' => [['exp' => -1], 'exp'];
        yield 'exp not a number' => [['exp' => true], 'exp'];
        yield 'iat missing' => [['iat' => null], 'iat'];
        yield 'iat in the future' => [['iat' => self::NOW + 61], 'iat'];
        yield 'iat before the flow' => [['iat' => self::NOW - 61], 'iat'];
        yield 'iat as string' => [['iat' => (string) self::NOW], 'iat'];
        yield 'nbf in the future' => [['nbf' => self::NOW + 61], 'nbf'];
        yield 'nbf as string' => [['nbf' => 'now'], 'nbf'];
    }

    /** @param array<string,mixed> $claims */
    #[DataProvider('badClaims')]
    public function testAClaimThatBreaksTheValidationRulesIsRefusedForItsReason(array $claims, string $reason): void
    {
        $op = new FakeOp();

        $this->rejects($op, $reason, fn () => $op->login($claims));
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function acceptedClaims(): iterable
    {
        yield 'several audiences with azp' => [['aud' => [FakeOp::CLIENT_ID, 'api'], 'azp' => FakeOp::CLIENT_ID]];
        yield 'audience list of one' => [['aud' => [FakeOp::CLIENT_ID]]];
        yield 'same audience twice, no azp' => [['aud' => [FakeOp::CLIENT_ID, FakeOp::CLIENT_ID]]];
        yield 'azp with a single audience' => [['azp' => FakeOp::CLIENT_ID]];
        yield 'exp just inside the skew' => [['exp' => self::NOW - 59, 'iat' => self::NOW - 60]];
        yield 'iat just inside the skew (future)' => [['iat' => self::NOW + 60]];
        yield 'iat just inside the skew (before the flow)' => [['iat' => self::NOW - 60]];
        yield 'nbf just inside the skew' => [['nbf' => self::NOW + 60]];
        yield 'nbf in the past' => [['nbf' => self::NOW - 10]];
        yield 'sub of 255 characters' => [['sub' => str_repeat('s', 255)]];
        yield 'fractional dates' => [['iat' => self::NOW + 0.5, 'exp' => self::NOW + 300.5]];
        yield 'unknown claims' => [['custom' => ['a' => 1], 'locale' => 'fr']];
    }

    /** @param array<string,mixed> $claims */
    #[DataProvider('acceptedClaims')]
    public function testTheLimitsOfTheSpecificationAreAccepted(array $claims): void
    {
        $op = new FakeOp(['userinfo_endpoint' => null]);

        $this->assertSame($claims['sub'] ?? 'user-1', $op->login($claims)->identity->subject);
    }

    public function testTheClockSkewOfTheProviderIsUsed(): void
    {
        $op = new FakeOp([], ['clockSkew' => 0]);
        $this->rejects($op, 'iat', fn () => $op->login(['iat' => self::NOW + 1]));
        $this->rejects($op, 'exp', fn () => $op->login(['exp' => self::NOW]));
        $this->assertSame('user-1', $op->login(['iat' => self::NOW, 'exp' => self::NOW + 1])->identity->subject);

        $op = new FakeOp([], ['clockSkew' => 300]);
        $this->assertSame('user-1', $op->login(['iat' => self::NOW + 300, 'exp' => self::NOW - 299])->identity->subject);
        $this->rejects($op, 'iat', fn () => $op->login(['iat' => self::NOW + 301]));

        $op = new FakeOp([], ['clockSkew' => 10000]);
        $this->rejects($op, 'iat', fn () => $op->login(['iat' => self::NOW + 301]));
    }

    // --- algorithm and signature -------------------------------------------------------------

    public function testAnUnsecuredTokenIsRefused(): void
    {
        foreach (['none', 'None', 'NONE', 'nOnE'] as $alg) {
            $op      = new FakeOp([], ['allowedAlgorithms' => ['RS256', 'none', 'None']]);
            $started = $op->start();
            $op->serveToken($started, Jwt::raw(['alg' => $alg, 'typ' => 'JWT'], $op->claims($started)));

            $this->rejects($op, 'alg', fn () => $op->complete($started));
        }
    }

    public function testAnUnsecuredTokenWithAJunkSignatureIsRefusedToo(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started, Jwt::raw(['alg' => 'none'], $op->claims($started), 'junk'));

        $this->rejects($op, 'alg', fn () => $op->complete($started));
    }

    public function testAnHmacTokenSignedWithThePublicKeyIsRefused(): void
    {
        $key     = TestKey::rsa();
        $modulus = openssl_pkey_get_details(openssl_pkey_get_public($key->publicPem()))['rsa']['n'];

        foreach ([$key->publicPem(), $modulus, (string) json_encode($key->jwk())] as $secret) {
            // Whether or not the provider (wrongly) lists HS256: the algorithm is never accepted.
            foreach ([['RS256', 'ES256'], ['HS256', 'RS256']] as $allowed) {
                $op      = new FakeOp([], ['allowedAlgorithms' => $allowed]);
                $started = $op->start();
                $op->serveToken($started, Jwt::hmac($op->claims($started), $secret, ['kid' => $key->kid]));

                $this->rejects($op, 'alg', fn () => $op->complete($started));
            }
        }
    }

    public function testAProviderThatAllowsOnlySymmetricAlgorithmsCannotBeUsed(): void
    {
        $op = new FakeOp([], ['allowedAlgorithms' => ['HS256', 'HS384', 'HS512']]);

        $this->assertReason(\GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException::class, 'alg_unsupported', fn () => $op->start());
    }

    public function testAnAlteredSignatureIsRefused(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started, Jwt::tamperSignature(Jwt::sign($op->claims($started), $op->key)));

        $this->rejects($op, 'signature', fn () => $op->complete($started));
    }

    public function testAnAlteredPayloadKeepsTheOldSignatureInvalid(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $genuine = explode('.', Jwt::sign($op->claims($started), $op->key));
        $forged  = explode('.', Jwt::sign($op->claims($started, ['sub' => 'administrator']), $op->key));
        $op->serveToken($started, $genuine[0] . '.' . $forged[1] . '.' . $genuine[2]);

        $this->rejects($op, 'signature', fn () => $op->complete($started));
    }

    public function testATokenSignedByAnotherKeyIsRefused(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started, Jwt::sign($op->claims($started), TestKey::rsa('attacker'), ['kid' => $op->key->kid]));

        $this->rejects($op, 'signature', fn () => $op->complete($started));
    }

    /** @return iterable<string,array{string}> */
    public static function embeddedKeys(): iterable
    {
        foreach (['jwk', 'jku', 'x5u', 'x5c'] as $member) {
            yield $member => [$member];
        }
    }

    #[DataProvider('embeddedKeys')]
    public function testKeyMaterialCarriedByTheTokenHeaderIsNeverUsed(string $member): void
    {
        $attacker = TestKey::rsa('attacker');
        $op       = new FakeOp();
        $started  = $op->start();
        $value    = match ($member) {
            'jwk'   => $attacker->jwk(),
            'x5c'   => [base64_encode($attacker->publicPem())],
            default => 'https://evil.example.org/keys',
        };
        $op->http->json('https://evil.example.org/keys', ['keys' => [$attacker->jwk()]]);
        // Signed by the attacker, announcing the key of the attacker and the kid of the provider.
        $op->serveToken($started, Jwt::sign($op->claims($started), $attacker, [$member => $value, 'kid' => $op->key->kid]));

        $this->rejects($op, 'signature', fn () => $op->complete($started));
        $this->assertSame(0, $op->http->count('https://evil.example.org/keys'), 'The URL of the header is never fetched');
    }

    public function testAKidThatOnlyTheHeaderKeyKnowsIsUnknown(): void
    {
        $attacker = TestKey::rsa('attacker');
        $op       = new FakeOp();
        $started  = $op->start();
        $op->serveToken($started, Jwt::sign($op->claims($started), $attacker, ['jwk' => $attacker->jwk()]));

        $this->rejects($op, 'kid', fn () => $op->complete($started));
    }

    public function testTheCritHeaderIsRefused(): void
    {
        foreach ([['exp'], [], 'exp', ['b64']] as $crit) {
            $op      = new FakeOp();
            $started = $op->start();
            $op->serveToken($started, Jwt::sign($op->claims($started), $op->key, ['crit' => $crit]));

            $this->rejects($op, 'malformed', fn () => $op->complete($started));
        }
    }

    public function testAKidThatIsNotAStringIsMalformed(): void
    {
        foreach ([12, '', ['rsa-1'], true] as $kid) {
            $op      = new FakeOp();
            $started = $op->start();
            $op->serveToken($started, Jwt::sign($op->claims($started), $op->key, ['kid' => $kid]));

            $this->rejects($op, 'malformed', fn () => $op->complete($started));
        }
    }

    /** @return iterable<string,array{string}> */
    public static function malformedTokens(): iterable
    {
        yield 'one part' => ['abc'];
        yield 'two parts' => ['abc.def'];
        yield 'four parts' => ['a.b.c.d'];
        yield 'not base64url' => ['a+b.c/d.e=='];
        yield 'header not JSON' => [TestKey::b64('not json') . '.' . TestKey::b64('{}') . '.' . TestKey::b64('x')];
        yield 'header a list' => [TestKey::b64('[]') . '.' . TestKey::b64('{}') . '.' . TestKey::b64('x')];
        yield 'payload a number' => [TestKey::b64('{"alg":"RS256"}') . '.' . TestKey::b64('1') . '.' . TestKey::b64('x')];
        yield 'payload a list' => [TestKey::b64('{"alg":"RS256"}') . '.' . TestKey::b64('[1]') . '.' . TestKey::b64('x')];
        yield 'length of 1 mod 4' => [TestKey::b64('{"alg":"RS256"}') . '.A.' . TestKey::b64('x')];
        yield 'oversized' => [str_repeat('a', 131073)];
    }

    #[DataProvider('malformedTokens')]
    public function testAMalformedTokenIsRefused(string $token): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started, $token);

        $this->rejects($op, 'malformed', fn () => $op->complete($started));
    }

    /** @return iterable<string,array{array<string,mixed>,string}> header members, reason */
    public static function badHeaders(): iterable
    {
        yield 'alg not allowed' => [['alg' => 'RS384'], 'alg'];
        yield 'alg unknown' => [['alg' => 'XS256'], 'alg'];
        yield 'alg empty' => [['alg' => ''], 'alg'];
        yield 'alg a number' => [['alg' => 256], 'alg'];
        yield 'alg a list' => [['alg' => ['RS256']], 'alg'];
        yield 'alg without the right case' => [['alg' => 'rs256'], 'alg'];
        yield 'alg HS256' => [['alg' => 'HS256'], 'alg'];
        yield 'alg HS512' => [['alg' => 'hs512'], 'alg'];
        yield 'alg ES256 but no elliptic key' => [['alg' => 'ES256'], 'kid'];
        yield 'typ of an access token' => [['typ' => 'at+jwt'], 'typ'];
        yield 'typ of a logout token' => [['typ' => 'logout+jwt'], 'typ'];
        yield 'typ a number' => [['typ' => 1], 'typ'];
        yield 'typ empty' => [['typ' => ''], 'typ'];
    }

    /** @param array<string,mixed> $header */
    #[DataProvider('badHeaders')]
    public function testAHeaderThatBreaksThePolicyIsRefused(array $header, string $reason): void
    {
        $op      = new FakeOp([], ['allowedAlgorithms' => ['RS256', 'ES256']]);
        $started = $op->start();
        $input   = Jwt::encode($header + ['alg' => 'RS256', 'kid' => $op->key->kid, 'typ' => 'JWT']) . '.' . Jwt::encode($op->claims($started));
        $op->serveToken($started, $input . '.' . TestKey::b64($op->key->sign($input)));

        $this->rejects($op, $reason, fn () => $op->complete($started));
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function acceptedHeaders(): iterable
    {
        yield 'typ JWT' => [['typ' => 'JWT']];
        yield 'typ in lower case' => [['typ' => 'jwt']];
        yield 'typ with the media type prefix' => [['typ' => 'application/jwt']];
        yield 'no typ' => [['typ' => null]];
        yield 'unknown members' => [['cty' => 'JWT', 'x-custom' => 'a']];
    }

    /** @param array<string,mixed> $header */
    #[DataProvider('acceptedHeaders')]
    public function testHeadersThatAreFineAreAccepted(array $header): void
    {
        $op = new FakeOp();

        $this->assertSame('user-1', $op->login([], $header)->identity->subject);
    }

    public function testEllipticCurveKeysAreUsableWhenTheProviderAllowsThem(): void
    {
        foreach ([['ES256', TestKey::ec('ec-1', 'P-256')], ['ES384', TestKey::ec('ec-2', 'P-384')]] as [$algorithm, $key]) {
            $op       = new FakeOp([], ['allowedAlgorithms' => ['ES256', 'ES384']]);
            $op->keys = [$key->jwk()];

            $this->assertSame('user-1', $op->login([], [], $key)->identity->subject, $algorithm);
        }
    }

    public function testTheOtherRsaAlgorithmsAreUsableWhenAllowed(): void
    {
        foreach (['RS256', 'RS384', 'RS512'] as $algorithm) {
            $op = new FakeOp([], ['allowedAlgorithms' => [$algorithm]]);
            $started = $op->start();
            $op->serveToken($started, Jwt::sign($op->claims($started), $op->key, [], $algorithm));

            $this->assertSame('user-1', $op->complete($started)->identity->subject, $algorithm);
        }
    }

    // --- keys --------------------------------------------------------------------------------

    public function testAnUnknownKidDoesNotReloadAJwksThatWasJustDownloaded(): void
    {
        $op      = new FakeOp();
        $started = $op->start();
        $op->serveToken($started, Jwt::sign($op->claims($started), TestKey::rsa('unknown')));

        $e = $this->assertReason(UnknownKeyIdException::class, 'kid', fn () => $op->complete($started));

        $this->assertInstanceOf(InvalidTokenException::class, $e);
        $this->assertSame(1, $op->http->count(FakeOp::JWKS));
    }

    public function testAnUnknownKidReloadsTheCachedJwksOnceAndAcceptsARotatedKey(): void
    {
        $op = new FakeOp();
        $op->login(); // JWKS downloaded and cached
        $rotated   = TestKey::rsa('rotated');
        $op->keys = [$rotated->jwk()];

        $result = $op->login([], [], $rotated);

        $this->assertSame('user-1', $result->identity->subject);
        $this->assertSame(2, $op->http->count(FakeOp::JWKS));
        $this->assertStringContainsString('JWKS reloaded', $op->logger->text());
    }

    public function testAnUnknownKidIsReloadedAtMostOncePerAttemptAndEveryMinute(): void
    {
        $op = new FakeOp();
        $op->login();
        $unknown = TestKey::rsa('unknown');

        $this->rejects($op, 'kid', fn () => $op->login([], [], $unknown));
        $this->assertSame(2, $op->http->count(FakeOp::JWKS), 'One reload, then the failure');

        $this->rejects($op, 'kid', fn () => $op->login([], [], $unknown));
        $this->assertSame(2, $op->http->count(FakeOp::JWKS), 'No second reload within 60 seconds');

        $op->clock->time += 59;
        $this->rejects($op, 'kid', fn () => $op->login(['iat' => $op->clock->time, 'exp' => $op->clock->time + 300], [], $unknown));
        $this->assertSame(2, $op->http->count(FakeOp::JWKS));

        $op->clock->time += 2; // 61 seconds after the reload
        $this->rejects($op, 'kid', fn () => $op->login(['iat' => $op->clock->time, 'exp' => $op->clock->time + 300], [], $unknown));
        $this->assertSame(3, $op->http->count(FakeOp::JWKS), 'A new reload after a minute');
    }

    public function testTheJwksIsCachedForAnHour(): void
    {
        $op = new FakeOp();
        $op->login();
        $op->login();
        $this->assertSame(1, $op->http->count(FakeOp::JWKS));

        $op->clock->time += 3600;
        $op->login(['iat' => $op->clock->time, 'exp' => $op->clock->time + 300]);
        $this->assertSame(2, $op->http->count(FakeOp::JWKS));
    }

    public function testAKeyOfFewerThan2048BitsIsNeverUsed(): void
    {
        $weak     = TestKey::rsa('weak', 1024);
        $op       = new FakeOp();
        $op->keys = [$weak->jwk()];

        $this->rejects($op, 'kid', fn () => $op->login([], [], $weak));
        $this->assertStringContainsString('wrong type or size', $op->logger->text());

        $op       = new FakeOp();
        $op->keys = [$weak->jwk(), $op->key->jwk()];
        $this->assertSame('user-1', $op->login()->identity->subject, 'The good key still works next to the weak one');
    }

    /** @return iterable<string,array{\Closure(TestKey):array<string,mixed>}> */
    public static function unusableJwks(): iterable
    {
        yield 'for encryption' => [static fn (TestKey $key): array => $key->jwk(['use' => 'enc'])];
        yield 'without the verify operation' => [static fn (TestKey $key): array => $key->jwk(['key_ops' => ['sign']])];
        yield 'for another algorithm' => [static fn (TestKey $key): array => $key->jwk(['alg' => 'RS384'])];
        yield 'of another type' => [static fn (TestKey $key): array => ['kty' => 'oct', 'k' => 'c2VjcmV0', 'kid' => $key->kid]];
        yield 'with a broken modulus' => [static fn (TestKey $key): array => ['n' => '!!', 'e' => 'AQAB'] + $key->jwk()];
        yield 'without modulus' => [static function (TestKey $key): array {
            $jwk = $key->jwk();
            unset($jwk['n']);

            return $jwk;
        }];
    }

    /** @param \Closure(TestKey):array<string,mixed> $jwk */
    #[DataProvider('unusableJwks')]
    public function testAJwksEntryThatCannotVerifyTheTokenIsIgnored(\Closure $jwk): void
    {
        $op       = new FakeOp();
        $op->keys = [$jwk($op->key), 'junk', 12, null];

        $this->rejects($op, 'kid', fn () => $op->login());
    }

    public function testTwoKeysThatMatchTheTokenAreAmbiguous(): void
    {
        $op = new FakeOp();
        $op->login();
        $op->keys = [$op->key->jwk(), $op->key->jwk()];
        $op->cache->clear();

        $this->rejects($op, 'kid', fn () => $op->login());
        $this->assertSame(2, $op->http->count(FakeOp::JWKS), 'The JWKS just downloaded is not reloaded');
    }

    public function testATokenWithoutKidUsesTheOnlyCompatibleKey(): void
    {
        $op = new FakeOp();
        $this->assertSame('user-1', $op->login([], ['kid' => null])->identity->subject);

        $op = new FakeOp();
        $op->keys = [$op->key->jwk(), TestKey::ec()->jwk(), $op->key->jwk(['use' => 'enc'])];
        $this->assertSame('user-1', $op->login([], ['kid' => null])->identity->subject, 'Keys of other types or uses do not count');
    }

    public function testATokenWithoutKidIsRefusedWhenSeveralKeysFit(): void
    {
        $op = new FakeOp();
        $op->keys = [$op->key->jwk(), TestKey::rsa('second')->jwk()];

        $this->rejects($op, 'kid', fn () => $op->login([], ['kid' => null]));
    }

    public function testAKeyOfAnotherCurveIsNotUsedForTheAlgorithm(): void
    {
        $p384     = TestKey::ec('ec-1', 'P-384');
        $op       = new FakeOp([], ['allowedAlgorithms' => ['ES256']]);
        $op->keys = [$p384->jwk(['kid' => 'ec-1'])];
        $started  = $op->start();
        // ES256 token whose kid designates a P-384 key.
        $op->serveToken($started, Jwt::sign($op->claims($started), TestKey::ec('ec-x', 'P-256'), ['kid' => 'ec-1']));

        $this->rejects($op, 'kid', fn () => $op->complete($started));
    }

    // --- max_age and re-authentication -------------------------------------------------------

    /** @return iterable<string,array{mixed,?string}> */
    public static function authTimes(): iterable
    {
        yield 'now' => [self::NOW, null];
        yield 'just inside the skew' => [self::NOW - 60, null];
        yield 'too old' => [self::NOW - 61, 'auth_time'];
        yield 'in the future' => [self::NOW + 61, 'auth_time'];
        yield 'missing' => [null, 'auth_time'];
        yield 'a string' => [(string) self::NOW, 'auth_time'];
    }

    #[DataProvider('authTimes')]
    public function testAuthTimeIsRequiredAndFreshWhenMaxAgeWasRequested(mixed $authTime, ?string $reason): void
    {
        $op      = new FakeOp();
        $options = new AuthorizationOptions(FlowPurpose::ReAuth, '', 'login', 0, 42, 'user-1');
        $call    = fn () => $op->login(['auth_time' => $authTime], [], null, $options);

        if ($reason === null) {
            $this->assertSame($authTime, $call()->identity->authTime);
        } else {
            $this->rejects($op, $reason, $call);
        }
    }

    public function testAuthTimeIsNotRequiredWithoutMaxAge(): void
    {
        $op = new FakeOp();

        $this->assertNull($op->login()->identity->authTime);
    }

    public function testAMaxAgeAllowsAnOlderAuthentication(): void
    {
        $op      = new FakeOp();
        $options = new AuthorizationOptions(maxAge: 3600);

        $this->assertSame(self::NOW - 3000, $op->login(['auth_time' => self::NOW - 3000], [], null, $options)->identity->authTime);
        $this->rejects($op, 'auth_time', fn () => $op->login(['auth_time' => self::NOW - 3661], [], null, $options));
    }

    public function testReAuthenticationRefusesAnotherSubject(): void
    {
        $op      = new FakeOp(['userinfo_endpoint' => null]);
        $options = new AuthorizationOptions(FlowPurpose::ReAuth, '', 'login', 0, 42, 'user-1');

        $this->rejects($op, 'subject_changed', fn () => $op->login(['sub' => 'user-2', 'auth_time' => self::NOW], [], null, $options));
        $this->assertSame('user-1', $op->login(['auth_time' => self::NOW], [], null, $options)->identity->subject);
    }

    public function testALoginFlowDoesNotCompareTheSubjectWithAnExpectation(): void
    {
        $op      = new FakeOp(['userinfo_endpoint' => null]);
        $options = new AuthorizationOptions(FlowPurpose::Login, '', null, null, null, 'user-1');

        $this->assertSame('user-2', $op->login(['sub' => 'user-2'], [], null, $options)->identity->subject);
    }
}
