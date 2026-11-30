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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Oidc;

use Firebase\JWT\JWT as FirebaseJwt;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownKeyIdException;
use GlpiPlugin\Oidcsso\Oidc\Jose\FirebaseJwtVerifier;
use GlpiPlugin\Oidcsso\Oidc\Jose\JwtVerifier;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\CollectingLogger;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\ExpectsReasons;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\Jwt;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\TestKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** FirebaseJwtVerifier on its own: algorithms, keys, time window with an explicit clock. */
final class FirebaseJwtVerifierTest extends TestCase
{
    use ExpectsReasons;

    private const NOW = 1_800_000_000;

    private FirebaseJwtVerifier $verifier;

    private CollectingLogger $logger;

    private TestKey $key;

    protected function setUp(): void
    {
        $this->logger   = new CollectingLogger();
        $this->verifier = new FirebaseJwtVerifier($this->logger);
        $this->key      = TestKey::rsa();
    }

    /** @return array{keys:list<array<string,mixed>>} */
    private function jwks(TestKey ...$keys): array
    {
        return ['keys' => array_map(static fn (TestKey $key): array => $key->jwk(), $keys ?: [TestKey::rsa()])];
    }

    /**
     * @param array<string,mixed> $claims
     * @return array<string,mixed>
     */
    private function payload(array $claims = []): array
    {
        return array_filter($claims + ['iss' => 'https://op.example.org', 'sub' => 'u', 'iat' => self::NOW, 'exp' => self::NOW + 300], static fn (mixed $value): bool => $value !== null);
    }

    /** @param list<string> $algorithms */
    private function verify(string $jwt, ?array $jwks = null, array $algorithms = ['RS256'], int $skew = 60, int $now = self::NOW, ?string $typ = null): array
    {
        return $this->verifier->verify($jwt, $jwks ?? $this->jwks(), $algorithms, $skew, $now, $typ);
    }

    private function rejects(string $reason, \Closure $call): void
    {
        $this->assertReason(InvalidTokenException::class, $reason, $call);
    }

    public function testItIsAJwtVerifier(): void
    {
        $this->assertInstanceOf(JwtVerifier::class, $this->verifier);
    }

    public function testOnlyAsymmetricAlgorithmsAreOffered(): void
    {
        $algorithms = $this->verifier->supportedAlgorithms();

        foreach (['RS256', 'RS384', 'RS512', 'ES256', 'ES384'] as $algorithm) {
            $this->assertContains($algorithm, $algorithms);
        }
        foreach ($algorithms as $algorithm) {
            $this->assertMatchesRegularExpression('/^(RS|PS|ES)\d+$/D', $algorithm);
        }
        $this->assertNotContains('none', $algorithms);
        $this->assertSame([], preg_grep('/^HS/i', $algorithms));
    }

    public function testTheTokenIsCheckedAgainstTheClockOfTheCallerNotTheWallClock(): void
    {
        // Issued in 2001, expired long ago for the wall clock: valid at the time the caller gives.
        $jwt = Jwt::sign(['iat' => 1_000_000_000, 'exp' => 1_000_000_300, 'sub' => 'u'], $this->key);

        $this->assertSame('u', $this->verify($jwt, null, ['RS256'], 60, 1_000_000_100)['sub']);
        $this->rejects('exp', fn () => $this->verify($jwt, null, ['RS256'], 60, time()));
        $this->rejects('exp', fn () => $this->verify($jwt, null, ['RS256'], 60, 1_000_000_360));
        // And a token issued "after" the wall clock is valid at its own time.
        $future = Jwt::sign(['iat' => self::NOW, 'exp' => self::NOW + 300, 'sub' => 'u'], $this->key);
        $this->assertSame('u', $this->verify($future)['sub']);
        $this->rejects('iat', fn () => $this->verify($future, null, ['RS256'], 60, self::NOW - 61));
    }

    /** @return iterable<string,array{int,int,?string}> clock skew, now - exp, expected reason */
    public static function expiryBoundaries(): iterable
    {
        yield 'skew 0, at exp' => [0, 0, 'exp'];
        yield 'skew 0, before exp' => [0, -1, null];
        yield 'skew 60, 59 s after exp' => [60, 59, null];
        yield 'skew 60, 60 s after exp' => [60, 60, 'exp'];
        yield 'skew 300, 299 s after exp' => [300, 299, null];
        yield 'skew 300, 300 s after exp' => [300, 300, 'exp'];
        yield 'skew above the bound, 299 s after exp' => [100000, 299, null];
        yield 'skew above the bound, 300 s after exp' => [100000, 300, 'exp'];
        yield 'negative skew counts as 0' => [-50, 0, 'exp'];
    }

    #[DataProvider('expiryBoundaries')]
    public function testTheExpiryUsesTheClockSkewWithinItsBounds(int $skew, int $after, ?string $reason): void
    {
        $jwt  = Jwt::sign(['iat' => self::NOW - 1000, 'exp' => self::NOW, 'sub' => 'u'], $this->key);
        $call = fn () => $this->verify($jwt, null, ['RS256'], $skew, self::NOW + $after);

        if ($reason === null) {
            $this->assertSame('u', $call()['sub']);
        } else {
            $this->rejects($reason, $call);
        }
    }

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function badTimeClaims(): iterable
    {
        yield 'no exp' => [['exp' => null], 'exp'];
        yield 'exp as string' => [['exp' => '1800000300'], 'exp'];
        yield 'exp as boolean' => [['exp' => true], 'exp'];
        yield 'exp as list' => [['exp' => [1800000300]], 'exp'];
        yield 'exp negative' => [['exp' => -5], 'exp'];
        yield 'exp beyond the year 9999' => [['exp' => 253402300800], 'exp'];
        yield 'exp too large for an integer' => [['exp' => 1e30], 'exp'];
        yield 'nbf as string' => [['nbf' => 'x'], 'nbf'];
        yield 'nbf negative' => [['nbf' => -1], 'nbf'];
        yield 'nbf in the future' => [['nbf' => self::NOW + 61], 'nbf'];
        yield 'iat as string' => [['iat' => 'x'], 'iat'];
        yield 'iat in the future' => [['iat' => self::NOW + 61], 'iat'];
        yield 'iat in the future with a valid nbf' => [['iat' => self::NOW + 1000, 'nbf' => self::NOW - 10], 'iat'];
    }

    /** @param array<string,mixed> $claims */
    #[DataProvider('badTimeClaims')]
    public function testTimeClaimsOfTheWrongTypeOrOutsideTheWindowAreRefused(array $claims, string $reason): void
    {
        $jwt = Jwt::sign($this->payload($claims), $this->key);

        $this->rejects($reason, fn () => $this->verify($jwt));
    }

    public function testFractionalDatesAreAccepted(): void
    {
        $jwt = Jwt::sign($this->payload(['iat' => self::NOW + 0.5, 'exp' => self::NOW + 300.9, 'nbf' => self::NOW + 0.5]), $this->key);

        $this->assertSame('u', $this->verify($jwt)['sub']);
    }

    public function testTheStateOfTheLibraryIsRestoredWhateverTheOutcome(): void
    {
        $good    = Jwt::sign($this->payload(), $this->key);
        $expired = Jwt::sign($this->payload(['exp' => self::NOW - 1000]), $this->key);
        $forged  = Jwt::tamperSignature($good);
        $early   = Jwt::sign($this->payload(['nbf' => self::NOW + 1000]), $this->key);
        $lateIat = Jwt::sign($this->payload(['iat' => self::NOW + 1000]), $this->key);
        $none    = Jwt::raw(['alg' => 'none'], $this->payload());
        $unknown = Jwt::sign($this->payload(), TestKey::rsa('unknown'));

        foreach ([$good, $expired, $forged, $early, $lateIat, $none, $unknown, 'garbage', ''] as $jwt) {
            FirebaseJwt::$timestamp = 12345;
            FirebaseJwt::$leeway    = 7;
            try {
                $this->verify($jwt, null, ['RS256'], 100, self::NOW);
            } catch (InvalidTokenException) {
            }
            $this->assertSame(12345, FirebaseJwt::$timestamp, 'FirebaseJwt::$timestamp after: ' . substr($jwt, 0, 20));
            $this->assertSame(7, FirebaseJwt::$leeway, 'FirebaseJwt::$leeway after: ' . substr($jwt, 0, 20));
        }
        FirebaseJwt::$timestamp = null;
        FirebaseJwt::$leeway    = 0;
        $this->verify($good, null, ['RS256'], 100, self::NOW);
        $this->assertNull(FirebaseJwt::$timestamp);
        $this->assertSame(0, FirebaseJwt::$leeway);
    }

    public function testEllipticCurveAndLargerRsaAlgorithmsVerify(): void
    {
        $cases = [
            [TestKey::ec('ec-256', 'P-256'), 'ES256'],
            [TestKey::ec('ec-384', 'P-384'), 'ES384'],
            [TestKey::rsa(), 'RS384'],
            [TestKey::rsa(), 'RS512'],
        ];
        foreach ($cases as [$key, $algorithm]) {
            $jwt = Jwt::sign($this->payload(), $key, [], $algorithm);

            $this->assertSame('u', $this->verify($jwt, $this->jwks($key), [$algorithm])['sub'], $algorithm);
            // The same token with another signature algorithm announced is refused.
            $this->rejects('alg', fn () => $this->verify($jwt, $this->jwks($key), array_values(array_diff(['RS256', 'ES256'], [$algorithm]))));
        }
    }

    /** @return iterable<string,array{string,array<string,mixed>}> */
    public static function headersWithoutPermission(): iterable
    {
        yield 'no alg' => ['alg', ['alg' => null]];
        yield 'alg none' => ['alg', ['alg' => 'none']];
        yield 'alg HS256' => ['alg', ['alg' => 'HS256']];
        yield 'alg not announced' => ['alg', ['alg' => 'RS512']];
        yield 'alg a number' => ['alg', ['alg' => 1]];
    }

    /** @param array<string,mixed> $header */
    #[DataProvider('headersWithoutPermission')]
    public function testTheAlgorithmOfTheHeaderMustBeAllowed(string $reason, array $header): void
    {
        $key   = $this->key;
        $input = Jwt::encode($header + ['alg' => 'RS256', 'kid' => $key->kid]) . '.' . Jwt::encode($this->payload());
        if ($header['alg'] === null) {
            $input = Jwt::encode(['kid' => $key->kid]) . '.' . Jwt::encode($this->payload());
        }
        $jwt = $input . '.' . TestKey::b64($key->sign($input));

        $this->rejects($reason, fn () => $this->verify($jwt));
    }

    public function testASymmetricAlgorithmIsRefusedEvenWhenTheCallerAllowsIt(): void
    {
        $jwt = Jwt::hmac($this->payload(), $this->key->publicPem(), ['kid' => $this->key->kid]);

        $this->rejects('alg', fn () => $this->verify($jwt, null, ['HS256', 'RS256']));
        $this->rejects('alg', fn () => $this->verify($jwt, null, ['HS256']));
    }

    public function testTheTypeIsCheckedWhenAnExpectationIsGiven(): void
    {
        $with = fn (?string $typ) => Jwt::sign($this->payload(), $this->key, ['typ' => $typ]);

        $this->assertSame('u', $this->verify($with('JWT'), null, ['RS256'], 60, self::NOW, 'JWT')['sub']);
        $this->assertSame('u', $this->verify($with(null), null, ['RS256'], 60, self::NOW, 'JWT')['sub']);
        $this->assertSame('u', $this->verify($with('logout+jwt'), null, ['RS256'], 60, self::NOW, 'logout+jwt')['sub']);
        $this->assertSame('u', $this->verify($with('JWT'), null, ['RS256'], 60, self::NOW, 'logout+jwt')['sub']);
        $this->rejects('typ', fn () => $this->verify($with('at+jwt'), null, ['RS256'], 60, self::NOW, 'JWT'));
        $this->rejects('typ', fn () => $this->verify($with('logout+jwt'), null, ['RS256'], 60, self::NOW, 'JWT'));
        $this->assertSame('u', $this->verify($with('at+jwt'))['sub'], 'No expectation: the type is not checked');
    }

    public function testAnUnknownKidIsAnUnknownKeyException(): void
    {
        $jwt = Jwt::sign($this->payload(), $this->key, ['kid' => 'other']);

        $this->assertReason(UnknownKeyIdException::class, 'kid', fn () => $this->verify($jwt));
    }

    public function testAKidIsComparedExactly(): void
    {
        foreach (['RSA-1', 'rsa-1 ', 'rsa-'] as $kid) {
            $jwt = Jwt::sign($this->payload(), $this->key, ['kid' => $kid]);

            $this->assertReason(UnknownKeyIdException::class, 'kid', fn () => $this->verify($jwt));
        }
    }

    public function testAJwksWithoutKeysKnowsNothing(): void
    {
        $jwt = Jwt::sign($this->payload(), $this->key);

        foreach ([[], ['keys' => []], ['keys' => 'x'], ['keys' => [null, 3, 'a']]] as $jwks) {
            $this->assertReason(UnknownKeyIdException::class, 'kid', fn () => $this->verify($jwt, $jwks));
        }
    }

    public function testASignatureThatDoesNotMatchTheSelectedKeyIsInvalid(): void
    {
        $jwt = Jwt::sign($this->payload(), TestKey::rsa('attacker'), ['kid' => $this->key->kid]);

        $this->rejects('signature', fn () => $this->verify($jwt));
    }

    public function testAnEmptySignatureIsInvalidNotMalformed(): void
    {
        $jwt = Jwt::raw(['alg' => 'RS256', 'kid' => $this->key->kid], $this->payload());

        $this->rejects('signature', fn () => $this->verify($jwt));
    }

    public function testTheLogsNeverContainTheToken(): void
    {
        $unknown = Jwt::sign($this->payload(['sub' => 'subject-canary']), TestKey::rsa('weak', 1024), ['kid' => 'weak']);
        $jwks    = ['keys' => [TestKey::rsa('weak', 1024)->jwk(), ['kty' => 'RSA', 'kid' => "bad\nkid\x00", 'n' => '!', 'e' => 'AQAB']]];
        try {
            $this->verify($unknown, $jwks);
        } catch (InvalidTokenException) {
        }
        try {
            $this->verify(Jwt::tamperSignature(Jwt::sign($this->payload(['sub' => 'subject-canary']), $this->key)));
        } catch (InvalidTokenException) {
        }

        $this->assertStringContainsString('wrong type or size', $this->logger->text());
        $this->assertStringNotContainsString('subject-canary', $this->logger->text());
        $this->assertStringNotContainsString(explode('.', $unknown)[2], $this->logger->text());
        $this->assertStringNotContainsString("\n", implode('', $this->logger->lines), 'A key id cannot forge a log line');
    }
}
