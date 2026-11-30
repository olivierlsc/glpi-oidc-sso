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

use GlpiPlugin\Oidcsso\Oidc\Exception\AuthorizationResponseException;
use GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidLogoutTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidStateException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\IssuerMismatchException;
use GlpiPlugin\Oidcsso\Oidc\Exception\OidcException;
use GlpiPlugin\Oidcsso\Oidc\Exception\ProviderErrorException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TokenEndpointException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownKeyIdException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UserinfoException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Stable reason codes of the protocol exceptions (architecture 4.5). */
final class ExceptionReasonTest extends TestCase
{
    /**
     * Closed list of architecture 4.5: class => constant name => code.
     *
     * @return array<class-string<OidcException>,array<string,string>>
     */
    private static function table(): array
    {
        return [
            ConfigurationException::class => [
                'ISSUER_MISMATCH_DISCOVERY'  => 'issuer_mismatch_discovery',
                'INSECURE_URL'               => 'insecure_url',
                'PKCE_S256_UNSUPPORTED'      => 'pkce_s256_unsupported',
                'NO_CLIENT_AUTH_METHOD'      => 'no_client_auth_method',
                'DISCOVERY_HTTP_ERROR'       => 'discovery_http_error',
                'DISCOVERY_INVALID_JSON'     => 'discovery_invalid_json',
                'DISCOVERY_INVALID_METADATA' => 'discovery_invalid_metadata',
                'JWKS_HTTP_ERROR'            => 'jwks_http_error',
                'JWKS_INVALID'               => 'jwks_invalid',
                'ALG_UNSUPPORTED'            => 'alg_unsupported',
                'JOSE_UNAVAILABLE'           => 'jose_unavailable',
            ],
            TransportException::class => [
                'TIMEOUT'        => 'timeout',
                'TLS'            => 'tls',
                'CONNECT_FAILED' => 'connect_failed',
                'TOO_LARGE'      => 'too_large',
                'HTTP_REDIRECT'  => 'http_redirect',
            ],
            UnknownProviderException::class => [
                'UNKNOWN_PROVIDER' => 'unknown_provider',
            ],
            InvalidStateException::class => [
                'STATE_MISSING' => 'state_missing',
                'STATE_UNKNOWN' => 'state_unknown',
                'STATE_EXPIRED' => 'state_expired',
            ],
            IssuerMismatchException::class => [
                'ISS_MISMATCH' => 'iss_mismatch',
                'ISS_MISSING'  => 'iss_missing',
            ],
            ProviderErrorException::class => [
                'OP_ERROR'           => 'op_error',
                'UNRECOGNIZED_ERROR' => 'unrecognized',
            ],
            AuthorizationResponseException::class => [
                'CODE_MISSING' => 'code_missing',
            ],
            TokenEndpointException::class => [
                'INVALID_JSON'       => 'token_invalid_json',
                'TOKEN_TYPE_INVALID' => 'token_type_invalid',
                'NO_ID_TOKEN'        => 'no_id_token',
                'NO_ACCESS_TOKEN'    => 'no_access_token',
            ],
            InvalidTokenException::class => [
                'MALFORMED'       => 'malformed',
                'ALG'             => 'alg',
                'SIGNATURE'       => 'signature',
                'KID'             => 'kid',
                'ISS'             => 'iss',
                'AUD'             => 'aud',
                'AZP'             => 'azp',
                'EXP'             => 'exp',
                'IAT'             => 'iat',
                'NBF'             => 'nbf',
                'NONCE'           => 'nonce',
                'SUB'             => 'sub',
                'AUTH_TIME'       => 'auth_time',
                'TYP'             => 'typ',
                'SUBJECT_CHANGED' => 'subject_changed',
            ],
            UserinfoException::class => [
                'USERINFO_HTTP_ERROR'   => 'userinfo_http_error',
                'USERINFO_INVALID'      => 'userinfo_invalid',
                'USERINFO_SUB_MISMATCH' => 'userinfo_sub_mismatch',
            ],
            InvalidLogoutTokenException::class => [
                'EVENTS'        => 'events',
                'NONCE_PRESENT' => 'nonce_present',
                'NO_SUB_OR_SID' => 'no_sub_or_sid',
                'JTI_MISSING'   => 'jti_missing',
                'REPLAY'        => 'replay',
            ],
        ];
    }

    /** @return iterable<string,array{class-string<OidcException>,array<string,string>}> */
    public static function documentedReasons(): iterable
    {
        foreach (self::table() as $class => $constants) {
            yield $class => [$class, $constants];
        }
    }

    /**
     * @param class-string<OidcException> $class
     * @param array<string,string>        $constants
     */
    #[DataProvider('documentedReasons')]
    public function testTheClassDeclaresExactlyTheDocumentedCodes(string $class, array $constants): void
    {
        $reflection = new \ReflectionClass($class);
        $declared   = [];
        foreach ($reflection->getReflectionConstants(\ReflectionClassConstant::IS_PUBLIC) as $constant) {
            // Constants inherited from OidcException (UNSPECIFIED) are covered separately.
            if ($constant->getDeclaringClass()->getName() === $class) {
                $declared[$constant->getName()] = $constant->getValue();
            }
        }

        $this->assertEquals($constants, $declared);
        $this->assertTrue($reflection->isSubclassOf(OidcException::class));
    }

    /** @return iterable<string,array{class-string<OidcException>,string,string}> */
    public static function reasonConstants(): iterable
    {
        foreach (self::table() as $class => $constants) {
            foreach ($constants as $name => $code) {
                yield "$class::$name" => [$class, $name, $code];
            }
        }
    }

    /** @param class-string<OidcException> $class */
    #[DataProvider('reasonConstants')]
    public function testEveryReasonConstantBuildsTheException(string $class, string $name, string $code): void
    {
        $value = constant("$class::$name");
        $this->assertSame($code, $value);
        $this->assertMatchesRegularExpression('/^[a-z0-9_]{1,64}$/D', $value);

        // Two classes do not take the reason as first constructor argument.
        if ($class === ProviderErrorException::class) {
            // UNRECOGNIZED_ERROR is a value of $error, OP_ERROR the only reason.
            $e = new ProviderErrorException($name === 'OP_ERROR' ? 'access_denied' : 'not conforming');
            $this->assertSame($value, $name === 'OP_ERROR' ? $e->reason() : $e->error);
            return;
        }
        $e = $class === UnknownProviderException::class ? new UnknownProviderException() : new $class($value);

        $this->assertSame($value, $e->reason());
        $this->assertSame('OpenID Connect failure: ' . $value, $e->getMessage());
    }

    public function testEveryExceptionClassIsCovered(): void
    {
        $directory = dirname((string) (new \ReflectionClass(OidcException::class))->getFileName());
        $found     = array_map(static fn (string $file): string => basename($file, '.php'), glob($directory . '/*.php'));
        $covered   = array_map(
            static fn (string $class): string => (new \ReflectionClass($class))->getShortName(),
            // The base class and the single-reason subclass have their own tests.
            [...array_keys(self::table()), OidcException::class, UnknownKeyIdException::class],
        );

        $this->assertEqualsCanonicalizing($covered, $found);
    }

    public function testTheBaseClassIsAnAbstractRuntimeException(): void
    {
        $reflection = new \ReflectionClass(OidcException::class);

        $this->assertTrue($reflection->isAbstract());
        $this->assertTrue($reflection->isSubclassOf(\RuntimeException::class));
        $this->assertTrue($reflection->getMethod('reason')->isFinal());
    }

    /** @return iterable<string,array{string}> */
    public static function validReasons(): iterable
    {
        yield 'one character' => ['a'];
        yield 'digits and underscore' => ['token_http_401'];
        yield '64 characters' => [str_repeat('a', 64)];
    }

    #[DataProvider('validReasons')]
    public function testAValidReasonIsKept(string $reason): void
    {
        $this->assertSame($reason, (new TransportException($reason))->reason());
    }

    /** @return iterable<string,array{string}> */
    public static function invalidReasons(): iterable
    {
        yield 'empty' => [''];
        yield '65 characters' => [str_repeat('a', 65)];
        yield 'upper case' => ['Timeout'];
        yield 'space' => ['time out'];
        yield 'dash' => ['time-out'];
        yield 'dot' => ['time.out'];
        yield 'trailing newline' => ["timeout\n"];
        yield 'log injection' => ["timeout\nforged line"];
        yield 'null byte' => ["timeout\0"];
        yield 'non ASCII' => ["d\u{00E9}lai"];
        yield 'markup' => ['<script>'];
    }

    #[DataProvider('invalidReasons')]
    public function testAnInvalidReasonBecomesUnspecified(string $reason): void
    {
        $e = new TransportException($reason);

        $this->assertSame('unspecified', $e->reason());
        $this->assertSame(OidcException::UNSPECIFIED, $e->reason());
        // The default message is built from the sanitised reason, not from the input.
        $this->assertSame('OpenID Connect failure: unspecified', $e->getMessage());
    }

    public function testTheMessageAndThePreviousExceptionAreKept(): void
    {
        $previous = new \LogicException('cause');
        $e        = new TransportException(TransportException::TLS, 'for the log', $previous);

        $this->assertSame('tls', $e->reason());
        $this->assertSame('for the log', $e->getMessage());
        $this->assertSame($previous, $e->getPrevious());
        $this->assertSame(0, $e->getCode());
    }

    /** @return iterable<string,array{int,string}> */
    public static function httpStatuses(): iterable
    {
        yield 'unauthorized' => [401, 'token_http_401'];
        yield 'lower bound' => [100, 'token_http_100'];
        yield 'upper bound' => [599, 'token_http_599'];
        yield 'below range' => [99, 'token_http_invalid'];
        yield 'above range' => [600, 'token_http_invalid'];
        yield 'zero' => [0, 'token_http_invalid'];
        yield 'negative' => [-401, 'token_http_invalid'];
        yield 'huge' => [PHP_INT_MAX, 'token_http_invalid'];
    }

    #[DataProvider('httpStatuses')]
    public function testTheTokenEndpointReasonCarriesTheHttpStatus(int $status, string $reason): void
    {
        $e = TokenEndpointException::forHttpStatus($status);

        $this->assertSame($reason, $e->reason());
        $this->assertSame('OpenID Connect failure: ' . $reason, $e->getMessage());
    }

    public function testTheTokenEndpointFactoryKeepsTheMessage(): void
    {
        $this->assertSame('refused', TokenEndpointException::forHttpStatus(401, 'refused')->getMessage());
    }

    public function testAnUnknownKeyIdIsAnInvalidTokenWithReasonKid(): void
    {
        $previous = new \LogicException('cause');
        $e        = new UnknownKeyIdException('no matching key', $previous);

        $this->assertInstanceOf(InvalidTokenException::class, $e);
        $this->assertSame('kid', $e->reason());
        $this->assertSame('no matching key', $e->getMessage());
        $this->assertSame($previous, $e->getPrevious());
        $this->assertSame('kid', (new UnknownKeyIdException())->reason());
        $this->assertTrue((new \ReflectionClass(UnknownKeyIdException::class))->isFinal());
    }

    public function testAnUnknownProviderAlwaysHasTheSameReason(): void
    {
        $this->assertSame('unknown_provider', (new UnknownProviderException())->reason());
        $this->assertSame('unknown_provider', (new UnknownProviderException('id 9'))->reason());
    }

    /** @return iterable<string,array{string}> */
    public static function conformingProviderErrors(): iterable
    {
        yield 'OAuth code' => ['access_denied'];
        yield 'all allowed classes' => ['Aa0_.-'];
        yield '64 characters' => [str_repeat('E', 64)];
    }

    #[DataProvider('conformingProviderErrors')]
    public function testAConformingProviderErrorIsKept(string $error): void
    {
        $e = new ProviderErrorException($error);

        $this->assertSame($error, $e->error);
        $this->assertSame('op_error', $e->reason());
        $this->assertSame('Provider returned error: ' . $error, $e->getMessage());
    }

    /** @return iterable<string,array{string}> */
    public static function nonConformingProviderErrors(): iterable
    {
        yield 'empty' => [''];
        yield '65 characters' => [str_repeat('E', 65)];
        yield 'space' => ['access denied'];
        yield 'trailing newline' => ["access_denied\n"];
        yield 'log injection' => ["access_denied\r\nforged line"];
        yield 'markup' => ['<img src=x onerror=alert(1)>'];
        yield 'URL' => ['https://evil.example.org/'];
        yield 'quote' => ['a"b'];
        yield 'non ASCII' => ["refus\u{00E9}"];
    }

    #[DataProvider('nonConformingProviderErrors')]
    public function testANonConformingProviderErrorBecomesUnrecognized(string $error): void
    {
        $e = new ProviderErrorException($error);

        $this->assertSame('unrecognized', $e->error);
        $this->assertSame('op_error', $e->reason());
        $this->assertSame('Provider returned error: unrecognized', $e->getMessage());
    }

    /** @return iterable<string,array{InvalidTokenException}> */
    public static function tokenFailures(): iterable
    {
        foreach ((new \ReflectionClass(InvalidTokenException::class))->getConstants() as $name => $reason) {
            if ($name !== 'UNSPECIFIED') {
                yield $reason => [new InvalidTokenException($reason, 'failure on ' . $reason)];
            }
        }
        yield 'unknown key id subclass' => [new UnknownKeyIdException('no matching key')];
    }

    #[DataProvider('tokenFailures')]
    public function testALogoutTokenFailureKeepsTheTokenReason(InvalidTokenException $failure): void
    {
        $e = InvalidLogoutTokenException::fromTokenFailure($failure);

        $this->assertSame($failure->reason(), $e->reason());
        $this->assertSame($failure->getMessage(), $e->getMessage());
        $this->assertSame($failure, $e->getPrevious());
        // A logout token rejection must not be caught as an ID token rejection.
        $this->assertNotInstanceOf(InvalidTokenException::class, $e);
    }
}
