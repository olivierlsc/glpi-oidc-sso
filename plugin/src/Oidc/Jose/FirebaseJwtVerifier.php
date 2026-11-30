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

namespace GlpiPlugin\Oidcsso\Oidc\Jose;

use Composer\InstalledVersions;
use Firebase\JWT\BeforeValidException;
use Firebase\JWT\ExpiredException;
use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\SignatureInvalidException;
use GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownKeyIdException;
use GlpiPlugin\Oidcsso\Oidc\Internal\Base64Url;
use GlpiPlugin\Oidcsso\Oidc\Internal\Json;
use Psr\Log\LoggerInterface;

/**
 * JwtVerifier on firebase/php-jwt as shipped by GLPI (ADR 001): ^6.10 || ^7.0.
 *
 * The library does the cryptography (key parsing, signature, time window). This class only adds
 * the policy the library lacks: strict parsing of the compact form, algorithm allowlist (never
 * "none" nor HS*), "typ", key selection by "kid" in the provider JWKS (header "jku", "x5u", "jwk"
 * and "x5c" are never read), key type and size checks, and an explicit time window check (the
 * library skips "iat" when "nbf" is present and does not require "exp").
 *
 * The constructor never throws and does no I/O; the library is checked lazily. The token is never
 * logged.
 */
final class FirebaseJwtVerifier implements JwtVerifier
{
    /** Asymmetric algorithms this class can use when the library offers them. */
    private const CANDIDATE_ALGORITHMS = ['RS256', 'RS384', 'RS512', 'PS256', 'ES256', 'ES384'];

    /** RFC 7518 §3.4: curve and size bound to each ECDSA algorithm. */
    private const EC_CURVES = [
        'ES256' => ['crv' => 'P-256', 'bits' => 256],
        'ES384' => ['crv' => 'P-384', 'bits' => 384],
    ];

    /** RFC 7518 §3.3 and §3.5: RSA keys of 2048 bits or more (also the php-jwt 7 minimum). */
    private const RSA_MIN_BITS = 2048;

    /** Bounded clock skew, in seconds (ProviderConfig::$clockSkew is 0..300). */
    private const MAX_CLOCK_SKEW = 300;

    /** Upper bound for the compact form; larger input is refused before any decoding. */
    private const MAX_TOKEN_LENGTH = 131072;

    /** Upper bound for NumericDate values (9999-12-31T23:59:59Z), keeps int conversions exact. */
    private const MAX_NUMERIC_DATE = 253402300799;

    /** Library versions accepted: ^6.10 || ^7.0. */
    private const PACKAGE = 'firebase/php-jwt';

    private ?bool $available = null;

    public function __construct(private readonly ?LoggerInterface $logger = null)
    {
    }

    public function supportedAlgorithms(): array
    {
        if (!$this->libraryAvailable()) {
            return [];
        }

        $algorithms = [];
        foreach (self::CANDIDATE_ALGORITHMS as $algorithm) {
            if ((JWT::$supported_algs[$algorithm][0] ?? null) !== 'openssl') {
                continue;
            }
            // php-jwt 7 verifies PS256 through phpseclib, which GLPI does not ship.
            if ($algorithm === 'PS256' && !class_exists('phpseclib3\\Crypt\\RSA')) {
                continue;
            }
            $algorithms[] = $algorithm;
        }

        return $algorithms;
    }

    public function verify(
        #[\SensitiveParameter] string $jwt,
        array $jwks,
        array $allowedAlgorithms,
        int $clockSkew,
        int $now,
        ?string $expectedTyp = null,
    ): array {
        if (!$this->libraryAvailable()) {
            throw new ConfigurationException(
                ConfigurationException::JOSE_UNAVAILABLE,
                'firebase/php-jwt is missing or outside ^6.10 || ^7.0.',
            );
        }
        $clockSkew = max(0, min(self::MAX_CLOCK_SKEW, $clockSkew));

        [$header, $payload] = $this->parse($jwt);
        $algorithm          = $this->checkAlgorithm($header, $allowedAlgorithms);
        $this->checkType($header, $expectedTyp);
        if (array_key_exists('crit', $header)) {
            // RFC 7515 §4.1.11: no extension is understood here.
            throw new InvalidTokenException(InvalidTokenException::MALFORMED, 'JWT header has a "crit" parameter.');
        }
        $this->checkTimeClaimTypes($payload);

        $key = $this->selectKey($header, $algorithm, $jwks);
        $this->decode($jwt, $key, $payload, $clockSkew, $now);
        $this->checkTimeWindow($payload, $clockSkew, $now);

        return $payload;
    }

    /**
     * @return array{0: array<array-key,mixed>, 1: array<array-key,mixed>} header and payload
     * @throws InvalidTokenException malformed
     */
    private function parse(#[\SensitiveParameter] string $jwt): array
    {
        if (strlen($jwt) > self::MAX_TOKEN_LENGTH) {
            throw new InvalidTokenException(InvalidTokenException::MALFORMED, 'JWT is too long.');
        }
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            throw new InvalidTokenException(InvalidTokenException::MALFORMED, 'JWT is not made of three parts.');
        }

        $header  = Base64Url::decode($parts[0]);
        $payload = Base64Url::decode($parts[1]);
        // An empty signature is let through here so that an unsecured token ("alg": "none")
        // is reported as "alg"; it can never pass the signature check.
        $signature = $parts[2] === '' ? '' : Base64Url::decode($parts[2]);
        if ($header === null || $payload === null || $signature === null) {
            throw new InvalidTokenException(InvalidTokenException::MALFORMED, 'JWT part is not base64url.');
        }

        $header  = Json::decodeObject($header);
        $payload = Json::decodeObject($payload);
        if ($header === null || $payload === null) {
            throw new InvalidTokenException(InvalidTokenException::MALFORMED, 'JWT header or payload is not a JSON object.');
        }

        return [$header, $payload];
    }

    /**
     * @param array<array-key,mixed> $header
     * @param array<mixed>           $allowedAlgorithms
     * @throws InvalidTokenException alg
     */
    private function checkAlgorithm(array $header, array $allowedAlgorithms): string
    {
        $algorithm = $header['alg'] ?? null;
        if (!is_string($algorithm) || $algorithm === '') {
            throw new InvalidTokenException(InvalidTokenException::ALG, 'JWT header has no "alg".');
        }
        if (strcasecmp($algorithm, 'none') === 0 || stripos($algorithm, 'HS') === 0) {
            throw new InvalidTokenException(InvalidTokenException::ALG, 'JWT "alg" is unsigned or symmetric.');
        }
        if (!in_array($algorithm, $allowedAlgorithms, true) || !in_array($algorithm, $this->supportedAlgorithms(), true)) {
            throw new InvalidTokenException(InvalidTokenException::ALG, 'JWT "alg" is not allowed for this provider.');
        }

        return $algorithm;
    }

    /**
     * RFC 7515 §4.1.9: compared case-insensitively, "application/" prefix optional. The generic
     * "JWT" (RFC 7519 §5.1) is accepted for every expected type: for logout tokens, explicit
     * typing is only RECOMMENDED (ADR 015, 5); confusion with an ID token is stopped by the
     * required "events" and the forbidden "nonce".
     *
     * @param array<array-key,mixed> $header
     * @throws InvalidTokenException typ
     */
    private function checkType(array $header, ?string $expectedTyp): void
    {
        if ($expectedTyp === null || !array_key_exists('typ', $header)) {
            return;
        }
        $typ = $header['typ'];
        $typ = is_string($typ) ? self::normalizeType($typ) : null;
        if ($typ !== self::normalizeType($expectedTyp) && $typ !== 'jwt') {
            throw new InvalidTokenException(InvalidTokenException::TYP, 'JWT "typ" is not the expected one.');
        }
    }

    private static function normalizeType(string $typ): string
    {
        $typ = strtolower($typ);

        return str_starts_with($typ, 'application/') ? substr($typ, 12) : $typ;
    }

    /**
     * "exp" required; "exp", "nbf" and "iat" are JSON numbers within a sane range when present.
     * The library itself would raise a generic error (7.x) or a TypeError (6.x) on other types.
     *
     * @param array<array-key,mixed> $payload
     * @throws InvalidTokenException exp, nbf or iat
     */
    private function checkTimeClaimTypes(array $payload): void
    {
        $reasons = [
            'exp' => InvalidTokenException::EXP,
            'nbf' => InvalidTokenException::NBF,
            'iat' => InvalidTokenException::IAT,
        ];
        foreach ($reasons as $claim => $reason) {
            if (!array_key_exists($claim, $payload)) {
                if ($claim === 'exp') {
                    throw new InvalidTokenException($reason, 'JWT has no "exp".');
                }
                continue;
            }
            if (self::numericDate($payload[$claim]) === null) {
                throw new InvalidTokenException($reason, sprintf('JWT "%s" is not a valid NumericDate.', $claim));
            }
        }
    }

    /**
     * @param array<array-key,mixed> $header
     * @param array<mixed>           $jwks
     * @throws UnknownKeyIdException|InvalidTokenException
     */
    private function selectKey(array $header, string $algorithm, array $jwks): Key
    {
        $hasKid = array_key_exists('kid', $header);
        $kid    = $hasKid ? $header['kid'] : null;
        if ($hasKid && (!is_string($kid) || $kid === '')) {
            throw new InvalidTokenException(InvalidTokenException::MALFORMED, 'JWT "kid" is not a non-empty string.');
        }

        $keys = $jwks['keys'] ?? null;
        if (!is_array($keys)) {
            $keys = [];
        }

        $usable = [];
        foreach ($keys as $jwk) {
            if (!is_array($jwk)) {
                continue;
            }
            if ($hasKid && ($jwk['kid'] ?? null) !== $kid) {
                continue;
            }
            if (!$this->isCompatible($jwk, $algorithm)) {
                continue;
            }
            $key = $this->buildKey($jwk, $algorithm);
            if ($key !== null) {
                $usable[] = $key;
            }
        }

        if (count($usable) === 1) {
            return $usable[0];
        }
        if (count($usable) > 1) {
            $this->logger?->warning(sprintf(
                'Several JWKS keys match the token header (alg %s, kid %s); none is chosen.',
                $algorithm,
                $hasKid ? self::printable((string) $kid) : 'absent',
            ));
        }

        throw new UnknownKeyIdException('No single usable JWKS key matches the token header.');
    }

    /**
     * Metadata filter, before any parsing: key type, "use", "key_ops", "alg" and curve. Keys for
     * another algorithm or for encryption are skipped silently: that is normal in a JWKS.
     *
     * @param array<array-key,mixed> $jwk
     */
    private function isCompatible(array $jwk, string $algorithm): bool
    {
        $kty = str_starts_with($algorithm, 'ES') ? 'EC' : 'RSA';
        if (($jwk['kty'] ?? null) !== $kty) {
            return false;
        }
        if (array_key_exists('use', $jwk) && $jwk['use'] !== 'sig') {
            return false;
        }
        if (array_key_exists('key_ops', $jwk) && (!is_array($jwk['key_ops']) || !in_array('verify', $jwk['key_ops'], true))) {
            return false;
        }
        if (array_key_exists('alg', $jwk) && $jwk['alg'] !== $algorithm) {
            return false;
        }
        if ($kty === 'EC' && ($jwk['crv'] ?? null) !== self::EC_CURVES[$algorithm]['crv']) {
            return false;
        }

        return true;
    }

    /**
     * Parses one key with the library and checks its type and size. An unusable key is logged and
     * ignored, so a token signed with it fails with "kid".
     *
     * @param array<array-key,mixed> $jwk
     */
    private function buildKey(array $jwk, string $algorithm): ?Key
    {
        $kid = is_string($jwk['kid'] ?? null) ? self::printable($jwk['kid']) : 'absent';

        try {
            $key = JWK::parseKey($jwk, $algorithm);
        } catch (\Throwable $e) {
            $this->logger?->warning(sprintf(
                'JWKS key ignored (kid %s): %s: %s',
                $kid,
                $e::class,
                self::printable($e->getMessage()),
            ));
            return null;
        }
        if ($key === null || $key->getAlgorithm() !== $algorithm) {
            $this->logger?->warning(sprintf('JWKS key ignored (kid %s): not supported by the library.', $kid));
            return null;
        }

        $public  = openssl_pkey_get_public($key->getKeyMaterial());
        $details = $public === false ? false : openssl_pkey_get_details($public);
        if ($details === false) {
            $this->logger?->warning(sprintf('JWKS key ignored (kid %s): OpenSSL cannot load it.', $kid));
            return null;
        }

        $bits = (int) ($details['bits'] ?? 0);
        if (str_starts_with($algorithm, 'ES')) {
            $usable = ($details['type'] ?? null) === OPENSSL_KEYTYPE_EC && $bits === self::EC_CURVES[$algorithm]['bits'];
        } else {
            $usable = ($details['type'] ?? null) === OPENSSL_KEYTYPE_RSA && $bits >= self::RSA_MIN_BITS;
        }
        if (!$usable) {
            $this->logger?->warning(sprintf(
                'JWKS key ignored (kid %s): wrong type or size (%d bits) for %s.',
                $kid,
                $bits,
                $algorithm,
            ));
            return null;
        }

        return $key;
    }

    /**
     * Signature and time window through the library, its clock set to $now for this call only.
     *
     * @param array<array-key,mixed> $payload
     * @throws InvalidTokenException
     */
    private function decode(#[\SensitiveParameter] string $jwt, Key $key, array $payload, int $clockSkew, int $now): void
    {
        $previousLeeway    = JWT::$leeway;
        $previousTimestamp = JWT::$timestamp;
        JWT::$leeway       = $clockSkew;
        JWT::$timestamp    = $now;

        try {
            JWT::decode($jwt, $key);
        } catch (SignatureInvalidException) {
            throw new InvalidTokenException(InvalidTokenException::SIGNATURE, 'JWT signature is invalid.');
        } catch (ExpiredException) {
            throw new InvalidTokenException(InvalidTokenException::EXP, 'JWT has expired.');
        } catch (BeforeValidException) {
            // The library uses one exception for both; tell them apart as it does.
            $nbf = self::numericDate($payload['nbf'] ?? null);
            if ($nbf !== null && $nbf > $now + $clockSkew) {
                throw new InvalidTokenException(InvalidTokenException::NBF, 'JWT is not valid yet ("nbf").');
            }
            throw new InvalidTokenException(InvalidTokenException::IAT, 'JWT is issued in the future ("iat").');
        } catch (\DomainException $e) {
            // OpenSSL failure while verifying: the signature is not proven.
            $this->logger?->warning('JWT verification failed in the library: ' . self::printable($e->getMessage()));
            throw new InvalidTokenException(InvalidTokenException::SIGNATURE, 'JWT signature could not be verified.');
        } catch (\Throwable $e) {
            $this->logger?->warning(sprintf(
                'JWT rejected by the library: %s: %s',
                $e::class,
                self::printable($e->getMessage()),
            ));
            throw new InvalidTokenException(InvalidTokenException::MALFORMED, 'JWT rejected by the library.');
        } finally {
            JWT::$leeway    = $previousLeeway;
            JWT::$timestamp = $previousTimestamp;
        }
    }

    /**
     * Same window as the library, checked again because the library skips "iat" when "nbf" is
     * present (6.10 to 7.x).
     *
     * @param array<array-key,mixed> $payload
     * @throws InvalidTokenException exp, nbf or iat
     */
    private function checkTimeWindow(array $payload, int $clockSkew, int $now): void
    {
        $exp = self::numericDate($payload['exp'] ?? null);
        if ($exp === null || $now - $clockSkew >= $exp) {
            throw new InvalidTokenException(InvalidTokenException::EXP, 'JWT has expired.');
        }
        $nbf = self::numericDate($payload['nbf'] ?? null);
        if ($nbf !== null && $nbf > $now + $clockSkew) {
            throw new InvalidTokenException(InvalidTokenException::NBF, 'JWT is not valid yet ("nbf").');
        }
        $iat = self::numericDate($payload['iat'] ?? null);
        if ($iat !== null && $iat > $now + $clockSkew) {
            throw new InvalidTokenException(InvalidTokenException::IAT, 'JWT is issued in the future ("iat").');
        }
    }

    /** NumericDate (RFC 7519 §2) floored to an int; null when not a finite number in range. */
    private static function numericDate(mixed $value): ?int
    {
        if (!is_int($value) && !is_float($value)) {
            return null;
        }
        if (is_float($value) && !is_finite($value)) {
            return null;
        }
        if ($value < 0 || $value > self::MAX_NUMERIC_DATE) {
            return null;
        }

        return (int) floor($value);
    }

    private function libraryAvailable(): bool
    {
        if ($this->available !== null) {
            return $this->available;
        }

        $available = false;
        try {
            $available = class_exists(JWT::class)
                && class_exists(JWK::class)
                && class_exists(Key::class)
                && function_exists('openssl_verify')
                && class_exists(InstalledVersions::class)
                && InstalledVersions::isInstalled(self::PACKAGE)
                && self::isSupportedVersion(InstalledVersions::getVersion(self::PACKAGE));
        } catch (\Throwable $e) {
            $this->logger?->error('firebase/php-jwt check failed: ' . $e::class);
        }
        if (!$available) {
            $this->logger?->error('firebase/php-jwt is missing or outside ^6.10 || ^7.0: ID tokens cannot be verified.');
        }

        return $this->available = $available;
    }

    /** ^6.10 || ^7.0 on a normalized Composer version such as "7.1.0.0". */
    private static function isSupportedVersion(?string $version): bool
    {
        if ($version === null || preg_match('/^v?(\d+)\.(\d+)\.\d+/', $version, $matches) !== 1) {
            return false;
        }
        $major = (int) $matches[1];
        $minor = (int) $matches[2];

        return ($major === 6 && $minor >= 10) || $major === 7;
    }

    /** Log-safe excerpt of an untrusted string (kid, library message). */
    private static function printable(string $value): string
    {
        return substr((string) preg_replace('/[^\x20-\x7E]/', '?', $value), 0, 64);
    }
}
