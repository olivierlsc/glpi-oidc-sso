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

namespace GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc;

/** Signing key generated for the test, with the JWK and JWS helpers the tests need. */
final class TestKey
{
    /** @var array<string,self> */
    private static array $cache = [];

    private function __construct(
        public readonly string $kid,
        public readonly string $type,
        public readonly string $curve,
        private readonly \OpenSSLAsymmetricKey $key,
    ) {
    }

    /** Generated once per process and slot: RSA generation is slow. */
    public static function rsa(string $kid = 'rsa-1', int $bits = 2048): self
    {
        return self::$cache["rsa:$kid:$bits"] ??= new self($kid, 'RSA', '', self::generate([
            'private_key_type' => OPENSSL_KEYTYPE_RSA,
            'private_key_bits' => $bits,
        ]));
    }

    /** @param 'P-256'|'P-384' $curve */
    public static function ec(string $kid = 'ec-1', string $curve = 'P-256'): self
    {
        $name = $curve === 'P-384' ? 'secp384r1' : 'prime256v1';

        return self::$cache["ec:$kid:$curve"] ??= new self($kid, 'EC', $curve, self::generate([
            'private_key_type' => OPENSSL_KEYTYPE_EC,
            'curve_name'       => $name,
        ]));
    }

    /** @param array<string,mixed> $options */
    private static function generate(array $options): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_new($options);
        if ($key === false) {
            throw new \RuntimeException('Key generation failed: ' . openssl_error_string());
        }

        return $key;
    }

    public function publicPem(): string
    {
        return (string) openssl_pkey_get_details($this->key)['key'];
    }

    /**
     * Public JWK.
     *
     * @param array<string,mixed> $extra members added or replaced ("use", "alg", "key_ops", "kid"...)
     * @return array<string,mixed>
     */
    public function jwk(array $extra = []): array
    {
        $details = openssl_pkey_get_details($this->key);
        if ($this->type === 'RSA') {
            $jwk = ['kty' => 'RSA', 'n' => self::b64($details['rsa']['n']), 'e' => self::b64($details['rsa']['e'])];
        } else {
            $jwk = ['kty' => 'EC', 'crv' => $this->curve, 'x' => self::b64($details['ec']['x']), 'y' => self::b64($details['ec']['y'])];
        }

        return $extra + ['kid' => $this->kid, 'use' => 'sig'] + $jwk;
    }

    /** Algorithm used by default for this key. */
    public function defaultAlgorithm(): string
    {
        return $this->type === 'RSA' ? 'RS256' : ($this->curve === 'P-384' ? 'ES384' : 'ES256');
    }

    /** JWS signature (raw bytes) of the signing input. */
    public function sign(string $input, ?string $algorithm = null): string
    {
        $algorithm ??= $this->defaultAlgorithm();
        $hash = match ($algorithm) {
            'RS256', 'ES256' => OPENSSL_ALGO_SHA256,
            'RS384', 'ES384' => OPENSSL_ALGO_SHA384,
            'RS512'          => OPENSSL_ALGO_SHA512,
            default          => throw new \InvalidArgumentException("Cannot sign with $algorithm."),
        };
        if (!openssl_sign($input, $signature, $this->key, $hash)) {
            throw new \RuntimeException('Signing failed: ' . openssl_error_string());
        }

        return str_starts_with($algorithm, 'ES')
            ? self::derToRaw($signature, $algorithm === 'ES384' ? 48 : 32)
            : $signature;
    }

    public static function b64(string $data): string
    {
        return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
    }

    /** ECDSA: DER SEQUENCE of two INTEGERs to the fixed size R || S of RFC 7518 §3.4. */
    private static function derToRaw(string $der, int $size): string
    {
        $offset = 2 + (ord($der[1]) & 0x80 ? (ord($der[1]) & 0x7F) : 0);
        $parts  = [];
        for ($i = 0; $i < 2; ++$i) {
            $length  = ord($der[$offset + 1]);
            $integer = substr($der, $offset + 2, $length);
            $parts[] = str_pad(ltrim($integer, "\0"), $size, "\0", STR_PAD_LEFT);
            $offset += 2 + $length;
        }

        return $parts[0] . $parts[1];
    }
}
