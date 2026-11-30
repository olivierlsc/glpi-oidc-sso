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

/** Builds compact JWS strings by hand: the library under test must not produce its own input. */
final class Jwt
{
    /**
     * Signed token. The header carries only "alg", "kid" (when the key has one) and "typ" "JWT" unless
     * replaced: pass null for a member to remove it.
     *
     * @param array<string,mixed> $payload
     * @param array<string,mixed> $header  members added to the header or replacing the defaults
     */
    public static function sign(array $payload, TestKey $key, array $header = [], ?string $algorithm = null): string
    {
        $algorithm ??= $key->defaultAlgorithm();
        $header     = array_filter(
            $header + ['alg' => $algorithm, 'kid' => $key->kid, 'typ' => 'JWT'],
            static fn (mixed $value): bool => $value !== null,
        );
        $input = self::encode($header) . '.' . self::encode($payload);

        return $input . '.' . TestKey::b64($key->sign($input, $algorithm));
    }

    /**
     * Token with an arbitrary signature (empty for an unsecured token).
     *
     * @param array<string,mixed> $header
     * @param array<string,mixed> $payload
     */
    public static function raw(array $header, array $payload, string $signature = ''): string
    {
        return self::encode($header) . '.' . self::encode($payload) . '.' . ($signature === '' ? '' : TestKey::b64($signature));
    }

    /**
     * HMAC token with the given secret: the classic confusion attack signs with the public key
     * (PEM text) of the provider.
     *
     * @param array<string,mixed> $payload
     * @param array<string,mixed> $header
     */
    public static function hmac(array $payload, string $secret, array $header = []): string
    {
        $header += ['alg' => 'HS256', 'typ' => 'JWT'];
        $input   = self::encode($header) . '.' . self::encode($payload);

        return $input . '.' . TestKey::b64(hash_hmac('sha256', $input, $secret, true));
    }

    /** @param array<mixed> $value */
    public static function encode(array $value): string
    {
        return TestKey::b64(json_encode($value === [] ? new \stdClass() : $value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES));
    }

    /** Same token with one character of the signature changed. */
    public static function tamperSignature(string $jwt): string
    {
        $parts   = explode('.', $jwt);
        $last    = $parts[2];
        $parts[2] = substr($last, 0, 10) . ($last[10] === 'A' ? 'B' : 'A') . substr($last, 11);

        return implode('.', $parts);
    }
}
