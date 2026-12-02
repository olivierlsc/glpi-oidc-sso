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

use GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownKeyIdException;

/**
 * Signed JWT verification (JWS compact serialization). Implemented by FirebaseJwtVerifier on the
 * firebase/php-jwt library shipped by GLPI (ADR 001); no hand-written cryptography.
 *
 * Claims other than exp, nbf and iat (iss, aud, azp, nonce, sub, events...) are checked by the
 * caller.
 */
interface JwtVerifier
{
    /**
     * Algorithms this implementation can verify: asymmetric only, never "none" nor HS*.
     * For instance RS256 RS384 RS512 ES256 ES384, and PS256 when the library supports it.
     * [] when the library is absent or out of the supported range. There is no SUPPORTED
     * constant: the set depends on the installed library.
     *
     * @return list<string>
     */
    public function supportedAlgorithms(): array;

    /**
     * Checks the header ("alg" in $allowedAlgorithms and in supportedAlgorithms(), never "none"
     * nor HS*; "typ", when present and $expectedTyp is given, equal to $expectedTyp or to the
     * generic "JWT", case-insensitive, "application/" prefix optional (ADR 015); "jku", "x5u",
     * "jwk" and "x5c" ignored), selects the key by "kid" in $jwks (the single compatible key when
     * the header has no "kid"), verifies the signature, then "exp" (required), "nbf" and "iat" with $clockSkew, all
     * against $now.
     *
     * @param array{keys: list<array<string,mixed>>} $jwks
     * @param list<string>                           $allowedAlgorithms
     * @param int                                    $clockSkew seconds
     * @param int                                    $now       Unix time read by the caller from its
     *                                                          ClockInterface; required (ADR 014)
     * @return array<string,mixed> payload
     * @throws UnknownKeyIdException  no usable key matches (caller may refresh the JWKS once)
     * @throws InvalidTokenException  any other token failure
     * @throws ConfigurationException jose_unavailable
     */
    public function verify(
        #[\SensitiveParameter]
        string $jwt,
        array $jwks,
        array $allowedAlgorithms,
        int $clockSkew,
        int $now,
        ?string $expectedTyp = null,
    ): array;
}
