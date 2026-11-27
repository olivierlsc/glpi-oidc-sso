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

namespace GlpiPlugin\Oidcsso\Oidc\Exception;

/**
 * ID token rejected (ADR 012). Also used by Jose\JwtVerifier for any signature, header or time
 * claim failure.
 *
 * Not final: UnknownKeyIdException extends it, so that a catch of InvalidTokenException also
 * covers an unknown "kid" that was not converted by the caller.
 */
class InvalidTokenException extends OidcException
{
    public const MALFORMED = 'malformed';
    public const ALG = 'alg';
    public const SIGNATURE = 'signature';
    public const KID = 'kid';
    public const ISS = 'iss';
    public const AUD = 'aud';
    public const AZP = 'azp';
    public const EXP = 'exp';
    public const IAT = 'iat';
    public const NBF = 'nbf';
    public const NONCE = 'nonce';
    public const SUB = 'sub';
    public const AUTH_TIME = 'auth_time';
    public const TYP = 'typ';
    public const SUBJECT_CHANGED = 'subject_changed';
}
