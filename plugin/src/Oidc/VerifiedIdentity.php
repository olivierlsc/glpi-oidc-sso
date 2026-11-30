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

namespace GlpiPlugin\Oidcsso\Oidc;

use GlpiPlugin\Oidcsso\Oidc\Internal\ArrayReader;

/**
 * Identity proven by a validated ID token (and UserInfo). Kept in session during MFA through
 * toArray()/fromArray(). Contains personal data, no secret.
 */
final readonly class VerifiedIdentity
{
    /**
     * @param array<string,mixed> $claims        ID token claims without "nonce" (removed by OidcClient
     *                                           after its check, ADR 014), then UserInfo claims not
     *                                           already present (a UserInfo "nonce" is dropped too)
     * @param bool                $emailVerified true only if the "email_verified" claim is boolean true
     * @param string|null         $sessionId     "sid" claim
     * @param list<string>        $amr
     * @param int                 $expiresAt     ID token "exp"
     */
    public function __construct(
        public int $providerId,
        public string $issuer,
        public string $subject,
        public array $claims,
        public bool $emailVerified,
        public ?int $authTime,
        public ?string $sessionId,
        public ?string $acr,
        public array $amr,
        public int $expiresAt,
    ) {
    }

    /**
     * @return array{provider_id:int, issuer:string, subject:string, claims:array<string,mixed>,
     *               email_verified:bool, auth_time:?int, session_id:?string, acr:?string,
     *               amr:list<string>, expires_at:int}
     */
    public function toArray(): array
    {
        return [
            'provider_id'    => $this->providerId,
            'issuer'         => $this->issuer,
            'subject'        => $this->subject,
            'claims'         => $this->claims,
            'email_verified' => $this->emailVerified,
            'auth_time'      => $this->authTime,
            'session_id'     => $this->sessionId,
            'acr'            => $this->acr,
            'amr'            => $this->amr,
            'expires_at'     => $this->expiresAt,
        ];
    }

    /**
     * Strict inverse of toArray(): every key required, no type conversion, unknown keys ignored.
     *
     * @param array<mixed> $data
     * @throws \UnexpectedValueException malformed data (message names the key, never the value)
     */
    public static function fromArray(array $data): self
    {
        $read = new ArrayReader($data, self::class);

        return new self(
            $read->int('provider_id'),
            $read->string('issuer'),
            $read->string('subject'),
            $read->array('claims'),
            $read->bool('email_verified'),
            $read->nullableInt('auth_time'),
            $read->nullableString('session_id'),
            $read->nullableString('acr'),
            $read->stringList('amr'),
            $read->int('expires_at'),
        );
    }
}
