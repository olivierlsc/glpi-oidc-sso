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
 * Pending authorization flow kept by Port\FlowStore under sha256(state). The state itself is not
 * stored. The nonce and the code verifier are secrets: never log toArray().
 */
final readonly class AuthorizationFlow
{
    /** Lifetime of a flow in seconds (expiresAt = createdAt + LIFETIME). */
    public const LIFETIME = 600;

    public function __construct(
        public int $providerId,
        #[\SensitiveParameter] public string $nonce,
        #[\SensitiveParameter] public string $codeVerifier,
        public FlowPurpose $purpose,
        public string $returnTo,
        public ?int $usersId,
        public ?string $expectedSubject,
        public ?int $maxAge,
        public int $createdAt,
        public int $expiresAt,
    ) {
    }

    /**
     * @return array{provider_id:int, nonce:string, code_verifier:string, purpose:string,
     *               return_to:string, users_id:?int, expected_subject:?string, max_age:?int,
     *               created_at:int, expires_at:int}
     */
    public function toArray(): array
    {
        return [
            'provider_id'      => $this->providerId,
            'nonce'            => $this->nonce,
            'code_verifier'    => $this->codeVerifier,
            'purpose'          => $this->purpose->value,
            'return_to'        => $this->returnTo,
            'users_id'         => $this->usersId,
            'expected_subject' => $this->expectedSubject,
            'max_age'          => $this->maxAge,
            'created_at'       => $this->createdAt,
            'expires_at'       => $this->expiresAt,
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
        $read    = new ArrayReader($data, self::class);
        $purpose = FlowPurpose::tryFrom($read->string('purpose'));
        if ($purpose === null) {
            throw new \UnexpectedValueException(self::class . ': invalid value for key "purpose".');
        }

        return new self(
            $read->int('provider_id'),
            $read->string('nonce'),
            $read->string('code_verifier'),
            $purpose,
            $read->string('return_to'),
            $read->nullableInt('users_id'),
            $read->nullableString('expected_subject'),
            $read->nullableInt('max_age'),
            $read->int('created_at'),
            $read->int('expires_at'),
        );
    }

    /** Keeps the nonce and the code verifier out of var_dump() and print_r() output. */
    public function __debugInfo(): array
    {
        $data = get_object_vars($this);
        $data['nonce']        = '[redacted]';
        $data['codeVerifier'] = '[redacted]';

        return $data;
    }
}
