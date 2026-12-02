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

namespace GlpiPlugin\Oidcsso\Identity;

use GlpiPlugin\Oidcsso\Oidc\Internal\ArrayReader;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;

/**
 * SSO login waiting for the GLPI second factor (ADR 006, ADR 014), stored as toArray() under
 * $_SESSION['plugin_oidcsso_pending'] before Session::init(). The ID token is a secret: never log
 * toArray().
 */
final readonly class PendingLogin
{
    /** Lifetime in seconds (expiresAt = createdAt + LIFETIME). */
    public const LIFETIME = 300;

    /** Wrong codes before the pending login is dropped; also covers GLPI 11.0.0 to 11.0.8 (no core limiter). */
    public const MAX_ATTEMPTS = 5;

    public function __construct(
        public int $usersId,
        public VerifiedIdentity $identity,
        #[\SensitiveParameter]
        public string $idToken,   // for id_token_hint after the session opens
        public string $returnTo,
        public LinkMethod $linkMethod,                    // for the GLPI event once the session is open
        public bool $created,
        public int $failedAttempts,
        public int $createdAt,
        public int $expiresAt,
    ) {}

    /**
     * @return array{users_id:int, identity:array<string,mixed>, id_token:string, return_to:string,
     *               link_method:string, created:bool, failed_attempts:int, created_at:int, expires_at:int}
     */
    public function toArray(): array
    {
        return [
            'users_id'        => $this->usersId,
            'identity'        => $this->identity->toArray(),
            'id_token'        => $this->idToken,
            'return_to'       => $this->returnTo,
            'link_method'     => $this->linkMethod->value,
            'created'         => $this->created,
            'failed_attempts' => $this->failedAttempts,
            'created_at'      => $this->createdAt,
            'expires_at'      => $this->expiresAt,
        ];
    }

    /**
     * Strict inverse of toArray(): every key required, no type conversion, unknown keys ignored
     * (same rules as AuthorizationFlow::fromArray()).
     *
     * @param array<mixed> $data
     * @throws \UnexpectedValueException malformed data (message names the key, never the value)
     */
    public static function fromArray(array $data): self
    {
        $read       = new ArrayReader($data, self::class);
        $linkMethod = LinkMethod::tryFrom($read->string('link_method'));
        if ($linkMethod === null) {
            throw new \UnexpectedValueException(self::class . ': invalid value for key "link_method".');
        }

        return new self(
            $read->int('users_id'),
            VerifiedIdentity::fromArray($read->array('identity')),
            $read->string('id_token'),
            $read->string('return_to'),
            $linkMethod,
            $read->bool('created'),
            $read->int('failed_attempts'),
            $read->int('created_at'),
            $read->int('expires_at'),
        );
    }

    /** Copy with one more failed attempt. */
    public function withFailedAttempt(): self
    {
        return new self(
            $this->usersId,
            $this->identity,
            $this->idToken,
            $this->returnTo,
            $this->linkMethod,
            $this->created,
            $this->failedAttempts + 1,
            $this->createdAt,
            $this->expiresAt,
        );
    }

    /** Keeps the ID token out of var_dump() and print_r() output. */
    public function __debugInfo(): array
    {
        $data            = get_object_vars($this);
        $data['idToken'] = '[redacted]';

        return $data;
    }
}
