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

namespace GlpiPlugin\Oidcsso\Tests\Fixtures;

use Symfony\Contracts\HttpClient\ResponseInterface;

/** Response of FakeCoreClient. */
final class FakeCoreResponse implements ResponseInterface
{
    /** @param array<string,list<string>> $headers */
    public function __construct(
        private readonly int $status = 200,
        private readonly string $body = '',
        private readonly array $headers = [],
        private readonly ?string $redirectUrl = null,
    ) {
    }

    public static function redirect(?string $target, int $status = 302): self
    {
        return new self($status, '', $target === null ? [] : ['location' => [$target]], $target);
    }

    public function getStatusCode(): int
    {
        return $this->status;
    }

    public function getHeaders(bool $throw = true): array
    {
        return $this->headers;
    }

    public function getContent(bool $throw = true): string
    {
        return $this->body;
    }

    public function toArray(bool $throw = true): array
    {
        throw new \LogicException('not used');
    }

    public function cancel(): void
    {
    }

    public function getInfo(?string $type = null): mixed
    {
        return $type === 'redirect_url' ? $this->redirectUrl : null;
    }
}
