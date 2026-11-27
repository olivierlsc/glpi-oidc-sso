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

/**
 * GLPI 11 does not ship symfony/http-client-contracts, which Compat\CoreHttpClient (GLPI 12)
 * relies on. These declarations copy the signatures the adapter and its tests need, and are only
 * used when the real interfaces are absent.
 */

namespace Symfony\Contracts\HttpClient {
    if (!interface_exists(ResponseInterface::class)) {
        interface ResponseInterface
        {
            public function getStatusCode(): int;

            public function getHeaders(bool $throw = true): array;

            public function getContent(bool $throw = true): string;

            public function toArray(bool $throw = true): array;

            public function cancel(): void;

            public function getInfo(?string $type = null): mixed;
        }
    }
}

namespace Symfony\Contracts\HttpClient\Exception {
    if (!interface_exists(ExceptionInterface::class)) {
        interface ExceptionInterface extends \Throwable
        {
        }

        interface TransportExceptionInterface extends ExceptionInterface
        {
        }

        interface TimeoutExceptionInterface extends TransportExceptionInterface
        {
        }

        interface HttpExceptionInterface extends ExceptionInterface
        {
            public function getResponse(): \Symfony\Contracts\HttpClient\ResponseInterface;
        }
    }
}
