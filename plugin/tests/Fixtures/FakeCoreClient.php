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

use Symfony\Contracts\HttpClient\Exception\HttpExceptionInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

/**
 * Stands for Glpi\Toolbox\HttpClient: answers from a script, and like the core wrapper throws on
 * 3xx, 4xx and 5xx statuses.
 */
final class FakeCoreClient
{
    /** @var list<array{method:string, url:string, options:array<string,mixed>}> */
    public array $requests = [];

    /** @var list<FakeCoreResponse|\Closure> */
    private array $script;

    public function __construct(FakeCoreResponse|\Closure ...$script)
    {
        $this->script = array_values($script);
    }

    /** @param array<string,mixed> $options */
    public function request(string $method, string $url, array $options = []): ResponseInterface
    {
        $this->requests[] = ['method' => $method, 'url' => $url, 'options' => $options];
        $next = array_shift($this->script) ?? throw new \LogicException('Unexpected request.');
        $response = $next instanceof \Closure ? $next($options) : $next;
        if ($response->getStatusCode() < 300) {
            return $response;
        }

        throw new class ($response) extends \RuntimeException implements HttpExceptionInterface {
            public function __construct(private readonly ResponseInterface $response)
            {
                parent::__construct('HTTP error status');
            }

            public function getResponse(): ResponseInterface
            {
                return $this->response;
            }
        };
    }
}
