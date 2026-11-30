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

use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;

/** Port\HttpClient answering from routes, recording every request. */
final class FakeHttp implements HttpClient
{
    /** @var array<string,\Closure(string,string,array<string,string>,array<string,string>):(HttpResponse|\Throwable)> */
    private array $routes = [];

    /** @var list<array{method:string,url:string,form:array<string,string>,headers:array<string,string>}> */
    public array $requests = [];

    /** Fixed JSON answer. */
    public function json(string $url, mixed $body, int $status = 200, array $headers = ['content-type' => ['application/json']]): void
    {
        $this->route($url, static fn (): HttpResponse => new HttpResponse($status, $headers, is_string($body) ? $body : json_encode($body, JSON_THROW_ON_ERROR)));
    }

    /** @param \Closure(string,string,array<string,string>,array<string,string>):(HttpResponse|\Throwable) $handler method, url, form, headers */
    public function route(string $url, \Closure $handler): void
    {
        $this->routes[$url] = $handler;
    }

    public function fail(string $url, string $reason = TransportException::CONNECT_FAILED): void
    {
        $this->route($url, static fn (): \Throwable => new TransportException($reason, 'simulated'));
    }

    public function get(string $url, array $headers = []): HttpResponse
    {
        return $this->handle('GET', $url, [], $headers);
    }

    public function postForm(string $url, array $form, array $headers = []): HttpResponse
    {
        return $this->handle('POST', $url, $form, $headers);
    }

    public function count(string $url): int
    {
        return count(array_filter($this->requests, static fn (array $request): bool => $request['url'] === $url));
    }

    /** @return array{method:string,url:string,form:array<string,string>,headers:array<string,string>} */
    public function last(string $url): array
    {
        $matching = array_values(array_filter($this->requests, static fn (array $request): bool => $request['url'] === $url));
        if ($matching === []) {
            throw new \LogicException("No request to $url.");
        }

        return $matching[array_key_last($matching)];
    }

    /** @param array<string,string> $form @param array<string,string> $headers */
    private function handle(string $method, string $url, array $form, array $headers): HttpResponse
    {
        $this->requests[] = ['method' => $method, 'url' => $url, 'form' => $form, 'headers' => $headers];
        if (!isset($this->routes[$url])) {
            throw new TransportException(TransportException::CONNECT_FAILED, 'No route for ' . $url);
        }
        $answer = ($this->routes[$url])($method, $url, $form, $headers);
        if ($answer instanceof \Throwable) {
            throw $answer;
        }

        return $answer;
    }
}
