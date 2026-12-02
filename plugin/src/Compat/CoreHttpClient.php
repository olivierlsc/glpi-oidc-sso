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

namespace GlpiPlugin\Oidcsso\Compat;

use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
use Symfony\Contracts\HttpClient\Exception\HttpExceptionInterface;
use Symfony\Contracts\HttpClient\Exception\TimeoutExceptionInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;
use Symfony\Contracts\HttpClient\ResponseInterface;

/**
 * HTTP port on GLPI 12: Glpi\Toolbox\HttpClient in the context of authentication endpoints, so the
 * core proxy and private network settings apply (ADR 002).
 *
 * Redirects are followed here, one request at a time: the Symfony client cannot refuse a change of
 * scheme before sending the next request.
 */
final class CoreHttpClient implements HttpClient
{
    /** Headers that must not follow a redirect to another origin. */
    private const CREDENTIAL_HEADERS = ['authorization', 'cookie', 'proxy-authorization'];

    /**
     * Typed as the core client for the analysis; tests return an object with the same request().
     *
     * @var \Closure(): \Glpi\Toolbox\HttpClient
     */
    private readonly \Closure $factory;

    /**
     * @param (\Closure(): \Glpi\Toolbox\HttpClient)|null $factory builds the client; tests pass an
     *        object with the request() method of Glpi\Toolbox\HttpClient
     */
    public function __construct(?\Closure $factory = null)
    {
        $this->factory = $factory
            ?? static fn(): object => new \Glpi\Toolbox\HttpClient(context: \Auth::class);
    }

    public function get(string $url, array $headers = []): HttpResponse
    {
        $scheme = HttpLimits::scheme($url);
        $client = ($this->factory)();
        $deadline = microtime(true) + HttpLimits::TOTAL_TIMEOUT;
        $current = $url;

        for ($redirects = 0; ; ++$redirects) {
            [$status, $responseHeaders, $body, $location] = $this->send($client, 'GET', $current, $headers, null, $deadline);
            if (intdiv($status, 100) !== 3) {
                return HttpLimits::response($current, $status, $responseHeaders, $body);
            }
            if (
                $redirects >= HttpLimits::MAX_REDIRECTS
                || $location === null
                || !self::isRedirectTarget($location, $scheme)
            ) {
                throw HttpLimits::failure(TransportException::HTTP_REDIRECT, $url);
            }
            if (self::origin($location) !== self::origin($current)) {
                $headers = array_filter(
                    $headers,
                    static fn(string $name): bool => !in_array(strtolower($name), self::CREDENTIAL_HEADERS, true),
                    ARRAY_FILTER_USE_KEY,
                );
            }
            $current = $location;
        }
    }

    public function postForm(
        string $url,
        #[\SensitiveParameter]
        array $form,
        #[\SensitiveParameter]
        array $headers = [],
    ): HttpResponse {
        HttpLimits::scheme($url);
        $deadline = microtime(true) + HttpLimits::TOTAL_TIMEOUT;
        [$status, $responseHeaders, $body] = $this->send(($this->factory)(), 'POST', $url, $headers, $form, $deadline);
        if (intdiv($status, 100) === 3) {
            throw HttpLimits::failure(TransportException::HTTP_REDIRECT, $url);
        }

        return HttpLimits::response($url, $status, $responseHeaders, $body);
    }

    /**
     * One request, no redirect followed.
     *
     * @param \Glpi\Toolbox\HttpClient    $client
     * @param 'GET'|'POST'              $method
     * @param array<string,string>      $headers
     * @param array<string,string>|null $form
     * @return array{int, array<string,list<string>>, string, ?string} status, headers, body and,
     *         for a 3xx, the absolute redirect target
     * @throws TransportException
     */
    private function send(
        object $client,
        string $method,
        string $url,
        #[\SensitiveParameter]
        array $headers,
        #[\SensitiveParameter]
        ?array $form,
        float $deadline,
    ): array {
        $remaining = $deadline - microtime(true);
        if ($remaining <= 0) {
            throw HttpLimits::failure(TransportException::TIMEOUT, $url);
        }
        $tooLarge = false;
        $options = [
            // No compression, so the size seen by "on_progress" is the size of the body.
            'headers'              => $headers + ['Accept-Encoding' => 'identity'],
            'timeout'              => $remaining,
            'max_duration'         => $remaining,
            'max_connect_duration' => min(HttpLimits::CONNECT_TIMEOUT, $remaining),
            'max_redirects'        => 0,
            'verify_peer'          => true,
            'verify_host'          => true,
            'on_progress'          => static function (int $downloaded, int $expected) use (&$tooLarge): void {
                if (max($downloaded, $expected) > HttpLimits::MAX_BODY_BYTES) {
                    $tooLarge = true;
                    throw new \LengthException('Response body too large.');
                }
            },
        ];
        if ($form !== null) {
            $options['body'] = $form;
        }

        try {
            try {
                /** @var ResponseInterface $response */
                $response = $client->request($method, $url, $options);
            } catch (HttpExceptionInterface $e) {
                // The core wrapper throws on 3xx, 4xx and 5xx: those are answers here.
                $response = $e->getResponse();
            }
            $status = $response->getStatusCode();
            $responseHeaders = $response->getHeaders(false);
            $body = $response->getContent(false);
            $location = intdiv($status, 100) === 3 && isset($responseHeaders['location'])
                ? $response->getInfo('redirect_url')
                : null;
        } catch (\Throwable $e) {
            // Not chained: the exception may hold the request, credentials included.
            if ($tooLarge) {
                throw HttpLimits::failure(TransportException::TOO_LARGE, $url);
            }

            throw HttpLimits::failure(self::reasonFor($e, $deadline), $url, $e::class);
        }

        return [$status, $responseHeaders, $body, is_string($location) && $location !== '' ? $location : null];
    }

    private static function reasonFor(\Throwable $e, float $deadline): string
    {
        if (!$e instanceof TransportExceptionInterface) {
            return TransportException::CONNECT_FAILED;
        }
        // Symfony ends its messages with the quoted URL, which says nothing about the failure.
        $message = (string) preg_replace('/ for "[^"]*"\.?$/', '', $e->getMessage());
        // The rest may still name a host: only phrases containing a space, which a host name
        // cannot, are looked for.
        if (
            $e instanceof TimeoutExceptionInterface
            || microtime(true) >= $deadline
            || preg_match('/timed out|timeout (?:was )?reached|connection timeout|max duration was reached/i', $message) === 1
        ) {
            return TransportException::TIMEOUT;
        }

        // Only the wording of the underlying library tells a TLS failure apart.
        $tls = '/^(?:SSL|TLS|OpenSSL|schannel)[ :]|\bSSL (?:certificate|routines|operation|peer|handshake)\b'
            . '|\b(?:server|peer) certificate\b|\bcertificate (?:verify|verification|problem)\b/i';

        return preg_match($tls, $message) === 1
            ? TransportException::TLS
            : TransportException::CONNECT_FAILED;
    }

    private static function isRedirectTarget(string $location, string $scheme): bool
    {
        $parts = parse_url($location);

        return $parts !== false
            && strtolower((string) ($parts['scheme'] ?? '')) === $scheme
            && ($parts['host'] ?? '') !== '';
    }

    private static function origin(string $url): string
    {
        $parts = (array) parse_url($url);
        $scheme = strtolower((string) ($parts['scheme'] ?? ''));

        return $scheme . '://' . strtolower((string) ($parts['host'] ?? ''))
            . ':' . ($parts['port'] ?? ($scheme === 'https' ? 443 : 80));
    }
}
