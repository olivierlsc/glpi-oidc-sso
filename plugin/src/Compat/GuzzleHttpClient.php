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
use GuzzleHttp\Exception\BadResponseException;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Exception\TooManyRedirectsException;
use GuzzleHttp\HandlerStack;
use GuzzleHttp\Psr7\FnStream;
use GuzzleHttp\Psr7\Utils;
use GuzzleHttp\RequestOptions;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

/**
 * HTTP port on GLPI 11: Toolbox::getGuzzleClient(), which applies the GLPI proxy settings.
 */
final class GuzzleHttpClient implements HttpClient
{
    /** @var (callable(RequestInterface, array<string,mixed>): mixed)|null */
    private $handler;

    /**
     * @param (callable(RequestInterface, array<string,mixed>): mixed)|null $handler transport
     *        replacing the default Guzzle one, for tests
     */
    public function __construct(?callable $handler = null)
    {
        $this->handler = $handler;
    }

    public function get(string $url, array $headers = []): HttpResponse
    {
        return $this->send('GET', $url, [RequestOptions::HEADERS => $headers]);
    }

    public function postForm(
        string $url,
        #[\SensitiveParameter]
        array $form,
        #[\SensitiveParameter]
        array $headers = [],
    ): HttpResponse {
        return $this->send('POST', $url, [
            RequestOptions::HEADERS     => $headers,
            RequestOptions::FORM_PARAMS => $form,
        ]);
    }

    /** @param array<string,mixed> $options */
    private function send(string $method, string $url, #[\SensitiveParameter] array $options): HttpResponse
    {
        global $CFG_GLPI;

        $scheme = HttpLimits::scheme($url);
        $deadline = microtime(true) + HttpLimits::TOTAL_TIMEOUT;
        $tooLarge = false;
        $redirectPending = false;

        // Runs once per hop, below the redirect middleware: Guzzle timeouts and sinks are per
        // request, while the limits apply to the whole exchange and to each body separately.
        $perHop = static function (callable $next) use ($url, $deadline, &$tooLarge, &$redirectPending): callable {
            return static function (RequestInterface $request, array $options) use ($next, $url, $deadline, &$tooLarge, &$redirectPending) {
                $remaining = $deadline - microtime(true);
                if ($remaining <= 0) {
                    throw HttpLimits::failure(TransportException::TIMEOUT, $url);
                }
                $redirectPending = false;
                $options[RequestOptions::TIMEOUT] = $remaining;
                $options[RequestOptions::CONNECT_TIMEOUT] = min(HttpLimits::CONNECT_TIMEOUT, $remaining);
                $options[RequestOptions::SINK] = self::boundedSink($tooLarge);

                return $next($request, $options)->then(
                    static function (ResponseInterface $response) use (&$redirectPending): ResponseInterface {
                        $redirectPending = intdiv($response->getStatusCode(), 100) === 3;

                        return $response;
                    },
                );
            };
        };

        $stack = HandlerStack::create($this->handler);
        $stack->push($perHop);

        try {
            $client = \Toolbox::getGuzzleClient([
                'handler'        => $stack,
                'proxy_excluded' => in_array(\Auth::class, (array) ($CFG_GLPI['proxy_exclusions'] ?? []), true),
            ]);
            $response = $client->request($method, $url, $options + [
                RequestOptions::HTTP_ERRORS     => false,
                RequestOptions::VERIFY          => true,
                RequestOptions::ALLOW_REDIRECTS => $method === 'GET'
                    ? ['max' => HttpLimits::MAX_REDIRECTS, 'protocols' => [$scheme], 'referer' => false]
                    : false,
            ]);
            if ($tooLarge) {
                throw HttpLimits::failure(TransportException::TOO_LARGE, $url);
            }
            if (intdiv($response->getStatusCode(), 100) === 3) {
                throw HttpLimits::failure(TransportException::HTTP_REDIRECT, $url);
            }

            return HttpLimits::response(
                $url,
                $response->getStatusCode(),
                $response->getHeaders(),
                (string) $response->getBody(),
            );
        } catch (TransportException $e) {
            throw $e;
        } catch (\Throwable $e) {
            // The Guzzle exception is not chained: it holds the request, credentials included.
            if ($tooLarge) {
                throw HttpLimits::failure(TransportException::TOO_LARGE, $url);
            }
            // With "http_errors" off, a BadResponseException only comes from a refused redirect
            // target. Any other failure while a 3xx is pending is an unusable "Location".
            if ($e instanceof TooManyRedirectsException || $e instanceof BadResponseException || $redirectPending) {
                throw HttpLimits::failure(TransportException::HTTP_REDIRECT, $url);
            }
            $errno = $e instanceof ConnectException || $e instanceof RequestException
                ? (int) ($e->getHandlerContext()['errno'] ?? 0)
                : 0;

            throw HttpLimits::failure(
                self::reasonFor($errno),
                $url,
                $errno !== 0 ? 'cURL error ' . $errno : $e::class,
            );
        }
    }

    /** Buffer that aborts the transfer once the body passes the limit. */
    private static function boundedSink(bool &$tooLarge): FnStream
    {
        $buffer = Utils::streamFor(Utils::tryFopen('php://temp', 'w+'));
        $size = 0;

        return FnStream::decorate($buffer, [
            'write' => static function (string $chunk) use ($buffer, &$size, &$tooLarge): int {
                $size += strlen($chunk);
                if ($size > HttpLimits::MAX_BODY_BYTES) {
                    $tooLarge = true;

                    return 0; // a short write makes cURL stop
                }

                return $buffer->write($chunk);
            },
        ]);
    }

    private static function reasonFor(int $errno): string
    {
        return match ($errno) {
            CURLE_OPERATION_TIMEDOUT => TransportException::TIMEOUT,
            // Handshake, peer or host verification, certificate and CA bundle errors.
            35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91, 98 => TransportException::TLS,
            default => TransportException::CONNECT_FAILED,
        };
    }
}
