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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Compat;

use GlpiPlugin\Oidcsso\Compat\GuzzleHttpClient;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GuzzleHttp\Exception\ConnectException;
use GuzzleHttp\Exception\RequestException;
use GuzzleHttp\Psr7\Response;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\RequestInterface;

/**
 * GLPI 11 adapter with a simulated transport: options sent, proxy settings, limits and error
 * mapping. The real cURL transport is covered by Integration\Compat\HttpClientServerTest.
 */
final class GuzzleHttpClientTest extends TestCase
{
    private const URL = 'https://op.example.org/token';

    /** @var list<array{request:RequestInterface, options:array<string,mixed>}> */
    private array $sent = [];

    /** @var array<string,mixed> */
    private array $configuration;

    protected function setUp(): void
    {
        global $CFG_GLPI;

        if (!method_exists(\Toolbox::class, 'getGuzzleClient')) {
            $this->markTestSkipped('Toolbox::getGuzzleClient() is specific to GLPI 11.');
        }
        $this->configuration   = $CFG_GLPI;
        $CFG_GLPI['proxy_name'] = '';
    }

    protected function tearDown(): void
    {
        global $CFG_GLPI;

        if (isset($this->configuration)) {
            $CFG_GLPI = $this->configuration;
        }
    }

    /** Adapter answering from $script, one entry per request. */
    private function adapter(Response|\Closure ...$script): GuzzleHttpClient
    {
        $script = array_values($script);

        return new GuzzleHttpClient(function (RequestInterface $request, array $options) use (&$script) {
            $this->sent[] = ['request' => $request, 'options' => $options];
            $next = array_shift($script) ?? throw new \LogicException('Unexpected request.');
            if ($next instanceof \Closure) {
                $next = $next($request, $options);
            }
            if ($next instanceof \Throwable) {
                return \GuzzleHttp\Promise\Create::rejectionFor($next);
            }
            // Like a real transport, write the body to the sink.
            $options['sink']->write((string) $next->getBody());

            return \GuzzleHttp\Promise\Create::promiseFor($next);
        });
    }

    private function assertFails(string $reason, \Closure $call): TransportException
    {
        try {
            $call();
        } catch (TransportException $e) {
            $this->assertSame($reason, $e->reason(), $e->getMessage());
            return $e;
        }
        $this->fail("Expected a transport failure ($reason).");
    }

    public function testAGetVerifiesTlsAndCarriesTheLimits(): void
    {
        $response = $this->adapter(new Response(200, ['X-Test' => '1'], 'ok'))->get(self::URL, ['Accept' => 'application/json']);

        $this->assertSame([200, 'ok'], [$response->status, $response->body]);
        $this->assertSame(['1'], $response->headers['x-test']);
        ['request' => $request, 'options' => $options] = $this->sent[0];
        $this->assertSame('GET', $request->getMethod());
        $this->assertSame('application/json', $request->getHeaderLine('Accept'));
        $this->assertTrue($options['verify']);
        $this->assertFalse($options['http_errors']);
        $this->assertGreaterThan(9.0, $options['timeout']);
        $this->assertLessThanOrEqual(10.0, $options['timeout']);
        $this->assertSame(5.0, $options['connect_timeout']);
        $this->assertSame(3, $options['allow_redirects']['max']);
        $this->assertSame(['https'], $options['allow_redirects']['protocols']);
        $this->assertFalse($options['allow_redirects']['referer']);
        $this->assertArrayNotHasKey('proxy', $options);
    }

    public function testAPostIsFormEncodedAndRefusesRedirects(): void
    {
        $this->adapter(new Response(200))->postForm(self::URL, ['code' => 'a b&c'], ['Authorization' => 'Basic x']);

        ['request' => $request, 'options' => $options] = $this->sent[0];
        $this->assertSame('POST', $request->getMethod());
        $this->assertSame('application/x-www-form-urlencoded', $request->getHeaderLine('Content-Type'));
        $this->assertSame('code=a+b%26c', (string) $request->getBody());
        $this->assertSame('Basic x', $request->getHeaderLine('Authorization'));
        $this->assertFalse($options['allow_redirects']);
        $this->assertTrue($options['verify']);
    }

    /** @return iterable<string,array{int}> */
    public static function returnedStatuses(): iterable
    {
        foreach ([200, 204, 400, 401, 404, 500, 503] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('returnedStatuses')]
    public function testEveryStatusExceptRedirectsIsReturned(int $status): void
    {
        $adapter = $this->adapter(new Response($status), new Response($status));

        $this->assertSame($status, $adapter->get(self::URL)->status);
        $this->assertSame($status, $adapter->postForm(self::URL, [])->status);
    }

    /** @return iterable<string,array{int}> */
    public static function redirectStatuses(): iterable
    {
        foreach ([300, 301, 302, 303, 304, 307, 308] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('redirectStatuses')]
    public function testAPostIsNeverRedirected(int $status): void
    {
        $adapter = $this->adapter(new Response($status, ['Location' => 'https://op.example.org/next']));

        $this->assertFails('http_redirect', fn () => $adapter->postForm(self::URL, ['code' => 'x']));
        $this->assertCount(1, $this->sent);
    }

    public function testThreeRedirectsAreFollowedAndTheTimeLeftShrinks(): void
    {
        $next    = new Response(302, ['Location' => '/next']);
        $slow    = static function () use ($next): Response {
            usleep(200_000);
            return $next;
        };
        $adapter = $this->adapter($slow, $next, $next, new Response(200, [], 'end'));

        $this->assertSame('end', $adapter->get(self::URL)->body);
        $this->assertCount(4, $this->sent);
        $this->assertLessThanOrEqual($this->sent[0]['options']['timeout'] - 0.19, $this->sent[1]['options']['timeout']);
    }

    public function testAFourthRedirectIsRefused(): void
    {
        $adapter = $this->adapter(...array_fill(0, 4, new Response(302, ['Location' => '/again'])));

        $this->assertFails('http_redirect', fn () => $adapter->get(self::URL));
        $this->assertCount(4, $this->sent);
    }

    /** @return iterable<string,array{array<string,string>}> */
    public static function unusableRedirects(): iterable
    {
        yield 'to http' => [['Location' => 'http://op.example.org/']];
        yield 'to ftp' => [['Location' => 'ftp://op.example.org/']];
        yield 'to file' => [['Location' => 'file:///etc/passwd']];
        yield 'unparsable' => [['Location' => 'http://:80:x']];
        yield 'no Location' => [[]];
    }

    /** @param array<string,string> $headers */
    #[DataProvider('unusableRedirects')]
    public function testAnUnusableRedirectIsRefused(array $headers): void
    {
        $adapter = $this->adapter(new Response(302, $headers));

        $this->assertFails('http_redirect', fn () => $adapter->get(self::URL));
        $this->assertCount(1, $this->sent);
    }

    public function testAnInvalidUrlNeverReachesTheTransport(): void
    {
        $adapter = $this->adapter();

        $this->assertFails('connect_failed', fn () => $adapter->get('file:///etc/passwd'));
        $this->assertFails('connect_failed', fn () => $adapter->postForm('/token', []));
        $this->assertSame([], $this->sent);
    }

    public function testABodyOfExactlyOneMebibyteIsAccepted(): void
    {
        $body = str_repeat('a', 1048576);

        $this->assertSame($body, $this->adapter(new Response(200, [], $body))->get(self::URL)->body);
    }

    public function testABodyAboveOneMebibyteIsRefused(): void
    {
        $big     = new Response(200, [], str_repeat('a', 1048577));
        $adapter = $this->adapter($big, $big);

        $this->assertFails('too_large', fn () => $adapter->get(self::URL));
        $this->assertFails('too_large', fn () => $adapter->postForm(self::URL, []));
    }

    public function testTheSinkStopsTheTransferAtTheFirstByteTooMany(): void
    {
        $written = [];
        $adapter = $this->adapter(static function (RequestInterface $request, array $options) use (&$written): \Throwable {
            $written[] = $options['sink']->write(str_repeat('a', 1048576));
            $written[] = $options['sink']->write('b');

            return new RequestException('Failed writing received data', $request);
        });

        $this->assertFails('too_large', fn () => $adapter->get(self::URL));
        // A short write is what makes cURL abort.
        $this->assertSame([1048576, 0], $written);
    }

    public function testTheLimitAppliesToEachBodySeparately(): void
    {
        $half    = str_repeat('a', 700000);
        $adapter = $this->adapter(new Response(302, ['Location' => '/next'], $half), new Response(200, [], $half));

        $this->assertSame(700000, strlen($adapter->get(self::URL)->body));
    }

    /** @return iterable<string,array{int,string}> cURL error number, expected reason */
    public static function curlErrors(): iterable
    {
        yield 'timeout' => [28, 'timeout'];
        foreach ([35, 51, 53, 54, 58, 59, 60, 64, 66, 77, 80, 82, 83, 90, 91, 98] as $errno) {
            yield "TLS $errno" => [$errno, 'tls'];
        }
        foreach ([0, 5, 6, 7, 52, 56] as $errno) {
            yield "other $errno" => [$errno, 'connect_failed'];
        }
    }

    #[DataProvider('curlErrors')]
    public function testATransportErrorIsMappedToAReasonCode(int $errno, string $reason): void
    {
        $context = $errno === 0 ? [] : ['errno' => $errno];
        $adapter = $this->adapter(
            static fn (RequestInterface $r) => new ConnectException('failure', $r, null, $context),
            static fn (RequestInterface $r) => new RequestException('failure', $r, null, null, $context),
        );

        $this->assertFails($reason, fn () => $adapter->get(self::URL));
        $this->assertFails($reason, fn () => $adapter->postForm(self::URL, []));
    }

    public function testAFailureCarriesNoCredentialAndNoCause(): void
    {
        $adapter = $this->adapter(
            static fn (RequestInterface $r) => new ConnectException('secret-code secret-token', $r, null, ['errno' => 7]),
        );

        $e = $this->assertFails('connect_failed', fn () => $adapter->postForm(
            'https://op.example.org/token?q=secret-query',
            ['code' => 'secret-code'],
            ['Authorization' => 'Bearer secret-token'],
        ));

        $this->assertSame('HTTP request to "op.example.org" failed: connect_failed (cURL error 7)', $e->getMessage());
        $this->assertNull($e->getPrevious());
    }

    public function testTheGlpiProxyIsUsed(): void
    {
        global $CFG_GLPI;

        $CFG_GLPI = array_replace($CFG_GLPI, [
            'proxy_name' => 'proxy.example.org', 'proxy_port' => 3128, 'proxy_user' => '',
            'proxy_exclusions' => [\CronTask::class],
        ]);

        $this->adapter(new Response(200))->get(self::URL);

        $this->assertSame('http://proxy.example.org:3128', $this->sent[0]['options']['proxy']);
    }

    public function testTheProxyIsSkippedWhenAuthenticationIsExcluded(): void
    {
        global $CFG_GLPI;

        $CFG_GLPI = array_replace($CFG_GLPI, [
            'proxy_name' => 'proxy.example.org', 'proxy_port' => 3128, 'proxy_user' => '',
            'proxy_exclusions' => [\Auth::class],
        ]);

        $this->adapter(new Response(200))->get(self::URL);

        $this->assertArrayNotHasKey('proxy', $this->sent[0]['options']);
    }
}
