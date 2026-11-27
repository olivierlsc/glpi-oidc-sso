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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Compat;

use GlpiPlugin\Oidcsso\Compat\CompatFactory;
use GlpiPlugin\Oidcsso\Compat\GuzzleHttpClient;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * HTTP client of the running GLPI version against servers started on 127.0.0.1: real transport,
 * redirects, size and time limits, TLS verification. No database access.
 */
final class HttpClientServerTest extends TestCase
{
    /** @var list<resource> */
    private static array $processes = [];

    private static string $base;

    public static function setUpBeforeClass(): void
    {
        self::$base = self::startWebServer();
    }

    public static function tearDownAfterClass(): void
    {
        foreach (self::$processes as $process) {
            proc_terminate($process, 9);
            proc_close($process);
        }
        self::$processes = [];
    }

    private static function freePort(): int
    {
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        $name   = (string) stream_socket_get_name($socket, false);
        fclose($socket);

        return (int) substr($name, strrpos($name, ':') + 1);
    }

    /** @return string base URL of a new server (single threaded: a slow request blocks it) */
    private static function startWebServer(): string
    {
        $port    = self::freePort();
        $process = proc_open(
            [PHP_BINARY, '-S', "127.0.0.1:$port", dirname(__DIR__, 2) . '/Fixtures/http_router.php'],
            [['file', '/dev/null', 'r'], ['file', '/dev/null', 'w'], ['file', '/dev/null', 'w']],
            $pipes,
        );
        self::assertIsResource($process);
        self::$processes[] = $process;
        for ($attempt = 0; $attempt < 100; ++$attempt) {
            $connection = @fsockopen('127.0.0.1', $port);
            if ($connection !== false) {
                fclose($connection);
                return "http://127.0.0.1:$port";
            }
            usleep(50_000);
        }
        self::fail('The local test server did not start.');
    }

    private function client(): HttpClient
    {
        return CompatFactory::get()->httpClient();
    }

    /** @return array<string,mixed> */
    private function json(HttpResponse $response): array
    {
        $this->assertSame(200, $response->status);

        return json_decode($response->body, true, 16, JSON_THROW_ON_ERROR);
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

    public function testAGetAndAFormPostReachTheServer(): void
    {
        $response = $this->client()->get(self::$base . '/echo', ['Authorization' => 'Bearer t']);
        $this->assertSame(['yes'], $response->headers['x-mixed-case']);
        $this->assertSame(['GET', 'Bearer t'], [$this->json($response)['method'], $this->json($response)['authorization']]);

        $seen = $this->json($this->client()->postForm(self::$base . '/echo', ['code' => 'a b&c=d']));
        $this->assertSame('POST', $seen['method']);
        $this->assertSame('application/x-www-form-urlencoded', $seen['content_type']);
        $this->assertSame(['code' => 'a b&c=d'], $seen['post']);
    }

    /** @return iterable<string,array{int}> */
    public static function errorStatuses(): iterable
    {
        foreach ([400, 401, 404, 500, 503] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('errorStatuses')]
    public function testAnErrorStatusIsReturnedWithItsBody(int $status): void
    {
        $url = self::$base . '/status?code=' . $status;

        foreach ([$this->client()->get($url), $this->client()->postForm($url, [])] as $response) {
            $this->assertSame([$status, '{"error":"x"}'], [$response->status, $response->body]);
        }
    }

    public function testThreeRedirectsAreFollowedOnTheSameOrigin(): void
    {
        $seen = $this->json($this->client()->get(self::$base . '/redirect?n=3', ['Authorization' => 'Bearer t']));

        $this->assertSame('Bearer t', $seen['authorization']);
        $this->assertNull($seen['referer']);
    }

    public function testCredentialsDoNotFollowARedirectToAnotherHost(): void
    {
        $seen = $this->json($this->client()->get(
            self::$base . '/cross-host',
            ['Authorization' => 'Bearer t', 'Cookie' => 'a=1'],
        ));

        $this->assertNull($seen['authorization']);
        $this->assertNull($seen['cookie']);
    }

    /** @return iterable<string,array{string}> */
    public static function refusedRedirects(): iterable
    {
        yield 'four redirects' => ['/redirect?n=4'];
        yield 'scheme change' => ['/scheme-change'];
        yield 'ftp target' => ['/ftp'];
        yield 'no Location' => ['/no-location'];
        yield 'invalid Location' => ['/bad-location'];
    }

    #[DataProvider('refusedRedirects')]
    public function testAGetRefusesTheRedirect(string $path): void
    {
        $this->assertFails('http_redirect', fn () => $this->client()->get(self::$base . $path));
    }

    /** @return iterable<string,array{int}> */
    public static function redirectStatuses(): iterable
    {
        foreach ([301, 302, 303, 307, 308] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('redirectStatuses')]
    public function testAPostIsNeverRedirected(int $status): void
    {
        $this->assertFails(
            'http_redirect',
            fn () => $this->client()->postForm(self::$base . "/redirect?n=1&code=$status", ['code' => 'x']),
        );
    }

    public function testABodyOfExactlyOneMebibyteIsAccepted(): void
    {
        $this->assertSame(1048576, strlen($this->client()->get(self::$base . '/size?bytes=1048576')->body));
    }

    /** @return iterable<string,array{string}> */
    public static function oversizedBodies(): iterable
    {
        yield 'one byte too many' => ['/size?bytes=1048577'];
        yield 'without Content-Length' => ['/chunked'];
        yield 'error status' => ['/size?bytes=3000000'];
    }

    #[DataProvider('oversizedBodies')]
    public function testAnOversizedBodyIsRefused(string $path): void
    {
        $this->assertFails('too_large', fn () => $this->client()->get(self::$base . $path));
        $this->assertFails('too_large', fn () => $this->client()->postForm(self::$base . $path, []));
    }

    public function testTheLimitAppliesToTheDecodedBody(): void
    {
        if (!$this->client() instanceof GuzzleHttpClient) {
            $this->markTestSkipped('The GLPI 12 adapter asks for an uncompressed body.');
        }

        $this->assertFails('too_large', fn () => $this->client()->get(self::$base . '/gzip'));
    }

    public function testTheBodiesOfRedirectsAreNotAddedUp(): void
    {
        $this->assertSame(700000, strlen($this->client()->get(self::$base . '/big-redirect')->body));
    }

    public function testARefusedConnectionIsReported(): void
    {
        $port = self::freePort();

        $this->assertFails('connect_failed', fn () => $this->client()->get("http://127.0.0.1:$port/"));
    }

    public function testAnUnresolvableHostIsReported(): void
    {
        $this->assertFails('connect_failed', fn () => $this->client()->get('http://op.invalid/'));
    }

    public function testAnUntrustedCertificateIsRefused(): void
    {
        $port    = self::freePort();
        $process = proc_open(
            [PHP_BINARY, dirname(__DIR__, 2) . '/Fixtures/tls_server.php', (string) $port],
            [['file', '/dev/null', 'r'], ['pipe', 'w'], ['file', '/dev/null', 'w']],
            $pipes,
        );
        $this->assertIsResource($process);
        self::$processes[] = $process;
        $this->assertSame("ready\n", fgets($pipes[1]));

        $this->assertFails('tls', fn () => $this->client()->get("https://127.0.0.1:$port/"));
        fclose($pipes[1]);
    }

    /** @return iterable<string,array{string}> */
    public static function slowAnswers(): iterable
    {
        yield 'one slow response' => ['/slow'];
        yield 'redirects adding up' => ['/slow-chain?n=3'];
    }

    /** Takes about ten seconds per case. */
    #[DataProvider('slowAnswers')]
    public function testTheWholeExchangeIsLimitedToTenSeconds(string $path): void
    {
        $base  = self::startWebServer();
        $start = microtime(true);

        $this->assertFails('timeout', fn () => $this->client()->get($base . $path));

        $elapsed = microtime(true) - $start;
        $this->assertGreaterThan(9.0, $elapsed);
        $this->assertLessThan(11.5, $elapsed);
    }
}
