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

use GlpiPlugin\Oidcsso\Compat\CoreHttpClient;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Tests\Fixtures\FakeCoreClient;
use GlpiPlugin\Oidcsso\Tests\Fixtures\FakeCoreResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Contracts\HttpClient\Exception\TimeoutExceptionInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;

/**
 * GLPI 12 adapter against a simulated core client: options sent, redirects, limits and error
 * mapping. The real Glpi\Toolbox\HttpClient and Symfony transport are not exercised here.
 */
final class CoreHttpClientTest extends TestCase
{
    private const URL = 'https://op.example.org/token';

    public static function setUpBeforeClass(): void
    {
        require_once __DIR__ . '/../../Fixtures/symfony_http_contracts.php';
    }

    private function adapter(FakeCoreClient $client): CoreHttpClient
    {
        return new CoreHttpClient(static fn (): object => $client);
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

    public function testTheRequestCarriesTheLimitsAndVerifiesTls(): void
    {
        $client = new FakeCoreClient(new FakeCoreResponse(200, 'ok', ['X-Test' => ['1']]));

        $response = $this->adapter($client)->get(self::URL, ['Accept' => 'application/json']);

        $this->assertSame([200, 'ok', ['x-test' => ['1']]], [$response->status, $response->body, $response->headers]);
        $this->assertCount(1, $client->requests);
        ['method' => $method, 'url' => $url, 'options' => $options] = $client->requests[0];
        $this->assertSame(['GET', self::URL], [$method, $url]);
        $this->assertTrue($options['verify_peer']);
        $this->assertTrue($options['verify_host']);
        $this->assertSame(0, $options['max_redirects']);
        $this->assertGreaterThan(9.0, $options['timeout']);
        $this->assertLessThanOrEqual(10.0, $options['timeout']);
        $this->assertSame($options['timeout'], $options['max_duration']);
        $this->assertSame(5.0, $options['max_connect_duration']);
        $this->assertSame(['Accept' => 'application/json', 'Accept-Encoding' => 'identity'], $options['headers']);
        $this->assertArrayNotHasKey('body', $options);
    }

    public function testAFormIsSentAsTheBodyOfAPost(): void
    {
        $client = new FakeCoreClient(new FakeCoreResponse(200));
        $form   = ['grant_type' => 'authorization_code', 'code' => 'a b&c'];

        $this->adapter($client)->postForm(self::URL, $form, ['Authorization' => 'Basic x']);

        $this->assertSame('POST', $client->requests[0]['method']);
        $this->assertSame($form, $client->requests[0]['options']['body']);
        $this->assertSame('Basic x', $client->requests[0]['options']['headers']['Authorization']);
        $this->assertSame(0, $client->requests[0]['options']['max_redirects']);
    }

    /** @return iterable<string,array{int}> */
    public static function returnedStatuses(): iterable
    {
        foreach ([200, 201, 204, 400, 401, 403, 404, 500, 503] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('returnedStatuses')]
    public function testEveryStatusExceptRedirectsIsReturned(int $status): void
    {
        $client = new FakeCoreClient(new FakeCoreResponse($status, 'b'), new FakeCoreResponse($status, 'b'));

        $this->assertSame($status, $this->adapter($client)->get(self::URL)->status);
        $this->assertSame($status, $this->adapter($client)->postForm(self::URL, [])->status);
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
        $client = new FakeCoreClient(FakeCoreResponse::redirect('https://op.example.org/elsewhere', $status));

        $this->assertFails('http_redirect', fn () => $this->adapter($client)->postForm(self::URL, ['code' => 'x']));
        $this->assertCount(1, $client->requests, 'The form must not be sent a second time');
    }

    public function testThreeRedirectsAreFollowed(): void
    {
        $client = new FakeCoreClient(
            FakeCoreResponse::redirect('https://op.example.org/1', 301),
            FakeCoreResponse::redirect('https://op.example.org/2', 307),
            FakeCoreResponse::redirect('https://op.example.org/3', 308),
            new FakeCoreResponse(200, 'end'),
        );

        $this->assertSame('end', $this->adapter($client)->get(self::URL)->body);
        $this->assertSame(
            [self::URL, 'https://op.example.org/1', 'https://op.example.org/2', 'https://op.example.org/3'],
            array_column($client->requests, 'url'),
        );
    }

    public function testAFourthRedirectIsRefusedAndNotFollowed(): void
    {
        $client = new FakeCoreClient(...array_fill(0, 4, FakeCoreResponse::redirect('https://op.example.org/again')));

        $this->assertFails('http_redirect', fn () => $this->adapter($client)->get(self::URL));
        $this->assertCount(4, $client->requests);
    }

    /** @return iterable<string,array{?string}> */
    public static function unusableRedirects(): iterable
    {
        yield 'to http' => ['http://op.example.org/'];
        yield 'to ftp' => ['ftp://op.example.org/'];
        yield 'to file' => ['file:///etc/passwd'];
        yield 'without host' => ['https:///path'];
        yield 'unparsable' => ['https://:443:x'];
        yield 'relative, unresolved' => ['/path'];
        yield 'empty' => [''];
        yield 'no Location' => [null];
    }

    #[DataProvider('unusableRedirects')]
    public function testAnUnusableRedirectIsRefused(?string $target): void
    {
        $client = new FakeCoreClient(FakeCoreResponse::redirect($target));

        $this->assertFails('http_redirect', fn () => $this->adapter($client)->get(self::URL));
        $this->assertCount(1, $client->requests);
    }

    public function testAnHttpRequestCannotBeRedirectedToHttps(): void
    {
        $client = new FakeCoreClient(FakeCoreResponse::redirect('https://op.example.org/'));

        $this->assertFails('http_redirect', fn () => $this->adapter($client)->get('http://op.example.org/'));
    }

    /** @return iterable<string,array{string}> */
    public static function otherOrigins(): iterable
    {
        yield 'host' => ['https://other.example.org/token'];
        yield 'subdomain' => ['https://sub.op.example.org/token'];
        yield 'port' => ['https://op.example.org:8443/token'];
    }

    #[DataProvider('otherOrigins')]
    public function testCredentialsDoNotFollowARedirectToAnotherOrigin(string $target): void
    {
        // The last hop returns to the first origin: dropped credentials must not come back.
        $client = new FakeCoreClient(
            FakeCoreResponse::redirect($target),
            FakeCoreResponse::redirect(self::URL),
            new FakeCoreResponse(200),
        );

        $this->adapter($client)->get(self::URL, [
            'authorization' => 'Bearer secret', 'COOKIE' => 'a=1', 'Proxy-Authorization' => 'Basic x', 'Accept' => 'a/b',
        ]);

        foreach ([1, 2] as $hop) {
            $this->assertSame(['Accept' => 'a/b', 'Accept-Encoding' => 'identity'], $client->requests[$hop]['options']['headers']);
        }
    }

    public function testCredentialsFollowARedirectOnTheSameOrigin(): void
    {
        $client = new FakeCoreClient(
            FakeCoreResponse::redirect('https://OP.example.org:443/next'),
            new FakeCoreResponse(200),
        );

        $this->adapter($client)->get(self::URL, ['Authorization' => 'Bearer secret']);

        $this->assertSame('Bearer secret', $client->requests[1]['options']['headers']['Authorization']);
    }

    public function testAnInvalidUrlNeverReachesTheClient(): void
    {
        $adapter = new CoreHttpClient(fn (): object => $this->fail('No client must be built.'));

        $this->assertFails('connect_failed', fn () => $adapter->get('file:///etc/passwd'));
        $this->assertFails('connect_failed', fn () => $adapter->postForm('/token', []));
    }

    public function testTheBodyLimitIsOneMebibyte(): void
    {
        $client = new FakeCoreClient(
            new FakeCoreResponse(200, str_repeat('a', 1048576)),
            new FakeCoreResponse(200, str_repeat('a', 1048577)),
            new FakeCoreResponse(500, str_repeat('a', 1048577)),
        );
        $adapter = $this->adapter($client);

        $this->assertSame(1048576, strlen($adapter->get(self::URL)->body));
        $this->assertFails('too_large', fn () => $adapter->get(self::URL));
        $this->assertFails('too_large', fn () => $adapter->postForm(self::URL, []));
    }

    /** @return iterable<string,array{int,int}> downloaded bytes, announced size */
    public static function oversizedProgress(): iterable
    {
        yield 'received' => [1048577, 0];
        yield 'announced' => [0, 1048577];
    }

    #[DataProvider('oversizedProgress')]
    public function testTheTransferIsAbortedAsSoonAsItPassesTheLimit(int $downloaded, int $expected): void
    {
        $client = new FakeCoreClient(static function (array $options) use ($downloaded, $expected): FakeCoreResponse {
            $options['on_progress'](1048576, 1048576); // at the limit: must not abort
            try {
                $options['on_progress']($downloaded, $expected);
            } catch (\LengthException) {
                // Symfony reports an exception of the callback as a transport error.
                throw new class ('aborted by callback') extends \RuntimeException implements TransportExceptionInterface {};
            }

            return new FakeCoreResponse(200);
        });

        $this->assertFails('too_large', fn () => $this->adapter($client)->get(self::URL));
    }

    /** @return iterable<string,array{string,string}> Symfony message, expected reason */
    public static function transportErrors(): iterable
    {
        // The wording follows Symfony CurlResponse: '<curl error> for "<url>".'
        $for = ' for "https://op.example.org/token".';
        yield 'timeout' => ['Operation timed out after 5000 milliseconds' . $for, 'timeout'];
        yield 'idle timeout' => ['Idle timeout reached' . $for, 'timeout'];
        yield 'certificate' => ['SSL certificate problem: self-signed certificate' . $for, 'tls'];
        yield 'handshake' => ['TLS connect error: unexpected eof' . $for, 'tls'];
        yield 'DNS' => ['Could not resolve host: op.example.org' . $for, 'connect_failed'];
        yield 'refused' => ['Failed to connect to op.example.org port 443: Connection refused' . $for, 'connect_failed'];
        yield 'private network' => ['IP "10.0.0.1" is blocked' . $for, 'connect_failed'];
        // The URL quoted in the message says nothing about the kind of failure.
        yield 'DNS failure of a host named tls' => [
            'Could not resolve host: tls.example.org for "https://tls.example.org/token".',
            'connect_failed',
        ];
        yield 'refused connection, URL containing timeout' => [
            'Failed to connect to op.example.org port 443: Connection refused for "https://op.example.org/timeout/token".',
            'connect_failed',
        ];
    }

    #[DataProvider('transportErrors')]
    public function testATransportErrorIsMappedToAReasonCode(string $message, string $reason): void
    {
        $client = new FakeCoreClient(static function () use ($message): never {
            throw new class ($message) extends \RuntimeException implements TransportExceptionInterface {};
        });

        $this->assertFails($reason, fn () => $this->adapter($client)->get(self::URL));
    }

    public function testATimeoutExceptionIsATimeoutWhateverItsMessage(): void
    {
        $client = new FakeCoreClient(static function (): never {
            throw new class ('stopped') extends \RuntimeException implements TimeoutExceptionInterface {};
        });

        $this->assertFails('timeout', fn () => $this->adapter($client)->get(self::URL));
    }

    public function testAnyOtherErrorIsAConnectionFailure(): void
    {
        $client = new FakeCoreClient(static function (): never {
            throw new \RuntimeException('SSL timeout wording from an unrelated error');
        });

        $this->assertFails('connect_failed', fn () => $this->adapter($client)->get(self::URL));
    }

    public function testAFailureCarriesNoCredentialAndNoCause(): void
    {
        $client = new FakeCoreClient(static function (): never {
            throw new class ('refused: secret-code Bearer secret-token') extends \RuntimeException implements TransportExceptionInterface {};
        });

        $e = $this->assertFails('connect_failed', fn () => $this->adapter($client)->postForm(
            'https://op.example.org/token?q=secret-query',
            ['code' => 'secret-code'],
            ['Authorization' => 'Bearer secret-token'],
        ));

        $this->assertStringContainsString('"op.example.org"', $e->getMessage());
        $this->assertStringNotContainsString('secret', $e->getMessage());
        $this->assertNull($e->getPrevious());
    }

    public function testTheTimeLeftShrinksFromOneHopToTheNext(): void
    {
        $client = new FakeCoreClient(
            static function (): FakeCoreResponse {
                usleep(300_000);
                return FakeCoreResponse::redirect('https://op.example.org/next');
            },
            new FakeCoreResponse(200),
        );

        $this->adapter($client)->get(self::URL);

        [$first, $second] = array_column($client->requests, 'options');
        $this->assertLessThanOrEqual($first['timeout'] - 0.29, $second['timeout']);
        $this->assertSame($second['timeout'], $second['max_duration']);
    }

    /** Takes ten seconds: the adapter reads the system clock. */
    public function testNoRequestIsSentOnceTheTotalTimeIsSpent(): void
    {
        $client = new FakeCoreClient(static function (): FakeCoreResponse {
            usleep(10_050_000);
            return FakeCoreResponse::redirect('https://op.example.org/next');
        });

        $this->assertFails('timeout', fn () => $this->adapter($client)->get(self::URL));
        $this->assertCount(1, $client->requests);
    }
}
