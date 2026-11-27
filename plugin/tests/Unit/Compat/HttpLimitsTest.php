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

use GlpiPlugin\Oidcsso\Compat\HttpLimits;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Limits and helpers shared by the HTTP adapters. */
final class HttpLimitsTest extends TestCase
{
    public function testTheLimitsAreThoseOfTheContract(): void
    {
        $this->assertSame(5.0, HttpLimits::CONNECT_TIMEOUT);
        $this->assertSame(10.0, HttpLimits::TOTAL_TIMEOUT);
        $this->assertSame(1048576, HttpLimits::MAX_BODY_BYTES);
        $this->assertSame(3, HttpLimits::MAX_REDIRECTS);
    }

    public function testTheSchemeOfAnAbsoluteHttpUrlIsReturnedInLowerCase(): void
    {
        $this->assertSame('http', HttpLimits::scheme('http://op.example.org'));
        $this->assertSame('https', HttpLimits::scheme('HTTPS://op.example.org:8443/a?b=c'));
    }

    /** @return iterable<string,array{string}> */
    public static function refusedUrls(): iterable
    {
        yield 'empty' => [''];
        yield 'relative' => ['/token'];
        yield 'no scheme' => ['//op.example.org/token'];
        yield 'file' => ['file:///etc/passwd'];
        yield 'ftp' => ['ftp://op.example.org/'];
        yield 'gopher' => ['gopher://op.example.org/'];
        yield 'data' => ['data:text/plain,x'];
        yield 'no host' => ['https:///token'];
        yield 'opaque' => ['https:op.example.org'];
        yield 'unparsable' => ['http://:80:x'];
    }

    #[DataProvider('refusedUrls')]
    public function testAnyOtherUrlIsRefused(string $url): void
    {
        try {
            HttpLimits::scheme($url);
            $this->fail('The URL was accepted.');
        } catch (TransportException $e) {
            $this->assertSame('connect_failed', $e->reason());
            $this->assertSame('HTTP request refused: not an absolute http or https URL.', $e->getMessage());
        }
    }

    public function testAFailureNamesTheHostOnly(): void
    {
        $e = HttpLimits::failure('tls', 'https://user:password@op.example.org:8443/path-marker?code=secret#frag', 'detail');

        $this->assertSame('tls', $e->reason());
        $this->assertSame('HTTP request to "op.example.org" failed: tls (detail)', $e->getMessage());
        $this->assertNull($e->getPrevious());
    }

    public function testAResponseKeepsStatusAndBodyAndLowersHeaderNames(): void
    {
        $response = HttpLimits::response(
            'https://op.example.org/',
            401,
            ['Content-Type' => ['application/json'], 'set-cookie' => ['a=1'], 'Set-Cookie' => ['b=2']],
            'body',
        );

        $this->assertSame(401, $response->status);
        $this->assertSame('body', $response->body);
        $this->assertSame(['content-type' => ['application/json'], 'set-cookie' => ['a=1', 'b=2']], $response->headers);
    }

    public function testABodyOfExactlyOneMebibyteIsAccepted(): void
    {
        $body = str_repeat('a', 1048576);

        $this->assertSame($body, HttpLimits::response('https://op.example.org/', 200, [], $body)->body);
    }

    public function testABodyAboveOneMebibyteIsRefused(): void
    {
        $this->expectException(TransportException::class);
        $this->expectExceptionMessage('too_large');

        HttpLimits::response('https://op.example.org/', 200, [], str_repeat('a', 1048577));
    }
}
