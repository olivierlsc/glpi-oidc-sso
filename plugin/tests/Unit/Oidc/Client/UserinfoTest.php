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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Oidc\Client;

use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UserinfoException;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\ExpectsReasons;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** UserInfo (OIDC Core §5.3.2): the subject must match, the ID token claims win. */
final class UserinfoTest extends TestCase
{
    use ExpectsReasons;

    public function testTheRequestCarriesTheAccessTokenAsBearer(): void
    {
        $op = new FakeOp();
        $op->http->json(FakeOp::USERINFO, ['sub' => 'user-1']);

        $op->login();

        $request = $op->http->last(FakeOp::USERINFO);
        $this->assertSame('GET', $request['method']);
        $this->assertSame('Bearer ' . FakeOp::ACCESS_TOKEN, $request['headers']['Authorization']);
        $this->assertSame('application/json', $request['headers']['Accept']);
    }

    public function testTheClaimsAreCompletedAndTheIdTokenWins(): void
    {
        $op = new FakeOp();
        $op->http->json(FakeOp::USERINFO, [
            'sub' => 'user-1', 'email' => 'userinfo@example.org', 'name' => 'Full Name', 'groups' => ['g1'], 'nonce' => 'attacker-nonce',
            'email_verified' => true,
        ]);

        $identity = $op->login(['email' => 'token@example.org'])->identity;

        $this->assertSame('token@example.org', $identity->claims['email'], 'The ID token claim wins');
        $this->assertSame('Full Name', $identity->claims['name']);
        $this->assertSame(['g1'], $identity->claims['groups']);
        $this->assertArrayNotHasKey('nonce', $identity->claims, 'A UserInfo nonce is dropped (ADR 014, 17)');
        $this->assertTrue($identity->claims['email_verified']);
        $this->assertTrue($identity->emailVerified, 'email_verified comes from the merged claims');
    }

    public function testNoRequestIsMadeWithoutAUserinfoEndpoint(): void
    {
        $op = new FakeOp(['userinfo_endpoint' => null]);

        $op->login();

        $this->assertSame(0, $op->http->count(FakeOp::USERINFO));
    }

    public function testAnotherSubjectFailsTheWholeLogin(): void
    {
        foreach (['user-2', 'USER-1', 'user-1 ', ''] as $sub) {
            $op = new FakeOp();
            $op->http->json(FakeOp::USERINFO, ['sub' => $sub, 'email' => 'x@example.org']);

            $this->assertReason(UserinfoException::class, 'userinfo_sub_mismatch', fn () => $op->login());
        }
    }

    /** @return iterable<string,array{string}> */
    public static function invalidBodies(): iterable
    {
        yield 'no subject' => ['{"email":"x@example.org"}'];
        yield 'subject as integer' => ['{"sub":1}'];
        yield 'subject as list' => ['{"sub":["user-1"]}'];
        yield 'subject null' => ['{"sub":null}'];
        yield 'array' => ['[]'];
        yield 'list of objects' => ['[{"sub":"user-1"}]'];
        yield 'text' => ['user-1'];
        yield 'empty' => [''];
        yield 'truncated' => ['{"sub":"user-1"'];
    }

    #[DataProvider('invalidBodies')]
    public function testAnInvalidBodyFailsTheLogin(string $body): void
    {
        $op = new FakeOp();
        $op->http->json(FakeOp::USERINFO, $body);

        $this->assertReason(UserinfoException::class, 'userinfo_invalid', fn () => $op->login());
    }

    public function testASignedUserinfoResponseIsOutOfScope(): void
    {
        $op = new FakeOp();
        $op->http->route(FakeOp::USERINFO, static fn (): HttpResponse => new HttpResponse(200, ['content-type' => ['application/jwt; charset=UTF-8']], 'a.b.c'));

        $this->assertReason(UserinfoException::class, 'userinfo_invalid', fn () => $op->login());
    }

    /** @return iterable<string,array{int}> */
    public static function failingStatuses(): iterable
    {
        foreach ([204, 400, 401, 403, 404, 500, 503] as $status) {
            yield (string) $status => [$status];
        }
    }

    #[DataProvider('failingStatuses')]
    public function testAStatusOtherThan200FailsTheLogin(int $status): void
    {
        $op = new FakeOp();
        $op->http->json(FakeOp::USERINFO, ['sub' => 'user-1'], $status);

        $this->assertReason(UserinfoException::class, 'userinfo_http_error', fn () => $op->login());
    }

    public function testAnOpThatIsDownFailsTheLogin(): void
    {
        foreach ([TransportException::TIMEOUT, TransportException::CONNECT_FAILED, TransportException::TOO_LARGE] as $reason) {
            $op = new FakeOp();
            $op->http->fail(FakeOp::USERINFO, $reason);

            $this->assertReason(TransportException::class, $reason, fn () => $op->login());
        }
    }

    public function testAnAccessTokenIsNotLoggedWhenUserinfoFails(): void
    {
        $op = new FakeOp();
        $op->http->json(FakeOp::USERINFO, [], 401);

        try {
            $op->login();
        } catch (UserinfoException) {
        }

        $this->assertStringNotContainsString(FakeOp::ACCESS_TOKEN, $op->logger->text());
        $this->assertStringContainsString('401', $op->logger->text());
    }
}
