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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Identity;

use GlpiPlugin\Oidcsso\Identity\LoginService;
use GlpiPlugin\Oidcsso\Identity\ReAuthService;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Identity\FakePolicies;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use PHPUnit\Framework\Attributes\DataProvider;

/** ReAuthService: re-authentication through the provider on GLPI 12 (ADR 007). */
final class ReAuthServiceTest extends SessionTestCase
{
    private FakeOp $op;

    private ReAuthService $reauth;

    private \User $user;

    protected function setUp(): void
    {
        parent::setUp();
        $this->op     = new FakeOp();
        $this->reauth = new ReAuthService($this->op->client, $this->op->resolver(), $this->policies, $this->clock, $this->logger);
        $this->user   = $this->loginUser(['name' => self::unique('alice')]);
        $this->openSessionFor($this->user, 'sub-1', 'sid-1', $this->clock->time - 600);
    }

    private function usersId(): int
    {
        return (int) $this->user->getID();
    }

    /** Result of a re-authentication flow started by the user in session. */
    private function reauthResult(?int $authTime, string $subject = 'sub-1', ?string $sid = 'sid-2', array $flow = []): AuthenticationResult
    {
        $flow += [
            'providerId' => self::PROVIDER_ID, 'purpose' => FlowPurpose::ReAuth, 'usersId' => $this->usersId(), 'expectedSubject' => 'sub-1',
            'createdAt' => $this->clock->time - 20,
        ];
        $identity = new VerifiedIdentity(self::PROVIDER_ID, self::ISSUER, $subject, ['sub' => $subject], false, $authTime, $sid, null, [], $this->clock->time + 300);

        return new AuthenticationResult(
            new AuthorizationFlow($flow['providerId'], 'nonce', 'verifier', $flow['purpose'], '', $flow['usersId'], $flow['expectedSubject'], 0, $flow['createdAt'], $flow['createdAt'] + 600),
            $identity,
            'new.id.token',
        );
    }

    // --- availability --------------------------------------------------------------------------

    public function testTheStrategyIsAvailableForTheOidcUserInSession(): void
    {
        $this->assertTrue($this->reauth->isAvailable($this->usersId()));
    }

    public function testItIsNotAvailableForAnotherUser(): void
    {
        $this->assertFalse($this->reauth->isAvailable($this->usersId() + 1));
        $this->assertFalse($this->reauth->isAvailable(0));
    }

    public function testItIsNotAvailableWhenTheProviderDisablesIt(): void
    {
        $this->policies->policies[self::PROVIDER_ID] = $this->policy(['reauthEnabled' => false]);

        $this->assertFalse($this->reauth->isAvailable($this->usersId()));
    }

    public function testItIsNotAvailableWhenTheProviderIsInactiveOrGone(): void
    {
        $this->policies->policies = [];

        $this->assertFalse($this->reauth->isAvailable($this->usersId()));
    }

    public function testItIsNotAvailableWhenTheUserIsNoLongerLinkedToTheIdentity(): void
    {
        global $DB;

        $DB->delete(Schema::IDENTITIES, [new \Glpi\DBAL\QueryExpression('true')]);

        $this->assertFalse($this->reauth->isAvailable($this->usersId()));
    }

    public function testItIsNotAvailableWhenTheIdentityIsLinkedToAnotherUser(): void
    {
        global $DB;

        $DB->update(Schema::IDENTITIES, ['users_id' => $this->usersId() + 1], [new \Glpi\DBAL\QueryExpression('true')]);

        $this->assertFalse($this->reauth->isAvailable($this->usersId()));
    }

    /** @return iterable<string,array{\Closure():mixed}> */
    public static function brokenSessionData(): iterable
    {
        yield 'no OIDC data' => [static fn () => null];
        yield 'not an array' => [static fn () => 'junk'];
        yield 'provider as string' => [static fn () => ['provider_id' => '7', 'issuer' => 'https://op.example.org', 'sub' => 'sub-1', 'session_ref' => 'x']];
        yield 'no issuer' => [static fn () => ['provider_id' => 7, 'sub' => 'sub-1', 'session_ref' => 'x']];
        yield 'subject as integer' => [static fn () => ['provider_id' => 7, 'issuer' => 'https://op.example.org', 'sub' => 1, 'session_ref' => 'x']];
        yield 'no reference' => [static fn () => ['provider_id' => 7, 'issuer' => 'https://op.example.org', 'sub' => 'sub-1']];
    }

    /** @param \Closure():mixed $data */
    #[DataProvider('brokenSessionData')]
    public function testItIsNotAvailableWithoutUsableOidcData(\Closure $data): void
    {
        $value = $data();
        if ($value === null) {
            unset($_SESSION[LoginService::SESSION_KEY]);
        } else {
            $_SESSION[LoginService::SESSION_KEY] = $value;
        }

        $this->assertFalse($this->reauth->isAvailable($this->usersId()));
    }

    /** U2 (ADR 015): after an impersonation the session was rebuilt by the core, without our data. */
    public function testAfterAnImpersonationTheOidcDataIsGoneAndTheStrategyIsUnavailable(): void
    {
        // The impersonator: an administrator logged in through the provider.
        $admin = $this->user(['name' => self::unique('root')], [], $this->profileId('Super-Admin'));
        $this->openSessionFor($admin, 'sub-admin', 'sid-admin');
        $target = $this->loginUser(['name' => self::unique('target')]);
        $this->assertArrayHasKey(LoginService::SESSION_KEY, $_SESSION);
        $this->assertTrue($this->reauth->isAvailable((int) $admin->getID()));

        $started = \Session::startImpersonating((int) $target->getID());

        $this->assertTrue($started, 'Precondition: the impersonation started');
        $this->assertSame((int) $target->getID(), (int) \Session::getLoginUserID());
        $this->assertArrayNotHasKey(LoginService::SESSION_KEY, $_SESSION, 'Session::init() dropped the OIDC data');
        $this->assertFalse($this->reauth->isAvailable((int) $target->getID()));
        $this->assertFalse($this->reauth->isAvailable((int) $admin->getID()));
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS, ['users_id' => $target->getID()]));
    }

    public function testTheLogoutServiceIgnoresAnImpersonatedSession(): void
    {
        $admin  = $this->user(['name' => self::unique('root')], [], $this->profileId('Super-Admin'));
        $this->openSessionFor($admin, 'sub-admin', 'sid-admin');
        $target = $this->loginUser();
        \Session::startImpersonating((int) $target->getID());
        $logout = new \GlpiPlugin\Oidcsso\Identity\LogoutService($this->registry, $this->op->client, $this->op->resolver(), $this->policies, $this->compat, $this->logger);

        $logout->prepareCoreLogout();
        $logout->enforceRevocation();

        $this->assertNull($this->compat->logoutUrl, 'No RP-initiated logout after an impersonation');
        $this->assertTrue($this->sessionIsOpen(), 'The local logout is the core one');
    }

    // --- start ---------------------------------------------------------------------------------

    public function testStartAsksTheProviderToAuthenticateTheUserAgain(): void
    {
        $url = $this->reauth->start($this->usersId());

        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
        $this->assertStringStartsWith(FakeOp::AUTHORIZATION . '?', $url);
        $this->assertSame(['login', '0'], [$query['prompt'], $query['max_age']]);
        $flow = $this->op->flows->flows[hash('sha256', $query['state'])];
        $this->assertSame([FlowPurpose::ReAuth, $this->usersId(), 'sub-1', 0], [$flow->purpose, $flow->usersId, $flow->expectedSubject, $flow->maxAge]);
        $this->assertSame('', $flow->returnTo);
    }

    public function testStartIsAProgrammingErrorWhenTheStrategyIsUnavailable(): void
    {
        $this->expectException(\LogicException::class);

        $this->reauth->start($this->usersId() + 1);
    }

    public function testStartReportsAProviderThatIsDown(): void
    {
        $this->op->http->fail(FakeOp::DISCOVERY);

        $this->expectException(TransportException::class);

        $this->reauth->start($this->usersId());
    }

    // --- complete ------------------------------------------------------------------------------

    public function testAFreshAuthenticationOfTheSameSubjectIsAccepted(): void
    {
        $reference = $_SESSION[LoginService::SESSION_KEY]['session_ref'];
        $authTime  = $this->clock->time - 2;

        $this->assertTrue($this->reauth->complete($this->reauthResult($authTime)));

        $data = $_SESSION[LoginService::SESSION_KEY];
        $this->assertSame([$authTime, 'new.id.token', 'sid-2'], [$data['auth_time'], $data['id_token'], $data['sid']]);
        $this->assertSame($reference, $data['session_ref']);
        $this->assertSame((int) $this->user->getID(), (int) \Session::getLoginUserID());
        global $DB;
        $row = $DB->request(['FROM' => Schema::SESSIONS, 'WHERE' => ['session_ref' => hash('sha256', $reference)]])->current();
        $this->assertSame(hash('sha256', 'sid-2'), $row['sid_hash'], 'A back-channel logout by the new sid still finds the session');
    }

    public function testAnAuthenticationWithoutNewSidKeepsTheSid(): void
    {
        $this->assertTrue($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-1', null)));

        $this->assertSame('sid-1', $_SESSION[LoginService::SESSION_KEY]['sid']);
    }

    /** @return iterable<string,array{int,bool}> auth_time offset from the start of the flow, accepted */
    public static function authTimes(): iterable
    {
        yield 'at the start of the flow' => [0, true];
        yield 'just inside the skew before the start' => [-60, true];
        yield 'before the start of the flow' => [-61, false];
        yield 'long ago (the old authentication)' => [-600, false];
        yield 'now' => [20, true];
        yield 'just inside the skew in the future' => [80, true];
        yield 'in the future' => [81, false];
    }

    #[DataProvider('authTimes')]
    public function testTheAuthenticationMustBeFreshWithinTheClockSkew(int $offset, bool $accepted): void
    {
        $before   = $_SESSION[LoginService::SESSION_KEY];
        $authTime = ($this->clock->time - 20) + $offset;

        $this->assertSame($accepted, $this->reauth->complete($this->reauthResult($authTime)));

        if (!$accepted) {
            $this->assertSame($before, $_SESSION[LoginService::SESSION_KEY], 'The session is left untouched');
        }
    }

    public function testAnAuthenticationWithoutAuthTimeIsRefused(): void
    {
        $this->assertFalse($this->reauth->complete($this->reauthResult(null)));
    }

    public function testAnotherSubjectIsRefused(): void
    {
        $before = $_SESSION[LoginService::SESSION_KEY];

        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-other')));
        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-other', 'sid-2', ['expectedSubject' => 'sub-other'])));
        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-1', 'sid-2', ['expectedSubject' => null])));
        $this->assertSame($before, $_SESSION[LoginService::SESSION_KEY]);
    }

    public function testAFlowStartedByAnotherUserOrForAnotherPurposeIsRefused(): void
    {
        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-1', 'sid-2', ['usersId' => $this->usersId() + 1])));
        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-1', 'sid-2', ['usersId' => null])));
        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-1', 'sid-2', ['purpose' => FlowPurpose::Login])));
    }

    public function testAnotherProviderOrIssuerIsRefused(): void
    {
        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time, 'sub-1', 'sid-2', ['providerId' => 8])));

        $identity = new VerifiedIdentity(self::PROVIDER_ID, 'https://other-op.example.org', 'sub-1', [], false, $this->clock->time, null, null, [], $this->clock->time + 300);
        $result   = new AuthenticationResult($this->reauthResult($this->clock->time)->flow, $identity, 'new.id.token');
        $this->assertFalse($this->reauth->complete($result));
    }

    public function testNothingIsAcceptedWhenTheStrategyIsNoLongerAvailable(): void
    {
        $this->policies->policies = [];

        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time)));
    }

    public function testAnotherUserInSessionIsRefused(): void
    {
        $_SESSION['glpiID'] = $this->usersId() + 1;

        $this->assertFalse($this->reauth->complete($this->reauthResult($this->clock->time)));
    }

    public function testAFailureIsAuditedWithoutTheTokenAndNeverThrows(): void
    {
        $this->assertFalse($this->reauth->complete($this->reauthResult(null)));

        $this->assertStringContainsString('OpenID Connect re-authentication refused for ' . $this->user->fields['name'], implode("\n", $this->loginEvents()));
        $this->assertStringNotContainsString('new.id.token', implode("\n", $this->loginEvents()) . $this->logger->text());
    }

    public function testAnUnexpectedErrorIsAFailureNotAnException(): void
    {
        $reauth = new ReAuthService($this->op->client, $this->op->resolver(), new FakePolicies(), $this->clock, $this->logger);

        $this->assertFalse($reauth->complete($this->reauthResult($this->clock->time)));
        $this->assertFalse($reauth->isAvailable($this->usersId()));
    }
}
