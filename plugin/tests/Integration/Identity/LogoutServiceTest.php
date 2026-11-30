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
use GlpiPlugin\Oidcsso\Identity\LogoutService;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\LogoutNotice;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Identity\FakePolicies;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;

/** LogoutService: local, RP-initiated and back-channel logout (ADR 009). */
final class LogoutServiceTest extends SessionTestCase
{
    private FakeOp $op;

    private LogoutService $logout;

    protected function setUp(): void
    {
        parent::setUp();
        $this->op     = new FakeOp();
        $this->logout = new LogoutService($this->registry, $this->op->client, $this->op->resolver(), $this->policies, $this->compat, $this->logger);
    }

    private function notice(?string $subject, ?string $sid, int $providerId = self::PROVIDER_ID): LogoutNotice
    {
        return new LogoutNotice($providerId, self::ISSUER, $subject, $sid, 'jti-1');
    }

    /** OIDC data of a session that is not a real GLPI session: enough for the logout paths that do not touch it. */
    private function fakeSessionData(int $providerId = self::PROVIDER_ID, string $idToken = self::ID_TOKEN): string
    {
        $reference = $this->registry->register(1, $this->identity('sub-1', [], null, 'sid-1'), null);
        $_SESSION[LoginService::SESSION_KEY] = [
            'provider_id' => $providerId, 'session_ref' => $reference, 'issuer' => self::ISSUER, 'sub' => 'sub-1', 'sid' => 'sid-1',
            'id_token' => $idToken, 'auth_time' => null, 'logged_in_at' => $this->clock->time,
        ];

        return $reference;
    }

    // --- prepareCoreLogout ---------------------------------------------------------------------

    public function testTheSessionRowIsClosedAndTheCoreRedirectsToTheProviderWhenEnabled(): void
    {
        $this->policies->policies[self::PROVIDER_ID] = $this->policy(['rpLogout' => true]);
        $reference = $this->fakeSessionData();

        $this->logout->prepareCoreLogout();

        $this->assertTrue($this->registry->isRevoked($reference), 'The row is closed');
        $this->assertNotNull($this->compat->logoutUrl);
        $this->assertStringStartsWith(FakeOp::END_SESSION . '?', $this->compat->logoutUrl);
        parse_str((string) parse_url($this->compat->logoutUrl, PHP_URL_QUERY), $query);
        $this->assertSame(self::ID_TOKEN, $query['id_token_hint']);
        $this->assertSame(FakeOp::CLIENT_ID, $query['client_id']);
    }

    public function testThereIsNoProviderRedirectWithoutTheOption(): void
    {
        $reference = $this->fakeSessionData();

        $this->logout->prepareCoreLogout();

        $this->assertTrue($this->registry->isRevoked($reference));
        $this->assertNull($this->compat->logoutUrl);
        $this->assertSame(0, $this->op->http->count(FakeOp::DISCOVERY), 'The provider is not even contacted');
    }

    public function testThereIsNoRedirectWithoutAnIdTokenOrAnEndpoint(): void
    {
        $this->policies->policies[self::PROVIDER_ID] = $this->policy(['rpLogout' => true]);
        $this->fakeSessionData(self::PROVIDER_ID, '');
        $this->logout->prepareCoreLogout();
        $this->assertNull($this->compat->logoutUrl);

        $op     = new FakeOp(['end_session_endpoint' => null]);
        $logout = new LogoutService($this->registry, $op->client, $op->resolver(), $this->policies, $this->compat, $this->logger);
        $this->fakeSessionData();
        $logout->prepareCoreLogout();
        $this->assertNull($this->compat->logoutUrl);
    }

    public function testAnyFailureLeavesAPlainLocalLogout(): void
    {
        $this->policies->policies[self::PROVIDER_ID] = $this->policy(['rpLogout' => true]);
        $this->op->http->fail(FakeOp::DISCOVERY);
        $reference = $this->fakeSessionData();

        $this->logout->prepareCoreLogout();

        $this->assertNull($this->compat->logoutUrl);
        $this->assertTrue($this->registry->isRevoked($reference), 'The row is closed all the same');
        $this->assertStringContainsString('RP-initiated logout skipped', $this->logger->text());
        $this->assertStringNotContainsString(self::ID_TOKEN, $this->logger->text());
    }

    public function testAnInactiveProviderLeavesAPlainLocalLogout(): void
    {
        $this->policies->policies = [];
        $reference = $this->fakeSessionData();

        $this->logout->prepareCoreLogout();

        $this->assertNull($this->compat->logoutUrl);
        $this->assertTrue($this->registry->isRevoked($reference));
    }

    public function testASessionThatIsNotAnOidcSessionIsLeftAlone(): void
    {
        $other = $this->registry->register(1, $this->identity('sub-9'), null);

        foreach ([null, 'junk', [], ['provider_id' => '7', 'session_ref' => 'x'], ['provider_id' => 7, 'session_ref' => 12]] as $data) {
            unset($_SESSION[LoginService::SESSION_KEY]);
            if ($data !== null) {
                $_SESSION[LoginService::SESSION_KEY] = $data;
            }

            $this->logout->prepareCoreLogout();
        }

        $this->assertFalse($this->registry->isRevoked($other));
        $this->assertNull($this->compat->logoutUrl);
    }

    // --- enforceRevocation ---------------------------------------------------------------------

    public function testARevokedSessionEndsAtItsNextRequest(): void
    {
        $user      = $this->loginUser(['name' => $name = self::unique('alice')]);
        $reference = $this->openSessionFor($user, 'sub-1', 'sid-1');
        $this->assertTrue($this->sessionIsOpen());

        $this->logout->enforceRevocation();
        $this->assertTrue($this->sessionIsOpen(), 'A live session is not touched');

        $this->registry->revokeMatching($this->notice('sub-1', null));
        $this->assertTrue($this->registry->isRevoked($reference));
        $this->logout->enforceRevocation();

        $this->assertFalse($this->sessionIsOpen());
        $this->assertArrayNotHasKey(LoginService::SESSION_KEY, $_SESSION);
        $this->assertStringContainsString("Session of $name ended after a logout notice of OpenID Connect provider Corporate", implode("\n", $this->loginEvents()));
    }

    public function testASessionWhoseRowIsUnknownEndsToo(): void
    {
        $user = $this->loginUser();
        $this->openSessionFor($user);
        global $DB;
        $DB->delete(Schema::SESSIONS, [new \Glpi\DBAL\QueryExpression('true')]);

        $this->logout->enforceRevocation();

        $this->assertFalse($this->sessionIsOpen(), 'Fail closed');
    }

    public function testASessionWithAMalformedReferenceEndsToo(): void
    {
        $user = $this->loginUser();
        $this->openSessionFor($user);
        $_SESSION[LoginService::SESSION_KEY]['session_ref'] = 'not-a-reference';

        $this->logout->enforceRevocation();

        $this->assertFalse($this->sessionIsOpen());
    }

    public function testALocalGlpiSessionIsNeverEnded(): void
    {
        $user = $this->loginUser();
        $this->openSessionFor($user);
        unset($_SESSION[LoginService::SESSION_KEY]); // as a session opened by the local form

        $this->logout->enforceRevocation();

        $this->assertTrue($this->sessionIsOpen());
    }

    public function testRevokingAnotherUsersSessionDoesNotEndMine(): void
    {
        $mine = $this->loginUser();
        $this->openSessionFor($mine, 'sub-1');
        $this->registry->register(1, $this->identity('sub-2'), null);
        $this->registry->revokeMatching($this->notice('sub-2', null));

        $this->logout->enforceRevocation();

        $this->assertTrue($this->sessionIsOpen());
    }

    // --- handleBackchannel ---------------------------------------------------------------------

    public function testABackchannelNoticeRevokesTheSessionsAndTheCoreSessionsAndIsAudited(): void
    {
        $a = $this->registry->register(1, $this->identity('sub-1', [], null, 'sid-a'), 'uid-a');
        $b = $this->registry->register(1, $this->identity('sub-1', [], null, 'sid-b'), null);
        $c = $this->registry->register(1, $this->identity('sub-2', [], null, 'sid-c'), 'uid-c');

        $count = $this->logout->handleBackchannel($this->notice('sub-1', null));

        $this->assertSame(2, $count);
        $this->assertSame(['uid-a'], $this->compat->revoked, 'Only the sessions the core tracks are revoked there');
        $this->assertTrue($this->registry->isRevoked($a));
        $this->assertTrue($this->registry->isRevoked($b));
        $this->assertFalse($this->registry->isRevoked($c));
        $this->assertStringContainsString('Back-channel logout from OpenID Connect provider Corporate: 2 session(s) revoked', implode("\n", $this->loginEvents()));
    }

    public function testANoticeThatMatchesNothingRevokesNothingAndIsNotAudited(): void
    {
        $reference = $this->registry->register(1, $this->identity('sub-1'), 'uid-1');

        $this->assertSame(0, $this->logout->handleBackchannel($this->notice('sub-9', null)));

        $this->assertFalse($this->registry->isRevoked($reference));
        $this->assertSame([], $this->compat->revoked);
        $this->assertSame([], $this->loginEvents());
    }

    public function testANoticeOfAnotherProviderCannotRevokeMySessions(): void
    {
        $reference = $this->registry->register(1, $this->identity('sub-1', [], null, 'sid-a'), 'uid-1');

        $this->assertSame(0, $this->logout->handleBackchannel($this->notice('sub-1', 'sid-a', 8)));

        $this->assertFalse($this->registry->isRevoked($reference));
        $this->assertSame([], $this->compat->revoked);
    }

    public function testACoreRevocationThatFailsDoesNotUndoTheRevocation(): void
    {
        $reference = $this->registry->register(1, $this->identity('sub-1'), 'uid-1');
        $this->compat->revokeFails = true;

        $this->assertSame(1, $this->logout->handleBackchannel($this->notice('sub-1', null)));

        $this->assertTrue($this->registry->isRevoked($reference), 'The session still ends at its next request');
        $this->assertStringContainsString('Core session not revoked', $this->logger->text());
    }

    public function testTheLogsOfALogoutNeverCarryTheSubjectOrTheSessionIdentifier(): void
    {
        $this->registry->register(1, $this->identity('subject-canary', [], null, 'sid-canary'), 'uid-canary');

        $this->logout->handleBackchannel($this->notice('subject-canary', 'sid-canary'));

        $this->assertStringNotContainsString('subject-canary', $this->logger->text());
        $this->assertStringNotContainsString('sid-canary', $this->logger->text());
        $this->assertStringNotContainsString('uid-canary', $this->logger->text());
    }
}
