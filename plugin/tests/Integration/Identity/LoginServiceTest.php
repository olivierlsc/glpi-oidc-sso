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

use GlpiPlugin\Oidcsso\Identity\Exception\AccountRefusedException;
use GlpiPlugin\Oidcsso\Identity\Exception\MfaFailedException;
use GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks;
use GlpiPlugin\Oidcsso\Identity\LinkMethod;
use GlpiPlugin\Oidcsso\Identity\LoginService;
use GlpiPlugin\Oidcsso\Identity\LoginStep;
use GlpiPlugin\Oidcsso\Identity\MfaPolicy;
use GlpiPlugin\Oidcsso\Identity\PendingLogin;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Identity\FakePolicies;
use PHPUnit\Framework\Attributes\DataProvider;

/** LoginService: opening the GLPI session, the second factor gate and the refusals (ADR 006, 014). */
final class LoginServiceTest extends SessionTestCase
{
    private function assertRefused(string $reason, \Closure $call): AccountRefusedException
    {
        try {
            $call();
        } catch (AccountRefusedException $e) {
            $this->assertSame($reason, $e->reason(), $e->getMessage());

            return $e;
        }
        $this->fail("Expected the refusal $reason.");
    }

    private function assertMfaFailure(string $reason, \Closure $call): MfaFailedException
    {
        try {
            $call();
        } catch (MfaFailedException $e) {
            $this->assertSame($reason, $e->reason(), $e->getMessage());

            return $e;
        }
        $this->fail("Expected the second factor failure $reason.");
    }

    /** @return array<string,mixed>|null */
    private function pending(): ?array
    {
        return $_SESSION[LoginService::PENDING_SESSION_KEY] ?? null;
    }

    private function sessionRow(string $reference): ?array
    {
        global $DB;

        $row = $DB->request(['FROM' => Schema::SESSIONS, 'WHERE' => ['session_ref' => hash('sha256', $reference)]])->current();

        return is_array($row) ? $row : null;
    }

    // --- opening the session -------------------------------------------------------------------

    public function testALinkedUserGetsAGlpiSessionAndTheOidcDataOfTheSession(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $identity = $this->identity('sub-1', [], null, 'sid-1', $this->clock->time - 5);

        $outcome = $this->loginAs($identity, [], '/front/ticket.php?id=3');

        $this->assertSame([LoginStep::Done, '/front/ticket.php?id=3'], [$outcome->step, $outcome->returnTo]);
        $this->assertSame((int) $user->getID(), (int) \Session::getLoginUserID());
        $this->assertNotFalse(\Session::getCurrentInterface());
        $data = $_SESSION[LoginService::SESSION_KEY];
        $this->assertSame(LoginService::SESSION_FIELDS, array_keys($data));
        $this->assertSame([self::PROVIDER_ID, self::ISSUER, 'sub-1', 'sid-1', self::ID_TOKEN, $this->clock->time - 5, $this->clock->time], [
            $data['provider_id'], $data['issuer'], $data['sub'], $data['sid'], $data['id_token'], $data['auth_time'], $data['logged_in_at'],
        ]);
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/D', $data['session_ref']);
        $this->assertFalse($this->registry->isRevoked($data['session_ref']));
        $this->assertArrayNotHasKey(LoginService::PENDING_SESSION_KEY, $_SESSION);
        $this->assertSame(1, $this->compat->rememberMeCleared, 'A remember-me cookie is cleared first');
    }

    public function testTheSessionIsRecordedWithoutTheClearReference(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');

        $this->loginAs($this->identity('sub-1', [], null, 'sid-1'));

        $reference = $_SESSION[LoginService::SESSION_KEY]['session_ref'];
        $row       = $this->sessionRow($reference);
        $this->assertNotNull($row);
        $this->assertSame([self::PROVIDER_ID, (int) $user->getID()], [(int) $row['providers_id'], (int) $row['users_id']]);
        $this->assertSame(IdentityLinks::identityHash(self::ISSUER, 'sub-1'), $row['identity_hash']);
        $this->assertSame(hash('sha256', 'sid-1'), $row['sid_hash']);
        $this->assertNull($row['date_closed']);
        $this->assertNull($row['date_revoked']);
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS, ['session_ref' => $reference]), 'Only the hash is stored');
    }

    public function testTheLoginIsRecordedInTheGlpiEvents(): void
    {
        $user = $this->loginUser(['name' => $name = self::unique('alice')]);
        $this->link($user, 'sub-1');

        $this->loginAs($this->identity('sub-1'));

        $events = implode("\n", $this->loginEvents());
        $this->assertStringContainsString($name . ' logged in with OpenID Connect provider Corporate', $events);
        $this->assertStringNotContainsString('delegated', $events);
        $this->assertStringNotContainsString(self::ID_TOKEN, $events);
    }

    public function testAnUnknownIdentityIsProvisionedAndLoggedIn(): void
    {
        $outcome = $this->loginAs($this->identity('sub-new', ['preferred_username' => $name = self::unique('newbie')]));

        $this->assertSame(LoginStep::Done, $outcome->step);
        $this->assertSame($name, $_SESSION['glpiname']);
        $this->assertSame((int) $this->userByName($name)->getID(), (int) \Session::getLoginUserID());
    }

    public function testTheLastLoginIsUpdatedAndTheLinkTouched(): void
    {
        $user = $this->loginUser(['last_login' => '2001-01-01 00:00:00']);
        $this->link($user, 'sub-1');

        $this->loginAs($this->identity('sub-1'));

        $this->assertGreaterThan('2001-01-01 00:00:00', $this->reload((int) $user->getID())->fields['last_login']);
    }

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function usersWhoCannotLogIn(): iterable
    {
        yield 'in the trash' => [['is_deleted' => 1], 'deleted'];
        yield 'inactive' => [['is_active' => 0], 'inactive'];
        yield 'validity ended' => [['end_date' => '2001-01-01 00:00:00'], 'out_of_validity'];
    }

    /** @param array<string,mixed> $fields */
    #[DataProvider('usersWhoCannotLogIn')]
    public function testARefusedUserGetsNoSessionAndTheRefusalIsAudited(array $fields, string $reason): void
    {
        $user = $this->loginUser($fields + ['name' => $name = self::unique('alice')]);
        $this->link($user, 'sub-1');
        $_SESSION = ['glpi_currenttime' => date('Y-m-d H:i:s'), 'marker' => 'before'];

        $this->assertRefused($reason, fn () => $this->loginAs($this->identity('sub-1')));

        $this->assertFalse($this->sessionIsOpen());
        $this->assertSame('before', $_SESSION['marker'], 'No session was opened, nothing was wiped');
        $this->assertArrayNotHasKey(LoginService::SESSION_KEY, $_SESSION);
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS));
        // The refusal comes from the resolution, before the user is known to the login service.
        $this->assertStringContainsString("OpenID Connect login refused (provider Corporate, reason $reason)", implode("\n", $this->loginEvents()));
        $this->assertNotNull($name);
    }

    public function testARefusalWithoutAUserIsAuditedWithoutAName(): void
    {
        $this->assertRefused('provisioning_disabled', fn () => $this->loginAs($this->identity('sub-1'), ['provisionUsers' => false, 'linkByUsername' => false]));

        $this->assertStringContainsString('OpenID Connect login refused (provider Corporate, reason provisioning_disabled)', implode("\n", $this->loginEvents()));
    }

    public function testAReadOnlyReplicaRefusesTheLoginBeforeAnythingIsWritten(): void
    {
        $this->compat->replica = true;
        $users                 = $this->userCount();

        $this->assertRefused('session_failed', fn () => $this->loginAs($this->identity('sub-1', ['preferred_username' => self::unique('newbie')])));

        $this->assertSame($users, $this->userCount(), 'Provisioning is not attempted');
        $this->assertSame(0, $this->linkCount());
        $this->assertFalse($this->sessionIsOpen());
    }

    public function testACoreThatDoesNotOpenTheSessionGivesSessionFailedAndLeavesNoSession(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->compat->initSession = static function (\Auth $auth): void {
            $auth->auth_succeded = false;
        };

        $this->assertRefused('session_failed', fn () => $this->loginAs($this->identity('sub-1')));

        $this->assertFalse($this->sessionIsOpen());
        $this->assertArrayNotHasKey(LoginService::SESSION_KEY, $_SESSION);
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS), 'No OIDC session is recorded');
        $this->assertStringContainsString('GLPI session not opened', $this->logger->text());
    }

    public function testASessionOpenedForAnotherUserIsNotAccepted(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->compat->initSession = static function (\Auth $auth): void {
            $auth->auth_succeded = true;
            $_SESSION['glpiID']  = 424242;
            $_SESSION['glpiactiveprofile'] = ['interface' => 'central'];
        };

        $this->assertRefused('session_failed', fn () => $this->loginAs($this->identity('sub-1')));

        $this->assertArrayNotHasKey('glpiID', $_SESSION, 'Session::destroy() removed it');
    }

    public function testAUserWithoutInterfaceGivesNoProfileAndTheSessionIsDestroyed(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $id = (int) $user->getID();
        // What the core leaves behind when the user has no profile: the user, but no interface.
        $this->compat->initSession = static function (\Auth $auth) use ($id): void {
            $auth->auth_succeded = true;
            $_SESSION['glpiID']  = $id;
        };

        $this->assertRefused('no_profile', fn () => $this->loginAs($this->identity('sub-1')));

        $this->assertArrayNotHasKey('glpiID', $_SESSION, 'The core leaves glpiID in the session: it is destroyed');
        $this->assertFalse($this->sessionIsOpen());
    }

    public function testAUserWhoseProfileCannotBeUsedIsRefusedWithTheRealCore(): void
    {
        $user = $this->user(['name' => self::unique('lost')]); // no profile at all
        $this->link($user, 'sub-1');

        $e = null;
        try {
            $this->loginAs($this->identity('sub-1'));
        } catch (AccountRefusedException $e) {
        }

        $this->assertInstanceOf(AccountRefusedException::class, $e, 'A user without profile must not get a session');
        $this->assertContains($e->reason(), ['no_profile', 'session_failed']);
        $this->assertFalse($this->sessionIsOpen());
    }

    public function testAFlowOfAnotherPurposeOrProviderIsAProgrammingError(): void
    {
        $identity = $this->identity('sub-1');

        foreach ([
            fn () => $this->login->login($this->authResult($identity, '', FlowPurpose::ReAuth), $this->policy()),
            fn () => $this->login->login($this->authResult($identity), $this->policy(['providerId' => 99])),
            fn () => $this->login->login(
                new \GlpiPlugin\Oidcsso\Oidc\AuthenticationResult(
                    new \GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow(99, 'n', 'v', FlowPurpose::Login, '', null, null, null, 1, 2),
                    $identity,
                    self::ID_TOKEN,
                ),
                $this->policy(),
            ),
        ] as $call) {
            try {
                $call();
                $this->fail('A LogicException was expected.');
            } catch (\LogicException) {
                $this->addToAssertionCount(1);
            }
        }
    }

    // --- second factor policy ------------------------------------------------------------------

    public function testAUserWithGlpiTwoFactorGetsAPendingLoginAndNoSession(): void
    {
        $user = $this->loginUser(['name' => $name = self::unique('alice')]);
        $this->secondFactor->enabled = true;
        $_SESSION = ['glpi_currenttime' => date('Y-m-d H:i:s'), 'marker' => 'kept'];

        // First login of this identity: the user is linked by name, then the second factor is asked.
        $outcome = $this->loginAs($this->identity('sub-1', ['preferred_username' => $name], null, 'sid-1'), [], '/front/ticket.php');

        $this->assertSame([LoginStep::MfaRequired, '/front/ticket.php'], [$outcome->step, $outcome->returnTo]);
        $this->assertFalse($this->sessionIsOpen(), 'No GLPI session before the second factor');
        $this->assertSame('kept', $_SESSION['marker']);
        $pending = PendingLogin::fromArray($this->pending() ?? []);
        $this->assertSame((int) $user->getID(), $pending->usersId);
        $this->assertSame([LinkMethod::Username, false, 0], [$pending->linkMethod, $pending->created, $pending->failedAttempts]);
        $this->assertSame([$this->clock->time, $this->clock->time + 300], [$pending->createdAt, $pending->expiresAt]);
        $this->assertSame([self::ID_TOKEN, '/front/ticket.php', 'sub-1', 'sid-1'], [$pending->idToken, $pending->returnTo, $pending->identity->subject, $pending->identity->sessionId]);
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS));
        $this->assertSame(0, $this->secondFactor->consumed, 'The login itself consumes no attempt');
    }

    public function testAProvisionedUserWhoHasTwoFactorIsFlaggedAsCreated(): void
    {
        // A freshly provisioned user cannot have a second factor: the fake says so for the test.
        $this->secondFactor->enabled = true;

        $this->loginAs($this->identity('sub-1', ['preferred_username' => self::unique('newbie')]));

        $this->assertTrue(PendingLogin::fromArray($this->pending() ?? [])->created);
        $this->assertSame(LinkMethod::Provisioned, PendingLogin::fromArray($this->pending() ?? [])->linkMethod);
    }

    public function testTheProviderPolicyThatTrustsTheProviderSkipsTheGlpiSecondFactor(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->secondFactor->enabled = true;

        $outcome = $this->loginAs($this->identity('sub-1'), ['mfaPolicy' => MfaPolicy::TrustProvider]);

        $this->assertSame(LoginStep::Done, $outcome->step);
        $this->assertTrue($this->sessionIsOpen());
        $this->assertNull($this->pending());
        $this->assertStringContainsString('second factor delegated to the provider', implode("\n", $this->loginEvents()));
    }

    public function testMandatoryTwoFactorThatIsNotSetUpIsRefused(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->secondFactor->enabled     = false;
        $this->secondFactor->enforcement = 2;

        $this->assertRefused('mfa_setup_required', fn () => $this->loginAs($this->identity('sub-1')));

        $this->assertFalse($this->sessionIsOpen());
    }

    public function testMandatoryTwoFactorDoesNotApplyWhenTheProviderIsTrusted(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->secondFactor->enabled     = false;
        $this->secondFactor->enforcement = 2;

        $this->assertSame(LoginStep::Done, $this->loginAs($this->identity('sub-1'), ['mfaPolicy' => MfaPolicy::TrustProvider])->step);
    }

    public function testTheGracePeriodLetsTheUserInWithAWarning(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->secondFactor->enabled     = false;
        $this->secondFactor->enforcement = 1;

        $outcome = $this->loginAs($this->identity('sub-1'));

        $this->assertSame(LoginStep::Done, $outcome->step);
        $this->assertNotEmpty($_SESSION['MESSAGE_AFTER_REDIRECT'][WARNING] ?? []);
    }

    public function testAUserWithoutTwoFactorAndNoEnforcementIsLoggedInDirectly(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->secondFactor->enabled = false;

        $this->assertSame(LoginStep::Done, $this->loginAs($this->identity('sub-1'))->step);
        $this->assertSame([], $_SESSION['MESSAGE_AFTER_REDIRECT'][WARNING] ?? []);
    }

    public function testANewLoginReplacesAPendingOne(): void
    {
        $first = $this->loginUser();
        $this->link($first, 'sub-1');
        $this->secondFactor->enabled = true;
        $this->loginAs($this->identity('sub-1'));
        $this->assertSame((int) $first->getID(), PendingLogin::fromArray($this->pending() ?? [])->usersId);

        $second = $this->loginUser();
        $this->link($second, 'sub-2');
        $this->loginAs($this->identity('sub-2'));

        $this->assertSame((int) $second->getID(), PendingLogin::fromArray($this->pending() ?? [])->usersId);
    }

    public function testARefusedLoginAlsoDropsAPendingOne(): void
    {
        $user = $this->loginUser();
        $this->link($user, 'sub-1');
        $this->secondFactor->enabled = true;
        $this->loginAs($this->identity('sub-1'));
        $this->assertNotNull($this->pending());

        $this->assertRefused('provisioning_disabled', fn () => $this->loginAs($this->identity('sub-unknown'), ['provisionUsers' => false, 'linkByUsername' => false]));

        $this->assertNull($this->pending());
    }

    // --- completing the second factor ----------------------------------------------------------

    private function startPending(string $subject = 'sub-1'): \User
    {
        $user = $this->loginUser();
        $this->link($user, $subject);
        $this->secondFactor->enabled = true;
        $this->loginAs($this->identity($subject, [], null, 'sid-1', $this->clock->time - 3), [], '/front/central.php');
        $this->assertSame(LoginStep::MfaRequired, PendingLogin::fromArray($this->pending() ?? [])->failedAttempts === 0 ? LoginStep::MfaRequired : LoginStep::Done);

        return $user;
    }

    public function testAValidTotpCodeOpensTheSession(): void
    {
        $user = $this->startPending();

        $outcome = $this->login->completeMfa('123456', null);

        $this->assertSame([LoginStep::Done, '/front/central.php'], [$outcome->step, $outcome->returnTo]);
        $this->assertSame((int) $user->getID(), (int) \Session::getLoginUserID());
        $data = $_SESSION[LoginService::SESSION_KEY];
        $this->assertSame([self::PROVIDER_ID, 'sub-1', 'sid-1', self::ID_TOKEN], [$data['provider_id'], $data['sub'], $data['sid'], $data['id_token']]);
        $this->assertSame($this->clock->time - 3, $data['auth_time']);
        $this->assertNull($this->pending());
        $this->assertSame([1, 1], [$this->secondFactor->consumed, $this->secondFactor->cleared]);
        $this->assertNotNull($this->sessionRow($data['session_ref']));
        $this->assertStringContainsString('logged in with OpenID Connect provider Corporate', implode("\n", $this->loginEvents()));
        $this->assertStringNotContainsString('delegated', implode("\n", $this->loginEvents()));
    }

    public function testABackupCodeWorksOnceAndTheTotpCodeWinsWhenBothAreGiven(): void
    {
        $this->startPending();
        $this->assertSame(LoginStep::Done, $this->login->completeMfa(null, 'backup-code-1')->step);
        $this->assertSame(['backup:backup-code-1'], $this->secondFactor->verified);

        $this->startPending('sub-2');
        $this->secondFactor->verified = [];
        $this->login->completeMfa('123456', 'ignored-backup');
        $this->assertSame(['totp:123456'], $this->secondFactor->verified);

        $this->startPending('sub-3');
        $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa(null, 'backup-code-1'));
    }

    public function testNothingIsPendingWithoutALogin(): void
    {
        $this->assertFalse($this->login->hasPendingLogin());
        $this->assertMfaFailure('no_pending_login', fn () => $this->login->completeMfa('123456', null));
        $this->assertSame(0, $this->secondFactor->consumed);
    }

    /** @return iterable<string,array{mixed}> */
    public static function unreadablePendingLogins(): iterable
    {
        yield 'a string' => ['junk'];
        yield 'empty' => [[]];
        yield 'a wrong type' => [['users_id' => '1']];
        yield 'null' => [null];
    }

    #[DataProvider('unreadablePendingLogins')]
    public function testAnUnreadablePendingLoginIsRemoved(mixed $stored): void
    {
        $_SESSION[LoginService::PENDING_SESSION_KEY] = $stored;

        $this->assertFalse($this->login->hasPendingLogin());
        $this->assertArrayNotHasKey(LoginService::PENDING_SESSION_KEY, $_SESSION);
        $this->assertStringContainsString('Unreadable pending login discarded', $this->logger->text());

        $_SESSION[LoginService::PENDING_SESSION_KEY] = $stored;
        $this->assertMfaFailure('no_pending_login', fn () => $this->login->completeMfa('123456', null));
        $this->assertArrayNotHasKey(LoginService::PENDING_SESSION_KEY, $_SESSION);
    }

    /** @return iterable<string,array{?string,?string}> */
    public static function emptyCodes(): iterable
    {
        yield 'nothing' => [null, null];
        yield 'empty' => ['', ''];
        yield 'blank' => ['   ', "\t\n"];
    }

    #[DataProvider('emptyCodes')]
    public function testASubmissionWithoutCodeIsInvalidAndConsumesNoAttempt(?string $totp, ?string $backup): void
    {
        $this->startPending();

        $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa($totp, $backup));

        $this->assertSame(0, $this->secondFactor->consumed);
        $this->assertSame([], $this->secondFactor->verified);
        $this->assertSame(0, PendingLogin::fromArray($this->pending() ?? [])->failedAttempts);
    }

    public function testAWrongCodeIsCountedAndAudited(): void
    {
        $user = $this->startPending();

        $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa('000000', null));

        $this->assertSame(1, PendingLogin::fromArray($this->pending() ?? [])->failedAttempts);
        $this->assertSame(1, $this->secondFactor->consumed);
        $this->assertFalse($this->sessionIsOpen());
        $this->assertStringContainsString('Wrong second factor code for ' . $user->fields['name'], implode("\n", $this->loginEvents()));
        $this->assertStringNotContainsString('000000', implode("\n", $this->loginEvents()) . $this->logger->text());
    }

    public function testTheFifthWrongCodeDropsThePendingLogin(): void
    {
        $this->assertSame(5, PendingLogin::MAX_ATTEMPTS);
        $this->startPending();

        for ($attempt = 1; $attempt <= 4; ++$attempt) {
            $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa('000000', null));
            $this->assertTrue($this->login->hasPendingLogin(), "after $attempt wrong codes");
        }
        $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa('000000', null));

        $this->assertNull($this->pending(), 'Dropped by the failure itself, not by a later read');
        $this->assertFalse($this->login->hasPendingLogin());
        $this->assertMfaFailure('no_pending_login', fn () => $this->login->completeMfa('123456', null));
        $this->assertSame(5, $this->secondFactor->consumed, 'A valid code after the drop is not even tried');
        $this->assertFalse($this->sessionIsOpen());
    }

    public function testAGoodCodeStillWorksAfterFourWrongOnes(): void
    {
        $this->startPending();
        for ($attempt = 1; $attempt <= 4; ++$attempt) {
            $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa('000000', null));
        }

        $this->assertSame(LoginStep::Done, $this->login->completeMfa('123456', null)->step);
    }

    public function testAPendingLoginThatReachedTheLimitIsNotUsable(): void
    {
        $this->startPending();
        $data = $this->pending();
        $data['failed_attempts']                      = PendingLogin::MAX_ATTEMPTS;
        $_SESSION[LoginService::PENDING_SESSION_KEY] = $data;

        $this->assertFalse($this->login->hasPendingLogin());
        $this->assertNull($this->pending());
    }

    public function testACodeIsNotTriedOnAPendingLoginThatReachedTheLimit(): void
    {
        $this->startPending();
        $data                                        = $this->pending();
        $data['failed_attempts']                      = PendingLogin::MAX_ATTEMPTS;
        $_SESSION[LoginService::PENDING_SESSION_KEY] = $data;

        $this->assertMfaFailure('no_pending_login', fn () => $this->login->completeMfa('123456', null));

        $this->assertSame([], $this->secondFactor->verified);
        $this->assertSame(0, $this->secondFactor->consumed);
        $this->assertNull($this->pending());
        $this->assertFalse($this->sessionIsOpen());
    }

    public function testThePendingLoginExpiresAfterFiveMinutes(): void
    {
        $this->startPending();

        $this->clock->time += 299;
        $this->assertTrue($this->login->hasPendingLogin());

        $this->clock->time += 1;
        $this->assertFalse($this->login->hasPendingLogin());
        $this->assertNull($this->pending());
    }

    public function testACodeSubmittedAfterTheExpiryIsRefusedWithoutBeingTried(): void
    {
        $this->startPending();
        $this->clock->time += 300;

        $this->assertMfaFailure('no_pending_login', fn () => $this->login->completeMfa('123456', null));

        $this->assertSame(0, $this->secondFactor->consumed);
        $this->assertNull($this->pending());
        $this->assertFalse($this->sessionIsOpen());
    }

    public function testACodeSubmittedJustBeforeTheExpiryIsAccepted(): void
    {
        $this->startPending();
        $this->clock->time += 299;

        $this->assertSame(LoginStep::Done, $this->login->completeMfa('123456', null)->step);
    }

    public function testTheRateLimitOfTheCoreKeepsThePendingLoginAndTriesNothing(): void
    {
        $user = $this->startPending();
        $this->secondFactor->attemptsAllowed = false;

        $this->assertMfaFailure('rate_limited', fn () => $this->login->completeMfa('123456', null));

        $this->assertSame([], $this->secondFactor->verified, 'The code is not even checked');
        $this->assertTrue($this->login->hasPendingLogin());
        $this->assertSame(0, PendingLogin::fromArray($this->pending() ?? [])->failedAttempts);
        $this->assertFalse($this->sessionIsOpen());
        $this->assertStringContainsString('Too many second factor attempts for ' . $user->fields['name'], implode("\n", $this->loginEvents()));

        $this->secondFactor->attemptsAllowed = true;
        $this->assertSame(LoginStep::Done, $this->login->completeMfa('123456', null)->step);
    }

    /** @return iterable<string,array{string}> */
    public static function oversizedCodes(): iterable
    {
        yield '65 characters' => [str_repeat('1', 65)];
        yield 'very long' => [str_repeat('1', 100000)];
    }

    #[DataProvider('oversizedCodes')]
    public function testAnOversizedCodeIsRefusedWithoutReachingTheVerifier(string $code): void
    {
        $this->startPending();

        $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa($code, null));
        $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa(null, $code));

        $this->assertSame([], $this->secondFactor->verified);
        $this->assertSame(2, PendingLogin::fromArray($this->pending() ?? [])->failedAttempts);
    }

    public function testAVerifierThatFailsIsAFailedAttemptNeverASuccess(): void
    {
        $this->startPending();
        $this->secondFactor->verifyFails = new \RuntimeException('corrupted 2FA configuration');

        $this->assertMfaFailure('invalid_code', fn () => $this->login->completeMfa('123456', null));

        $this->assertFalse($this->sessionIsOpen());
        $this->assertSame(1, PendingLogin::fromArray($this->pending() ?? [])->failedAttempts);
        $this->assertStringNotContainsString('123456', $this->logger->text());
    }

    public function testAProviderDisabledDuringTheSecondFactorRefusesTheSession(): void
    {
        $this->startPending();
        $this->policies->policies = [];

        $this->assertRefused('session_failed', fn () => $this->login->completeMfa('123456', null));

        $this->assertFalse($this->sessionIsOpen());
        $this->assertNull($this->pending(), 'The pending login is dropped');
        $this->assertSame(0, countElementsInTable(Schema::SESSIONS));
        $this->assertStringContainsString('reason session_failed', implode("\n", $this->loginEvents()));
    }

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function changesDuringTheSecondFactor(): iterable
    {
        yield 'user deactivated' => [['is_active' => 0], 'inactive'];
        yield 'user deleted' => [['is_deleted' => 1], 'deleted'];
        yield 'validity ended' => [['end_date' => '2001-01-01 00:00:00'], 'out_of_validity'];
    }

    /** @param array<string,mixed> $change */
    #[DataProvider('changesDuringTheSecondFactor')]
    public function testAUserWhoBecomesUnusableDuringTheSecondFactorIsRefused(array $change, string $reason): void
    {
        global $DB;

        $user = $this->startPending();
        $DB->update(\User::getTable(), $change, ['id' => $user->getID()]);

        $this->assertRefused($reason, fn () => $this->login->completeMfa('123456', null));

        $this->assertFalse($this->sessionIsOpen());
        $this->assertNull($this->pending());
    }

    public function testAnIdentityUnlinkedDuringTheSecondFactorIsRefused(): void
    {
        global $DB;

        $this->startPending();
        $DB->delete(Schema::IDENTITIES, [new \Glpi\DBAL\QueryExpression('true')]);

        $this->assertRefused('not_linked', fn () => $this->login->completeMfa('123456', null));

        $this->assertFalse($this->sessionIsOpen());
    }

    public function testAnIdentityRelinkedToAnotherUserDuringTheSecondFactorIsRefused(): void
    {
        global $DB;

        $this->startPending();
        $other = $this->loginUser();
        $DB->update(Schema::IDENTITIES, ['users_id' => $other->getID()], [new \Glpi\DBAL\QueryExpression('true')]);

        $this->assertRefused('not_linked', fn () => $this->login->completeMfa('123456', null));
    }

    public function testAReplicaRefusesTheSessionAfterTheSecondFactorToo(): void
    {
        $this->startPending();
        $this->compat->replica = true;

        $this->assertRefused('session_failed', fn () => $this->login->completeMfa('123456', null));
    }

    public function testCancellingRemovesThePendingLogin(): void
    {
        $this->startPending();

        $this->login->cancelPendingLogin();

        $this->assertFalse($this->login->hasPendingLogin());
        $this->assertMfaFailure('no_pending_login', fn () => $this->login->completeMfa('123456', null));
    }

    public function testThePendingLoginAndTheSessionHoldNoCodeOrSecret(): void
    {
        $this->startPending();
        try {
            $this->login->completeMfa('654321', null);
        } catch (MfaFailedException) {
        }

        $this->assertStringNotContainsString('654321', serialize($_SESSION));
        $this->assertStringNotContainsString('654321', $this->logger->text() . implode("\n", $this->loginEvents()));
    }

    public function testAPendingLoginOfAnotherProviderPolicyUsesThePolicyOfItsOwnProvider(): void
    {
        $this->startPending();
        $this->policies = new FakePolicies($this->policy(['providerId' => self::PROVIDER_ID, 'providerName' => 'Renamed']));
        $login = new LoginService(
            new \GlpiPlugin\Oidcsso\Identity\AccountResolver($this->clock),
            $this->registry,
            $this->secondFactor,
            $this->policies,
            $this->compat,
            $this->clock,
            $this->logger,
        );

        $login->completeMfa('123456', null);

        $this->assertStringContainsString('provider Renamed', implode("\n", $this->loginEvents()));
    }
}
