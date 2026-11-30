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

use GlpiPlugin\Oidcsso\Identity\AccountResolver;
use GlpiPlugin\Oidcsso\Identity\Exception\AccountRefusedException;
use GlpiPlugin\Oidcsso\Identity\LinkMethod;
use GlpiPlugin\Oidcsso\Identity\ResolvedAccount;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use PHPUnit\Framework\Attributes\DataProvider;

/** AccountResolver: linking, provisioning, refusals, synchronisation (ADR 004, 005, 015). */
final class AccountResolverTest extends IdentityTestCase
{
    private AccountResolver $resolver;

    protected function setUp(): void
    {
        parent::setUp();
        $this->resolver = new AccountResolver($this->clock);
    }

    /** @param array<string,mixed> $policy */
    private function resolve(VerifiedIdentity $identity, array $policy = []): ResolvedAccount
    {
        return $this->resolver->resolve($identity, $this->policy($policy));
    }

    /**
     * Runs the resolution, expects the refusal and checks that nothing was written.
     *
     * @param array<string,mixed> $policy
     */
    private function assertRefused(string $reason, VerifiedIdentity $identity, array $policy = [], bool $nothingWritten = true): AccountRefusedException
    {
        $users = $this->userCount();
        $links = $this->linkCount();
        try {
            $this->resolve($identity, $policy);
        } catch (AccountRefusedException $e) {
            $this->assertSame($reason, $e->reason(), $e->getMessage());
            if ($nothingWritten) {
                $this->assertSame($users, $this->userCount(), 'No user is created for a refused login');
                $this->assertSame($links, $this->linkCount(), 'No link is created for a refused login');
            }

            return $e;
        }
        $this->fail("Expected the refusal $reason.");
    }

    // --- the (iss, sub) link -------------------------------------------------------------------

    public function testALinkedIdentityGivesItsUserWhateverTheNameClaimSays(): void
    {
        $alice = $this->user(['name' => self::unique('alice')]);
        $other = $this->user(['name' => self::unique('bob')]);
        $this->link($alice, 'sub-1');
        $users = $this->userCount();

        foreach ([$alice->fields['name'], $other->fields['name'], 'a-new-name', null] as $claim) {
            $account = $this->resolve($this->identity('sub-1', ['preferred_username' => $claim]));

            $this->assertSame((int) $alice->getID(), (int) $account->user->getID());
            $this->assertSame(LinkMethod::Existing, $account->method);
            $this->assertFalse($account->created);
        }
        $this->assertSame($users, $this->userCount());
    }

    public function testTheLinkBelongsToTheIssuerToo(): void
    {
        $alice = $this->user(['name' => self::unique('alice')]);
        $this->link($alice, 'sub-1');

        // Same subject, another issuer: another identity, handled as a new one.
        $account = $this->resolve($this->identity('sub-1', ['preferred_username' => self::unique('carol')], 'https://other-op.example.org'));

        $this->assertNotSame((int) $alice->getID(), (int) $account->user->getID());
        $this->assertSame(LinkMethod::Provisioned, $account->method);
    }

    public function testFirstLoginLinksTheUserOfTheSameNameThenTheLinkIsFixed(): void
    {
        $alice = $this->user(['name' => $name = self::unique('alice')]);
        $bob   = $this->user(['name' => $other = self::unique('bob')]);

        $first = $this->resolve($this->identity('sub-1', ['preferred_username' => $name]));

        $this->assertSame([(int) $alice->getID(), LinkMethod::Username, false], [(int) $first->user->getID(), $first->method, $first->created]);
        $this->assertSame((int) $alice->getID(), $this->linkedUser('sub-1'));
        $this->assertSame('username', $this->linkMethodOf('sub-1'));

        // The OP now says the user is called like someone else: the link decides, not the name.
        $second = $this->resolve($this->identity('sub-1', ['preferred_username' => $other]));
        $this->assertSame([(int) $alice->getID(), LinkMethod::Existing], [(int) $second->user->getID(), $second->method]);
        $this->assertNotSame((int) $bob->getID(), (int) $second->user->getID());
        $this->assertSame((int) $alice->getID(), $this->linkedUser('sub-1'));
    }

    private function linkMethodOf(string $subject): ?string
    {
        global $DB;

        $row = $DB->request(['SELECT' => ['link_method'], 'FROM' => Schema::IDENTITIES, 'WHERE' => ['identity_hash' => \GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks::identityHash(self::ISSUER, $subject)]])->current();

        return is_array($row) ? (string) $row['link_method'] : null;
    }

    public function testNothingLinksByUsernameWhenTheOptionIsOff(): void
    {
        $this->user(['name' => $name = self::unique('alice')]);

        // The name is taken, and linking is off: provisioning is refused rather than duplicated.
        $this->assertRefused('username_taken', $this->identity('sub-1', ['preferred_username' => $name]), ['linkByUsername' => false]);
    }

    public function testNoLinkIsMadeForAnUnknownUserWhenProvisioningIsOffAndLinkingIsOn(): void
    {
        $this->assertRefused('not_linked', $this->identity('sub-1', ['preferred_username' => self::unique('ghost')]), ['provisionUsers' => false]);
    }

    public function testNoLinkIsMadeWhenEveryWayInIsOff(): void
    {
        $this->assertRefused('provisioning_disabled', $this->identity('sub-1', ['preferred_username' => self::unique('ghost')]), ['provisionUsers' => false, 'linkByUsername' => false]);
    }

    // --- privileged accounts -------------------------------------------------------------------

    /** @return iterable<string,array{array<string,int>,bool}> rights of the profile, privileged */
    public static function profiles(): iterable
    {
        yield 'config UPDATE' => [['config' => UPDATE], true];
        yield 'profile UPDATE' => [['profile' => UPDATE], true];
        yield 'user UPDATE' => [['user' => UPDATE], true];
        yield 'rule_ldap UPDATE' => [['rule_ldap' => UPDATE], true];
        yield 'config all rights' => [['config' => READ | UPDATE | CREATE | PURGE], true];
        yield 'config READ only' => [['config' => READ], false];
        yield 'user READ and CREATE' => [['user' => READ | CREATE], false];
        yield 'profile PURGE' => [['profile' => PURGE], false];
        yield 'another right with UPDATE' => [['ticket' => READ | UPDATE | CREATE, 'computer' => UPDATE], false];
        yield 'nothing' => [[], false];
    }

    /** @param array<string,int> $rights */
    #[DataProvider('profiles')]
    public function testAPrivilegedAccountIsNotLinkedUnlessTheOptionIsOn(array $rights, bool $privileged): void
    {
        $user = $this->user(['name' => $name = self::unique('admin')], [], $this->profileWith($rights));
        $identity = $this->identity('sub-1', ['preferred_username' => $name]);

        if ($privileged) {
            $this->assertRefused('privileged_link_refused', $identity);
            $account = $this->resolve($identity, ['linkPrivileged' => true]);
            $this->assertSame((int) $user->getID(), (int) $account->user->getID());
        } else {
            $this->assertSame((int) $user->getID(), (int) $this->resolve($identity)->user->getID());
        }
    }

    public function testAnyAssignedProfileMakesTheAccountPrivileged(): void
    {
        global $DB;

        $user = $this->user(['name' => $name = self::unique('mixed')], [], $this->profileWith(['ticket' => READ]));
        $DB->insert(\Profile_User::getTable(), ['users_id' => $user->getID(), 'profiles_id' => $this->profileWith(['config' => UPDATE]), 'entities_id' => 0, 'is_recursive' => 0, 'is_dynamic' => 0]);

        $this->assertRefused('privileged_link_refused', $this->identity('sub-1', ['preferred_username' => $name]));
    }

    public function testTheSuperAdminProfileIsPrivileged(): void
    {
        $this->user(['name' => $name = self::unique('root')], [], $this->profileId('Super-Admin'));

        $this->assertRefused('privileged_link_refused', $this->identity('sub-1', ['preferred_username' => $name]));
    }

    public function testAnAlreadyLinkedPrivilegedAccountKeepsWorking(): void
    {
        $user = $this->user(['name' => self::unique('root')], [], $this->profileId('Super-Admin'));
        $this->link($user, 'sub-1');

        $this->assertSame((int) $user->getID(), (int) $this->resolve($this->identity('sub-1'))->user->getID());
    }

    // --- ambiguities and conflicts -------------------------------------------------------------

    public function testTwoUsersWithTheSameNameAreAmbiguous(): void
    {
        $name = self::unique('twin');
        $this->user(['name' => $name, 'authtype' => \Auth::DB_GLPI]);
        $this->user(['name' => $name, 'authtype' => \Auth::LDAP, 'password' => '']);

        $this->assertRefused('ambiguous_match', $this->identity('sub-1', ['preferred_username' => $name]));
    }

    public function testTwoUsersWithTheSameVerifiedEmailAreAmbiguous(): void
    {
        $email = self::unique('shared') . '@example.org';
        $this->user([], [$email]);
        $this->user([], [strtoupper($email)]);

        $this->assertRefused(
            'ambiguous_match',
            $this->identity('sub-1', ['preferred_username' => self::unique('nobody'), 'email' => $email, 'email_verified' => true]),
            ['linkByEmail' => true],
        );
    }

    public function testAnEmailAndAUsernameDesignatingDifferentUsersAreAmbiguous(): void
    {
        $email  = self::unique('mail') . '@example.org';
        $byMail = $this->user([], [$email]);
        $byName = $this->user(['name' => $name = self::unique('named')]);

        $this->assertNotSame($byMail->getID(), $byName->getID());
        $this->assertRefused(
            'ambiguous_match',
            $this->identity('sub-1', ['preferred_username' => $name, 'email' => $email, 'email_verified' => true]),
            ['linkByEmail' => true],
        );
    }

    public function testAnEmailAndAUsernameDesignatingTheSameUserLinkByEmail(): void
    {
        $email = self::unique('mail') . '@example.org';
        $user  = $this->user(['name' => $name = self::unique('named')], [$email]);

        $account = $this->resolve(
            $this->identity('sub-1', ['preferred_username' => $name, 'email' => $email, 'email_verified' => true]),
            ['linkByEmail' => true],
        );

        $this->assertSame([(int) $user->getID(), LinkMethod::Email], [(int) $account->user->getID(), $account->method]);
        $this->assertSame('email', $this->linkMethodOf('sub-1'));
    }

    public function testAUserAlreadyLinkedToAnotherIdentityOfTheIssuerIsNotLinkedAgain(): void
    {
        $user = $this->user(['name' => $name = self::unique('alice')]);
        $this->link($user, 'sub-1');
        $links = $this->linkCount();

        $this->assertRefused('already_linked', $this->identity('sub-2', ['preferred_username' => $name]), nothingWritten: false);

        $this->assertSame($links, $this->linkCount());
        $this->assertSame((int) $user->getID(), $this->linkedUser('sub-1'));
        $this->assertNull($this->linkedUser('sub-2'));
    }

    public function testTheSameUserCanBeLinkedToIdentitiesOfAnotherIssuer(): void
    {
        $user = $this->user(['name' => $name = self::unique('alice')]);
        $this->link($user, 'sub-1');

        $account = $this->resolve($this->identity('sub-9', ['preferred_username' => $name], 'https://other-op.example.org'));

        $this->assertSame((int) $user->getID(), (int) $account->user->getID());
    }

    // --- e-mail first link ---------------------------------------------------------------------

    public function testAVerifiedEmailLinksTheUserWhoOwnsIt(): void
    {
        $email = self::unique('mail') . '@example.org';
        $user  = $this->user([], [$email]);

        $account = $this->resolve(
            $this->identity('sub-1', ['preferred_username' => self::unique('other'), 'email' => strtoupper($email), 'email_verified' => true]),
            ['linkByEmail' => true, 'linkByUsername' => false],
        );

        $this->assertSame([(int) $user->getID(), LinkMethod::Email], [(int) $account->user->getID(), $account->method]);
    }

    /** @return iterable<string,array{array<string,mixed>}> */
    public static function emailsThatDoNotLink(): iterable
    {
        yield 'email_verified absent' => [[]];
        yield 'email_verified false' => [['email_verified' => false]];
        yield 'email_verified as string' => [['email_verified' => 'true']];
        yield 'email_verified as one' => [['email_verified' => 1]];
        yield 'address not valid' => [['email_verified' => true, 'email' => 'not an address']];
        yield 'address as list' => [['email_verified' => true, 'email' => ['a@example.org']]];
    }

    /** @param array<string,mixed> $claims */
    #[DataProvider('emailsThatDoNotLink')]
    public function testAnUnverifiedOrUnusableEmailNeverLinks(array $claims): void
    {
        $email = self::unique('mail') . '@example.org';
        $this->user([], [$email]);

        $this->assertRefused(
            'not_linked',
            $this->identity('sub-1', $claims + ['preferred_username' => self::unique('other'), 'email' => $email]),
            ['linkByEmail' => true, 'linkByUsername' => false, 'provisionUsers' => false],
        );
    }

    public function testTheEmailOfADeletedUserDoesNotLink(): void
    {
        $email = self::unique('mail') . '@example.org';
        $this->user(['is_deleted' => 1], [$email]);

        $this->assertRefused(
            'not_linked',
            $this->identity('sub-1', ['preferred_username' => self::unique('other'), 'email' => $email, 'email_verified' => true]),
            ['linkByEmail' => true, 'linkByUsername' => false, 'provisionUsers' => false],
        );
    }

    /** @return iterable<string,array{string,string,string}> existing name, name sent, suffix of the sent name */
    public static function similarNames(): iterable
    {
        yield 'case' => ['bob', 'Bob', ''];
        yield 'accent' => ['jérôme', 'jerome', ''];
        yield 'missing accent in GLPI' => ['jerome', 'jérôme', ''];
        // A trailing space is not a case: claims are trimmed before any use (ClaimReader).
    }

    /** Security review M1: the database collation must not widen the first link by username. */
    #[DataProvider('similarNames')]
    public function testAFirstLinkByUsernameNeedsTheExactName(string $existing, string $sent, string $tail): void
    {
        $id   = bin2hex(random_bytes(5));
        $user = $this->user(['name' => "$existing-$id"]);
        $name = "$sent-$id$tail";

        $this->assertRefused('not_linked', $this->identity('sub-1', ['preferred_username' => $name]), ['provisionUsers' => false]);
        // Provisioning does not create a near-duplicate either.
        $this->assertRefused('username_taken', $this->identity('sub-2', ['preferred_username' => $name]));
        $this->assertNull($this->linkedUser('sub-1'));
        $this->assertNull($this->linkedUser('sub-2'));
        $this->assertNotNull($user->getID());
    }

    public function testAFirstLinkByUsernameStillWorksWithTheExactName(): void
    {
        $user = $this->user(['name' => $name = self::unique('exact')]);

        $account = $this->resolve($this->identity('sub-1', ['preferred_username' => $name]));

        $this->assertSame([(int) $user->getID(), LinkMethod::Username], [(int) $account->user->getID(), $account->method]);
    }

    // --- transitional link (ADR 004 option C) --------------------------------------------------

    public function testTheTransitionalLinkLinksAnAccountOfTheFormerPluginEvenWhenPrivileged(): void
    {
        $user = $this->formerPluginUser($name = self::unique('former'), $this->profileId('Super-Admin'));

        $account = $this->resolve(
            $this->identity('sub-1', ['preferred_username' => $name]),
            ['legacyUsernameLink' => true, 'linkByUsername' => false],
        );

        $this->assertSame([(int) $user->getID(), LinkMethod::LegacyUsername], [(int) $account->user->getID(), $account->method]);
        $this->assertSame('legacy_username', $this->linkMethodOf('sub-1'));
    }

    public function testTheTransitionalLinkDoesNotSkipThePrivilegeCheckForOtherAccounts(): void
    {
        $this->user(['name' => $name = self::unique('local')], [], $this->profileId('Super-Admin'));

        $this->assertRefused(
            'privileged_link_refused',
            $this->identity('sub-1', ['preferred_username' => $name]),
            ['legacyUsernameLink' => true, 'linkByUsername' => false],
        );
    }

    public function testAnAccountOfTheFormerPluginWithAPasswordIsNotOneOfThem(): void
    {
        $this->user(['name' => $name = self::unique('local'), 'authtype' => \Auth::EXTERNAL, 'password' => 'a-hash'], [], $this->profileId('Super-Admin'));

        $this->assertRefused(
            'privileged_link_refused',
            $this->identity('sub-1', ['preferred_username' => $name]),
            ['legacyUsernameLink' => true, 'linkByUsername' => false],
        );
    }

    /** Security review M2: an external account without password that the upgrade did not record. */
    public function testTheTransitionalLinkChecksThePrivilegesOfAnUnrecordedExternalAccount(): void
    {
        $this->formerPluginUser($name = self::unique('remote'), $this->profileId('Super-Admin'), false);

        $this->assertRefused(
            'privileged_link_refused',
            $this->identity('sub-1', ['preferred_username' => $name]),
            ['legacyUsernameLink' => true, 'linkByUsername' => false],
        );
        $this->assertNull($this->linkedUser('sub-1'));
    }

    public function testAnUnrecordedNonPrivilegedExternalAccountIsStillLinkedDuringTheTransition(): void
    {
        $user = $this->formerPluginUser($name = self::unique('remote'), null, false);

        $account = $this->resolve(
            $this->identity('sub-1', ['preferred_username' => $name]),
            ['legacyUsernameLink' => true, 'linkByUsername' => false],
        );

        $this->assertSame([(int) $user->getID(), LinkMethod::LegacyUsername], [(int) $account->user->getID(), $account->method]);
    }

    public function testWithBothOptionsAFormerPluginAccountIsLinkedByTheTransitionalMethodAndOthersByUsername(): void
    {
        $former = $this->formerPluginUser($formerName = self::unique('former'));
        $local  = $this->user(['name' => $localName = self::unique('local')]);

        $first  = $this->resolve($this->identity('sub-1', ['preferred_username' => $formerName]), ['legacyUsernameLink' => true]);
        $second = $this->resolve($this->identity('sub-2', ['preferred_username' => $localName]), ['legacyUsernameLink' => true]);

        $this->assertSame([(int) $former->getID(), LinkMethod::LegacyUsername], [(int) $first->user->getID(), $first->method]);
        $this->assertSame([(int) $local->getID(), LinkMethod::Username], [(int) $second->user->getID(), $second->method]);
    }

    // --- provisioning --------------------------------------------------------------------------

    public function testAnUnknownIdentityIsProvisioned(): void
    {
        $name = self::unique('newbie');

        $account = $this->resolve($this->identity('sub-1', [
            'preferred_username' => $name, 'family_name' => 'Doe', 'given_name' => 'Jane', 'email' => 'jane@example.org',
        ]));

        $user = $account->user;
        $this->assertTrue($account->created);
        $this->assertSame(LinkMethod::Provisioned, $account->method);
        $this->assertSame([$name, 'Doe', 'Jane'], [$user->fields['name'], $user->fields['realname'], $user->fields['firstname']]);
        $this->assertSame(\Auth::EXTERNAL, (int) $user->fields['authtype']);
        $this->assertSame(0, (int) $user->fields['auths_id']);
        $this->assertSame(1, (int) $user->fields['is_active']);
        $this->assertSame(0, (int) $user->fields['is_deleted']);
        $this->assertSame(['jane@example.org'], $this->emailsOf((int) $user->getID()));
        $this->assertSame((int) $user->getID(), $this->linkedUser('sub-1'));
        $this->assertSame('provisioned', $this->linkMethodOf('sub-1'));
        $this->assertNotEmpty($this->assignments((int) $user->getID()), 'The default profile is given');
        $this->assertSame(1, countElementsInTable(\Profile_User::getTable(), ['users_id' => $user->getID(), 'is_dynamic' => 1, 'is_default_profile' => 1]));
        $this->assertStringContainsString($name, implode(' ', $this->loginEvents()));
    }

    public function testASecondLoginReusesTheProvisionedUser(): void
    {
        $name  = self::unique('newbie');
        $first = $this->resolve($this->identity('sub-1', ['preferred_username' => $name]));
        $users = $this->userCount();

        $second = $this->resolve($this->identity('sub-1', ['preferred_username' => $name]));

        $this->assertSame((int) $first->user->getID(), (int) $second->user->getID());
        $this->assertSame([LinkMethod::Existing, false], [$second->method, $second->created]);
        $this->assertSame($users, $this->userCount());
    }

    public function testTheUsernameOfADeletedUserCannotBeReused(): void
    {
        $this->user(['name' => $name = self::unique('gone'), 'is_deleted' => 1]);

        $this->assertRefused('username_taken', $this->identity('sub-1', ['preferred_username' => $name]));
    }

    /** @return iterable<string,array{mixed}> */
    public static function invalidUsernames(): iterable
    {
        yield 'missing' => [null];
        yield 'empty' => [''];
        yield 'blank' => ['   '];
        yield 'with a control character' => ["bad\x00name"];
        yield 'with a line break' => ["bad\nname"];
        yield 'with a semicolon' => ['bad;name'];
        yield 'markup' => ['<b>name</b>'];
        yield 'too long' => [str_repeat('n', 256)];
        yield 'a list' => [['a', 'b']];
        yield 'an object' => [['x' => 'y']];
        yield 'invalid UTF-8' => ["caf\xE9"];
    }

    #[DataProvider('invalidUsernames')]
    public function testAnInvalidUsernameClaimIsRefused(mixed $claim): void
    {
        $this->assertRefused('invalid_claim', $this->identity('sub-1', ['preferred_username' => $claim]));
    }

    public function testTheUsernameIsTrimmedAndANumberIsAValidName(): void
    {
        $account = $this->resolve($this->identity('sub-1', ['preferred_username' => '  ' . ($name = self::unique('padded')) . ' ']));
        $this->assertSame($name, $account->user->fields['name']);

        $account = $this->resolve($this->identity('sub-2', ['preferred_username' => 12345678]));
        $this->assertSame('12345678', $account->user->fields['name']);
    }

    public function testAnIssuerOrASubjectOutOfBoundsIsRefused(): void
    {
        $name = ['preferred_username' => self::unique('x')];

        $this->assertRefused('invalid_claim', $this->identity(str_repeat('s', 256), $name));
        $this->assertRefused('invalid_claim', $this->identity('', $name));
        $this->assertRefused('invalid_claim', $this->identity('sub-1', $name, str_repeat('i', 256)));
        $this->assertRefused('invalid_claim', $this->identity('sub-1', $name, ''));
    }

    public function testAPolicyOfAnotherProviderIsAProgrammingError(): void
    {
        $this->expectException(\LogicException::class);

        $this->resolver->resolve($this->identity('sub-1'), $this->policy(['providerId' => 99]));
    }

    public function testAnOrphanLinkIsRemovedAndTheIdentityIsHandledAsNew(): void
    {
        global $DB;

        $DB->insert(Schema::IDENTITIES, [
            'identity_hash' => \GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks::identityHash(self::ISSUER, 'sub-1'), 'issuer' => self::ISSUER, 'sub' => 'sub-1',
            'providers_id' => self::PROVIDER_ID, 'users_id' => 987654321, 'issuer_hash' => \GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks::issuerHash(self::ISSUER),
            'link_method' => 'username',
        ]);

        $account = $this->resolve($this->identity('sub-1', ['preferred_username' => self::unique('newbie')]));

        $this->assertTrue($account->created);
        $this->assertSame((int) $account->user->getID(), $this->linkedUser('sub-1'));
    }

    // --- status of the user --------------------------------------------------------------------

    /** @return iterable<string,array{array<string,mixed>,string}> */
    public static function unusableUsers(): iterable
    {
        yield 'in the trash' => [['is_deleted' => 1], 'deleted'];
        yield 'inactive' => [['is_active' => 0], 'inactive'];
        yield 'validity ended' => [['end_date' => '2001-01-01 00:00:00'], 'out_of_validity'];
        yield 'validity not started' => [['begin_date' => '2037-01-01 00:00:00'], 'out_of_validity'];
    }

    /** @param array<string,mixed> $fields */
    #[DataProvider('unusableUsers')]
    public function testALinkedUserWhoCannotLogInIsRefused(array $fields, string $reason): void
    {
        $user = $this->user($fields);
        $this->link($user, 'sub-1');

        $this->assertRefused($reason, $this->identity('sub-1'));
    }

    /** @param array<string,mixed> $fields */
    #[DataProvider('unusableUsers')]
    public function testAFirstLinkToAUserWhoCannotLogInIsRefusedWithoutLinking(array $fields, string $reason): void
    {
        $user = $this->user($fields + ['name' => $name = self::unique('alice')]);

        // A deleted user is not a candidate: the name is then taken instead.
        $expected = $reason === 'deleted' ? 'username_taken' : $reason;
        $this->assertRefused($expected, $this->identity('sub-1', ['preferred_username' => $name]));
        $this->assertNull($this->linkedUser('sub-1'));
        $this->assertNotNull($user->getID());
    }

    public function testAValidityThatSpansNowIsAccepted(): void
    {
        $user = $this->user(['begin_date' => '2001-01-01 00:00:00', 'end_date' => '2037-01-01 00:00:00']);
        $this->link($user, 'sub-1');

        $this->assertSame((int) $user->getID(), (int) $this->resolve($this->identity('sub-1'))->user->getID());
    }

    // --- authorization rules -------------------------------------------------------------------

    public function testARuleDenyingTheLoginRefusesItWithoutCreatingAnything(): void
    {
        $this->denyRule('LOGIN', \Rule::PATTERN_IS, $name = self::unique('banned'));

        $this->assertRefused('denied_by_rule', $this->identity('sub-1', ['preferred_username' => $name]));
    }

    public function testARuleDenyingTheLoginAlsoStopsALinkAndAnExistingUser(): void
    {
        $linked = $this->user(['name' => $name = self::unique('linked')]);
        $this->link($linked, 'sub-1');
        $candidate = $this->user(['name' => $candidateName = self::unique('candidate')]);
        $this->denyRule('LOGIN', \Rule::PATTERN_CONTAIN, '-');

        $this->assertRefused('denied_by_rule', $this->identity('sub-1'), ['syncProfiles' => false]);
        $this->assertRefused('denied_by_rule', $this->identity('sub-2', ['preferred_username' => $candidateName]));
        $this->assertNull($this->linkedUser('sub-2'), 'A denied first link is not recorded');
        $this->assertNotNull($candidate->getID());
        $this->assertNotNull($name);
    }

    public function testTheProviderIsACriterionOfTheRules(): void
    {
        $this->denyRule('oidc_provider', \Rule::PATTERN_IS, (string) self::PROVIDER_ID);
        $other = $this->user(['name' => self::unique('other')]);
        $this->link($other, 'sub-9');

        $this->assertRefused('denied_by_rule', $this->identity('sub-9'));
    }

    // U1 (ADR 015): the e-mail reaches the rules only when verified, from the standard claim

    /** @return iterable<string,array{array<string,mixed>,array<string,string>,bool}> claims, attribute map, denied */
    public static function emailsGivenToTheRules(): iterable
    {
        $email = 'someone@rules.example.org';
        yield 'verified standard claim' => [['email' => $email, 'email_verified' => true], [], true];
        yield 'email_verified absent' => [['email' => $email], [], false];
        yield 'email_verified false' => [['email' => $email, 'email_verified' => false], [], false];
        yield 'email_verified as a string' => [['email' => $email, 'email_verified' => 'true'], [], false];
        yield 'email_verified as one' => [['email' => $email, 'email_verified' => 1], [], false];
        yield 'verified but mapped to another claim' => [['mail' => $email, 'email_verified' => true], ['email' => 'mail'], false];
        yield 'verified but the e-mail is not mapped' => [['email' => $email, 'email_verified' => true], ['email' => ''], false];
        yield 'verified but not an address' => [['email' => 'rules.example.org', 'email_verified' => true], [], false];
    }

    /**
     * @param array<string,mixed>  $claims
     * @param array<string,string> $map
     */
    #[DataProvider('emailsGivenToTheRules')]
    public function testOnlyAVerifiedEmailOfTheStandardClaimReachesTheRules(array $claims, array $map, bool $denied): void
    {
        $this->denyRule('MAIL_EMAIL', \Rule::PATTERN_CONTAIN, '@rules.example.org');
        $identity = $this->identity('sub-1', $claims + ['preferred_username' => self::unique('newbie')]);
        $policy   = ['attributeMap' => $map + $this->policy()->attributeMap];

        if ($denied) {
            $this->assertRefused('denied_by_rule', $identity, $policy);
        } else {
            $this->assertTrue($this->resolve($identity, $policy)->created);
        }
    }

    public function testTheEmailGivenToTheRulesIsTheOneOfTheFirstLinkToo(): void
    {
        $this->denyRule('MAIL_EMAIL', \Rule::PATTERN_CONTAIN, '@rules.example.org');
        $user = $this->user(['name' => $name = self::unique('alice')]);

        $this->assertRefused('denied_by_rule', $this->identity('sub-1', ['preferred_username' => $name, 'email' => 'a@rules.example.org', 'email_verified' => true]));
        $this->assertSame((int) $user->getID(), (int) $this->resolve($this->identity('sub-2', ['preferred_username' => $name, 'email' => 'a@rules.example.org']))->user->getID());
    }

    // The contact e-mail kept on the account

    /** @return iterable<string,array{array<string,mixed>,array<string,string>,bool}> claims, attribute map, stored */
    public static function contactEmails(): iterable
    {
        yield 'verified' => [['email_verified' => true], [], true];
        yield 'email_verified absent' => [[], [], true];
        yield 'email_verified false' => [['email_verified' => false], [], false];
        yield 'email_verified as a string' => [['email_verified' => 'false'], [], true];
        yield 'other claim, flag false' => [['email_verified' => false, 'mail' => 'contact@example.org', 'email' => 'x@y.org'], ['email' => 'mail'], true];
        yield 'not mapped' => [[], ['email' => ''], false];
    }

    /**
     * @param array<string,mixed>  $claims
     * @param array<string,string> $map
     */
    #[DataProvider('contactEmails')]
    public function testTheContactEmailIsStoredUnlessTheProviderDeclaresItUnverified(array $claims, array $map, bool $stored): void
    {
        $claims += ['email' => 'contact@example.org'];
        $account = $this->resolve(
            $this->identity('sub-1', $claims + ['preferred_username' => self::unique('newbie')]),
            ['attributeMap' => $map + $this->policy()->attributeMap],
        );

        $this->assertSame($stored ? ['contact@example.org'] : [], $this->emailsOf((int) $account->user->getID()));
    }

    /** @param array<string,mixed> $claims @param array<string,string> $map */
    #[DataProvider('contactEmails')]
    public function testTheContactEmailIsSynchronisedUnderTheSameRule(array $claims, array $map, bool $stored): void
    {
        $user = $this->user(['name' => self::unique('alice')]);
        $this->link($user, 'sub-1');
        $claims += ['email' => 'contact@example.org'];

        $this->resolve($this->identity('sub-1', $claims), ['syncAttributes' => true, 'attributeMap' => $map + $this->policy()->attributeMap]);

        $this->assertSame($stored ? ['contact@example.org'] : [], $this->emailsOf((int) $user->getID()));
    }

    public function testASynchronisedEmailBecomesTheDefaultOne(): void
    {
        $user = $this->user(['name' => self::unique('alice')], ['old@example.org']);
        $this->link($user, 'sub-1');

        $this->resolve($this->identity('sub-1', ['email' => 'new@example.org', 'email_verified' => true]), ['syncAttributes' => true]);

        $this->assertSame('new@example.org', $this->reload((int) $user->getID())->getDefaultEmail());
        $this->assertContains('old@example.org', $this->emailsOf((int) $user->getID()), 'Addresses are never removed');
    }

    // Claims given to the rules

    public function testOnlyTheRuleClaimsOfThePolicyReachTheRules(): void
    {
        $this->declareRuleClaims('roles, organization');
        $this->denyRule('oidc_claim_roles', \Rule::PATTERN_IS, 'BANNED');
        $claims = ['roles' => ['USER', 'BANNED'], 'organization' => 'dsi'];

        $this->assertRefused('denied_by_rule', $this->identity('sub-1', $claims + ['preferred_username' => self::unique('a')]), ['ruleClaims' => ['roles']]);
        // The claim is declared by a provider, but not by the policy of this one: it is not given.
        $this->assertTrue($this->resolve($this->identity('sub-2', $claims + ['preferred_username' => self::unique('b')]), ['ruleClaims' => ['organization']])->created);
        $this->assertTrue($this->resolve($this->identity('sub-3', $claims + ['preferred_username' => self::unique('c')]), ['ruleClaims' => []])->created);
    }

    public function testAMultiValuedClaimMatchesOnAnyValue(): void
    {
        $this->declareRuleClaims('roles');
        $this->denyRule('oidc_claim_roles', \Rule::PATTERN_IS, 'BANNED');

        $this->assertRefused('denied_by_rule', $this->identity('sub-1', ['roles' => ['A', 'BANNED', 'C'], 'preferred_username' => self::unique('a')]), ['ruleClaims' => ['roles']]);
        $this->assertTrue($this->resolve($this->identity('sub-2', ['roles' => ['A', 'C'], 'preferred_username' => self::unique('b')]), ['ruleClaims' => ['roles']])->created);
    }

    /** @return iterable<string,array{mixed}> */
    public static function invalidRuleClaims(): iterable
    {
        yield 'nested list' => [[['x']]];
        yield 'object' => [['a' => 'b']];
        yield 'too many items' => [array_fill(0, 101, 'x')];
        yield 'string too long' => [str_repeat('r', 256)];
        yield 'item too long' => [['ok', str_repeat('r', 256)]];
        yield 'control character' => ["bad\x01"];
        yield 'null in a list' => [['a', null]];
        yield 'invalid UTF-8' => ["caf\xE9"];
    }

    #[DataProvider('invalidRuleClaims')]
    public function testADeclaredRuleClaimWithAnInvalidValueRefusesTheLogin(mixed $value): void
    {
        $this->declareRuleClaims('roles');

        $this->assertRefused('invalid_claim', $this->identity('sub-1', ['roles' => $value, 'preferred_username' => self::unique('a')]), ['ruleClaims' => ['roles']]);
    }

    public function testAnAbsentOrUndeclaredRuleClaimIsIgnored(): void
    {
        $this->declareRuleClaims('roles');

        $this->assertTrue($this->resolve($this->identity('sub-1', ['preferred_username' => self::unique('a')]), ['ruleClaims' => ['roles']])->created);
        $this->assertTrue($this->resolve($this->identity('sub-2', ['preferred_username' => self::unique('b'), 'other' => str_repeat('x', 5000)]), ['ruleClaims' => ['roles']])->created);
    }

    // --- synchronisation -----------------------------------------------------------------------

    public function testAttributesAreSynchronisedWithoutEverEmptyingOrRenaming(): void
    {
        $user = $this->user(['name' => $name = self::unique('alice'), 'realname' => 'Old', 'firstname' => 'Keep']);
        $this->link($user, 'sub-1');

        $this->resolve($this->identity('sub-1', ['preferred_username' => 'renamed-by-op', 'family_name' => 'New', 'given_name' => '']), ['syncAttributes' => true]);

        $fresh = $this->reload((int) $user->getID());
        $this->assertSame([$name, 'New', 'Keep'], [$fresh->fields['name'], $fresh->fields['realname'], $fresh->fields['firstname']]);
    }

    public function testAttributesAreLeftAloneWithoutTheOption(): void
    {
        $user = $this->user(['realname' => 'Old']);
        $this->link($user, 'sub-1');

        $this->resolve($this->identity('sub-1', ['family_name' => 'New']));

        $this->assertSame('Old', $this->reload((int) $user->getID())->fields['realname']);
    }

    public function testMappedValuesAreConvertedToTheGlpiFormatOrIgnored(): void
    {
        $map     = ['language' => 'locale', 'begin_date' => 'valid_from', 'end_date' => 'valid_to', 'phone' => 'phone', 'registration_number' => 'employee'];
        $account = $this->resolve(
            $this->identity('sub-1', [
                'preferred_username' => self::unique('newbie'), 'locale' => 'fr-FR', 'valid_from' => '2001-02-03T04:05:06Z', 'valid_to' => 2000000000,
                'phone' => str_repeat('9', 300), 'employee' => ['E1', 'E2'],
            ]),
            ['attributeMap' => $map + $this->policy()->attributeMap],
        );

        $fields = $account->user->fields;
        $this->assertSame('fr_FR', $fields['language']);
        $this->assertStringStartsWith('2001-02-0', (string) $fields['begin_date']);
        $this->assertStringStartsWith('2033-05-1', (string) $fields['end_date']);
        $this->assertEmpty($fields['phone'], 'A value out of bounds is ignored, not stored');
        $this->assertSame('E1', $fields['registration_number'], 'The first value of a list is used');
    }

    /** @return iterable<string,array{string,mixed}> */
    public static function unconvertible(): iterable
    {
        yield 'unknown language' => ['language', 'xx-YY'];
        yield 'date before 1970' => ['begin_date', '1960-01-01'];
        yield 'date after 2038' => ['end_date', '2999-01-01'];
        yield 'timestamp after 2038' => ['end_date', '4102444800'];
        yield 'not a date' => ['begin_date', 'tomorrow-ish'];
        yield 'negative timestamp' => ['end_date', '-5'];
    }

    #[DataProvider('unconvertible')]
    public function testAValueThatCannotBeConvertedIsNotStored(string $field, mixed $value): void
    {
        $account = $this->resolve(
            $this->identity('sub-1', ['preferred_username' => self::unique('newbie'), 'claim' => $value]),
            ['attributeMap' => [$field => 'claim'] + $this->policy()->attributeMap],
        );

        $this->assertTrue($account->created);
        $this->assertNotSame((string) $value, (string) $account->user->fields[$field]);
    }

    public function testRulesGrantAndWithdrawDynamicProfilesOnlyWithTheSynchronisationOption(): void
    {
        $this->declareRuleClaims('roles');
        $entity     = (int) (new \Entity())->add(['name' => self::unique('phpunit-entity'), 'entities_id' => 0]);
        $technician = $this->profileId('Technician');
        $this->rule([['oidc_claim_roles', \Rule::PATTERN_IS, 'TECH']], ['profiles_id' => $technician, 'entities_id' => $entity, 'is_recursive' => 1]);
        $user   = $this->user(['name' => self::unique('alice')]);
        $manual = $this->profileId('Observer');
        (new \Profile_User())->add(['users_id' => $user->getID(), 'profiles_id' => $manual, 'entities_id' => $entity, 'is_recursive' => 0, 'is_dynamic' => 0]);
        $this->link($user, 'sub-1');
        $policy = ['ruleClaims' => ['roles']];

        $this->resolve($this->identity('sub-1', ['roles' => ['TECH']]), $policy);
        $this->assertNotContains($technician . '@' . $entity, $this->assignments((int) $user->getID()), 'Without the option the rules are not applied');

        $this->resolve($this->identity('sub-1', ['roles' => ['TECH']]), $policy + ['syncProfiles' => true]);
        $this->assertContains($technician . '@' . $entity, $this->assignments((int) $user->getID(), true));

        $this->resolve($this->identity('sub-1', ['roles' => ['OTHER']]), $policy + ['syncProfiles' => true]);
        $this->assertNotContains($technician . '@' . $entity, $this->assignments((int) $user->getID()), 'The dynamic profile is withdrawn');
        $this->assertContains($manual . '@' . $entity, $this->assignments((int) $user->getID(), false), 'A manual assignment is never touched');
    }

    public function testDynamicGroupsAreWithdrawnOnlyWithTheGroupOption(): void
    {
        $this->declareRuleClaims('roles');
        $group = (int) (new \Group())->add(['name' => self::unique('phpunit-group'), 'entities_id' => 0, 'is_recursive' => 1]);
        $this->rule([['oidc_claim_roles', \Rule::PATTERN_IS, 'TECH']], ['specific_groups_id' => $group]);
        $user = $this->user(['name' => self::unique('alice')]);
        $this->link($user, 'sub-1');
        $policy = ['ruleClaims' => ['roles'], 'syncProfiles' => true];

        $this->resolve($this->identity('sub-1', ['roles' => ['TECH']]), $policy + ['syncGroups' => true]);
        $this->assertSame(1, countElementsInTable(\Group_User::getTable(), ['users_id' => $user->getID(), 'groups_id' => $group, 'is_dynamic' => 1]));

        $this->resolve($this->identity('sub-1', ['roles' => ['OTHER']]), $policy + ['syncGroups' => false]);
        $this->assertSame(1, countElementsInTable(\Group_User::getTable(), ['users_id' => $user->getID(), 'groups_id' => $group]), 'Kept without the group option');

        $this->resolve($this->identity('sub-1', ['roles' => ['OTHER']]), $policy + ['syncGroups' => true]);
        $this->assertSame(0, countElementsInTable(\Group_User::getTable(), ['users_id' => $user->getID(), 'groups_id' => $group]));
    }

    public function testAnExistingUserWithoutAnyAssignmentGetsTheDefaultProfileWhenRulesAreApplied(): void
    {
        $user = $this->user(['name' => self::unique('alice')]);
        $this->link($user, 'sub-1');
        $this->assertSame([], $this->assignments((int) $user->getID()));

        $this->resolve($this->identity('sub-1'), ['syncProfiles' => true]);

        $this->assertNotEmpty($this->assignments((int) $user->getID()));
    }
}
