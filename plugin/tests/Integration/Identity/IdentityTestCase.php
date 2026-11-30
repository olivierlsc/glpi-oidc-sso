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

use GlpiPlugin\Oidcsso\Identity\Internal\IdentityLinks;
use GlpiPlugin\Oidcsso\Identity\LinkMethod;
use GlpiPlugin\Oidcsso\Identity\MfaPolicy;
use GlpiPlugin\Oidcsso\Identity\ProviderPolicy;
use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Oidc\VerifiedIdentity;
use GlpiPlugin\Oidcsso\Tests\Fixtures\FrozenClock;
use GlpiPlugin\Oidcsso\Tests\Integration\IntegrationTestCase;

/**
 * Base of the identity tests: users, profiles, rules, identity links, policies and identities built
 * directly in the (rolled back) database, so that each test states exactly the situation it needs.
 */
abstract class IdentityTestCase extends IntegrationTestCase
{
    protected const ISSUER = 'https://op.example.org';
    protected const PROVIDER_ID = 7;

    /** @var array<mixed>|null */
    private ?array $session;

    protected FrozenClock $clock;

    /** Last GLPI event of the instance when the test started. */
    private int $lastEventId = 0;

    protected function setUp(): void
    {
        global $DB;

        parent::setUp();
        $this->session                      = $_SESSION ?? null;
        $_SESSION['glpi_currenttime']       = date('Y-m-d H:i:s');
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        $this->clock                        = new FrozenClock(time());
        $this->lastEventId                  = (int) $DB->doQuery('SELECT IFNULL(MAX(id), 0) AS last FROM ' . \Glpi\Event::getTable())->fetch_assoc()['last'];
        // The active authorization rules of the instance must not interfere (rolled back).
        $DB->update(\Rule::getTable(), ['is_active' => 0], ['sub_type' => \RuleRight::class]);
        $this->reloadRules();
    }

    protected function tearDown(): void
    {
        $this->reloadRules();
        $_SESSION = $this->session ?? [];
        parent::tearDown();
    }

    // --- users ---------------------------------------------------------------------------------

    protected static function unique(string $prefix = 'phpunit'): string
    {
        return $prefix . '-' . bin2hex(random_bytes(5));
    }

    /**
     * User inserted as it is, without hooks: the situation tests need, not what GLPI would create.
     *
     * @param array<string,mixed> $fields columns of glpi_users
     * @param list<string>        $emails
     */
    protected function user(array $fields = [], array $emails = [], ?int $profile = null): \User
    {
        global $DB;

        $DB->insert(\User::getTable(), $fields + [
            'name' => self::unique(), 'authtype' => \Auth::DB_GLPI, 'auths_id' => 0, 'password' => 'not-empty', 'is_active' => 1,
            'is_deleted' => 0, 'entities_id' => 0, 'language' => 'en_GB',
        ]);
        $id = (int) $DB->insertId();
        foreach ($emails as $index => $email) {
            $DB->insert(\UserEmail::getTable(), ['users_id' => $id, 'email' => $email, 'is_default' => $index === 0 ? 1 : 0, 'is_dynamic' => 0]);
        }
        if ($profile !== null) {
            $DB->insert(\Profile_User::getTable(), ['users_id' => $id, 'profiles_id' => $profile, 'entities_id' => 0, 'is_recursive' => 1, 'is_dynamic' => 0]);
        }

        return $this->reload($id);
    }

    /** Account as the former plugin created it (external, no password), recorded by the upgrade. */
    protected function formerPluginUser(?string $name = null, ?int $profile = null, bool $recorded = true): \User
    {
        global $DB;

        $user = $this->user(['name' => $name ?? self::unique(), 'authtype' => \Auth::EXTERNAL, 'password' => ''], [], $profile);
        if ($recorded) {
            $DB->insert(\GlpiPlugin\Oidcsso\Install\Schema::LEGACY_USERS, ['users_id' => (int) $user->getID()]);
        }

        return $user;
    }

    protected function reload(int $id): \User
    {
        $user = new \User();
        $this->assertTrue($user->getFromDB($id), "User $id must exist");

        return $user;
    }

    protected function userByName(string $name): ?\User
    {
        $user = new \User();

        return $user->getFromDBbyName($name) ? $user : null;
    }

    protected function userCount(): int
    {
        return countElementsInTable(\User::getTable());
    }

    protected function linkCount(): int
    {
        return countElementsInTable(Schema::IDENTITIES);
    }

    /** @return list<string> */
    protected function emailsOf(int $usersId): array
    {
        global $DB;

        $emails = [];
        foreach ($DB->request(['SELECT' => ['email'], 'FROM' => \UserEmail::getTable(), 'WHERE' => ['users_id' => $usersId], 'ORDER' => 'id']) as $row) {
            $emails[] = (string) $row['email'];
        }

        return $emails;
    }

    protected function profileId(string $name): int
    {
        return (int) array_key_first(getAllDataFromTable(\Profile::getTable(), ['name' => $name]));
    }

    /**
     * Profile with exactly these rights (name => bit mask), everything else at 0.
     *
     * @param array<string,int> $rights
     */
    protected function profileWith(array $rights): int
    {
        global $DB;

        $id = (int) (new \Profile())->add(['name' => self::unique('phpunit-profile'), 'interface' => 'central']);
        $this->assertGreaterThan(0, $id);
        $DB->update(\ProfileRight::getTable(), ['rights' => 0], ['profiles_id' => $id]);
        foreach ($rights as $name => $mask) {
            if (countElementsInTable(\ProfileRight::getTable(), ['profiles_id' => $id, 'name' => $name]) === 0) {
                $DB->insert(\ProfileRight::getTable(), ['profiles_id' => $id, 'name' => $name, 'rights' => $mask]);
            } else {
                $DB->update(\ProfileRight::getTable(), ['rights' => $mask], ['profiles_id' => $id, 'name' => $name]);
            }
        }

        return $id;
    }

    // --- links ---------------------------------------------------------------------------------

    protected function link(\User $user, string $subject, ?string $issuer = null, LinkMethod $method = LinkMethod::Username): void
    {
        $linked = (new IdentityLinks($this->clock))->create(self::PROVIDER_ID, $issuer ?? self::ISSUER, $subject, (int) $user->getID(), $method);
        $this->assertSame((int) $user->getID(), $linked);
    }

    protected function linkedUser(string $subject, ?string $issuer = null): ?int
    {
        return (new IdentityLinks($this->clock))->findUserId($issuer ?? self::ISSUER, $subject);
    }

    // --- policy and identity -------------------------------------------------------------------

    /** @param array<string,mixed> $overrides ProviderPolicy constructor arguments */
    protected function policy(array $overrides = []): ProviderPolicy
    {
        return new ProviderPolicy(...($overrides + [
            'providerId'         => self::PROVIDER_ID,
            'providerName'       => 'Corporate',
            'attributeMap'       => ['name' => 'preferred_username', 'email' => 'email', 'realname' => 'family_name', 'firstname' => 'given_name'],
            'ruleClaims'         => [],
            'provisionUsers'     => true,
            'linkByEmail'        => false,
            'linkByUsername'     => true,
            'legacyUsernameLink' => false,
            'linkPrivileged'     => false,
            'syncAttributes'     => false,
            'syncProfiles'       => false,
            'syncGroups'         => false,
            'mfaPolicy'          => MfaPolicy::GlpiTotp,
            'rpLogout'           => false,
            'reauthEnabled'      => true,
            'backchannelLogout'  => false,
        ]));
    }

    /**
     * Identity as OidcClient builds it: "email_verified" is true only for the boolean true.
     *
     * @param array<string,mixed> $claims
     */
    protected function identity(string $subject, array $claims = [], ?string $issuer = null, ?string $sessionId = null, ?int $authTime = null): VerifiedIdentity
    {
        $claims += ['sub' => $subject];

        return new VerifiedIdentity(
            self::PROVIDER_ID,
            $issuer ?? self::ISSUER,
            $subject,
            $claims,
            ($claims['email_verified'] ?? null) === true,
            $authTime,
            $sessionId,
            null,
            [],
            $this->clock->time + 300,
        );
    }

    // --- rules ---------------------------------------------------------------------------------

    /** GLPI keeps the rule list in memory for the whole process. */
    protected function reloadRules(): void
    {
        $list       = \SingletonRuleList::getInstance(\RuleRight::class, 0);
        $list->list = [];
        $list->load = 0;
    }

    /**
     * Authorization rule.
     *
     * @param list<array{0:string,1:int,2:string}> $criteria [criterion, condition, pattern]
     * @param array<string,int|string>             $actions  field => value ("assign")
     */
    protected function rule(array $criteria, array $actions): int
    {
        $id = (int) (new \RuleRight())->add([
            'name' => self::unique('phpunit-rule'), 'sub_type' => \RuleRight::class, 'match' => \Rule::AND_MATCHING,
            'is_active' => 1, 'entities_id' => 0, 'is_recursive' => 1,
        ]);
        $this->assertGreaterThan(0, $id);
        foreach ($criteria as [$criterion, $condition, $pattern]) {
            $this->assertNotFalse((new \RuleCriteria())->add(['rules_id' => $id, 'criteria' => $criterion, 'condition' => $condition, 'pattern' => $pattern]));
        }
        foreach ($actions as $field => $value) {
            $this->assertNotFalse((new \RuleAction())->add(['rules_id' => $id, 'action_type' => 'assign', 'field' => $field, 'value' => $value]));
        }
        $this->reloadRules();

        return $id;
    }

    /** Refuses the login when the criterion matches. */
    protected function denyRule(string $criterion, int $condition, string $pattern): int
    {
        return $this->rule([[$criterion, $condition, $pattern]], ['_deny_login' => 1]);
    }

    /** Provider row declaring rule claims: only declared claims are criteria of the rules. */
    protected function declareRuleClaims(string $claims): void
    {
        global $DB;

        $DB->insert(Schema::PROVIDERS, [
            'name' => 'phpunit-' . self::unique(), 'issuer' => self::ISSUER, 'client_id' => self::unique('client'), 'client_secret' => 'x',
            'rule_claims' => $claims,
        ]);
        $this->reloadRules();
    }

    /** @return list<string> "profiles_id@entities_id" of the assignments of the user */
    protected function assignments(int $usersId, ?bool $dynamic = null): array
    {
        global $DB;

        $where = ['users_id' => $usersId] + ($dynamic === null ? [] : ['is_dynamic' => $dynamic ? 1 : 0]);
        $out   = [];
        foreach ($DB->request(['FROM' => \Profile_User::getTable(), 'WHERE' => $where]) as $row) {
            $out[] = $row['profiles_id'] . '@' . $row['entities_id'];
        }
        sort($out);

        return $out;
    }

    /** @return list<string> messages of the GLPI events of the "login" service written by the test, oldest first */
    protected function loginEvents(): array
    {
        global $DB;

        $messages = [];
        foreach ($DB->request(['SELECT' => ['message'], 'FROM' => \Glpi\Event::getTable(), 'WHERE' => ['service' => 'login', ['id' => ['>', $this->lastEventId]]], 'ORDER' => 'id']) as $row) {
            $messages[] = (string) $row['message'];
        }

        return $messages;
    }
}
