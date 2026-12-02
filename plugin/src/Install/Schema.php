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

namespace GlpiPlugin\Oidcsso\Install;

use DisplayPreference;
use Glpi\DBAL\QuerySubQuery;
use GlpiPlugin\Oidcsso\Provider;
use Migration;
use Rule;
use RuleCriteria;
use RuleRight;
use Session;

/**
 * Database schema of the plugin (architecture §8): install, upgrade and uninstall.
 *
 * Every step checks what already exists, so install() can be run any number of times: the version
 * of a development install ("dev") does not tell which schema it has.
 *
 * Table and column names and definitions are constants of this class: no value coming from a
 * request or from the database is ever put in a schema statement.
 */
final class Schema
{
    public const PROVIDERS     = 'glpi_plugin_oidcsso_providers';
    public const IDENTITIES    = 'glpi_plugin_oidcsso_identities';
    public const SESSIONS      = 'glpi_plugin_oidcsso_sessions';
    public const LOGOUT_TOKENS = 'glpi_plugin_oidcsso_logout_tokens';

    /**
     * Accounts of the former plugin, recorded once by the upgrade: the only ones the transitional
     * username link may take without the privilege check (ADR 004, security review M2).
     */
    public const LEGACY_USERS  = 'glpi_plugin_oidcsso_legacy_users';

    public const TABLES = [self::PROVIDERS, self::IDENTITIES, self::SESSIONS, self::LOGOUT_TOKENS, self::LEGACY_USERS];

    /**
     * Columns of the providers table, without "id". Used both to create the table and to add the
     * columns an older table lacks. The order matters: "sync_profiles" is filled from
     * "sync_on_login" when it is added.
     */
    private const PROVIDER_COLUMNS = [
        'name'                       => 'varchar(255) NOT NULL',
        'issuer'                     => 'varchar(255) NOT NULL',
        'client_id'                  => 'varchar(255) NOT NULL',
        'client_secret'              => 'text',
        'scope'                      => "varchar(255) NOT NULL DEFAULT 'openid profile email'",
        'map_name'                   => "varchar(64) NOT NULL DEFAULT 'login'",
        'map_realname'               => "varchar(64) NOT NULL DEFAULT 'family_name'",
        'map_firstname'              => "varchar(64) NOT NULL DEFAULT 'given_name'",
        'map_email'                  => "varchar(64) NOT NULL DEFAULT 'email'",
        'map_phone'                  => "varchar(64) NOT NULL DEFAULT 'phone_number'",
        'map_mobile'                 => "varchar(64) NOT NULL DEFAULT ''",
        'map_registration_number'    => "varchar(64) NOT NULL DEFAULT 'employee_number'",
        'map_phone2'                 => "varchar(64) NOT NULL DEFAULT ''",
        'map_nickname'               => "varchar(64) NOT NULL DEFAULT ''",
        'map_language'               => "varchar(64) NOT NULL DEFAULT ''",
        'map_timezone'               => "varchar(64) NOT NULL DEFAULT ''",
        'map_begin_date'             => "varchar(64) NOT NULL DEFAULT ''",
        'map_end_date'               => "varchar(64) NOT NULL DEFAULT ''",
        'logout_enabled'             => 'tinyint NOT NULL DEFAULT 0',
        'sync_on_login'              => 'tinyint NOT NULL DEFAULT 0',
        'sync_profiles'              => 'tinyint NOT NULL DEFAULT 0',
        'sync_groups'                => 'tinyint NOT NULL DEFAULT 0',
        'rule_claims'                => "varchar(255) NOT NULL DEFAULT ''",
        'signing_algs'               => "varchar(255) NOT NULL DEFAULT 'RS256'",
        'clock_skew'                 => 'smallint NOT NULL DEFAULT 60',
        'provision_users'            => 'tinyint NOT NULL DEFAULT 1',
        'link_by_email'              => 'tinyint NOT NULL DEFAULT 0',
        'link_by_username'           => 'tinyint NOT NULL DEFAULT 1',
        'link_privileged'            => 'tinyint NOT NULL DEFAULT 0',
        'legacy_username_link'       => 'tinyint NOT NULL DEFAULT 0',
        'mfa_policy'                 => "varchar(32) NOT NULL DEFAULT 'glpi_totp'",
        'is_auto_redirect'           => 'tinyint NOT NULL DEFAULT 0',
        'backchannel_logout_enabled' => 'tinyint NOT NULL DEFAULT 0',
        'is_active'                  => 'tinyint NOT NULL DEFAULT 1',
        'date_creation'              => 'timestamp NULL DEFAULT NULL',
        'date_mod'                   => 'timestamp NULL DEFAULT NULL',
    ];

    /**
     * Definition used when a column is ADDED to an existing table, when it differs from the final
     * one: existing providers must keep the behaviour they had, the final default only applies to
     * the providers created afterwards.
     */
    private const UPGRADE_DEFINITIONS = [
        'link_by_username' => 'tinyint NOT NULL DEFAULT 0',
    ];

    /**
     * Columns of earlier versions that nothing reads any more, dropped by the upgrade (architecture
     * §11). "verify_signature": the signature is always verified now (ADR 012). "reauth_enabled":
     * the OIDC re-authentication strategy for GLPI 12 was withdrawn (ADR 016).
     */
    private const OBSOLETE_PROVIDER_COLUMNS = [
        'verify_signature', 'user_claim', 'map_roles', 'role_rules', 'map_groups', 'group_rules',
        'map_entities', 'entity_rules', 'rights_mode', 'sync_entity', 'reauth_enabled',
    ];

    /** Installs the schema, or upgrades the one of an earlier version. */
    public static function install(Migration $migration): void
    {
        global $DB;

        $upgrading = $DB->tableExists(self::PROVIDERS, false);
        if ($upgrading) {
            self::upgradeProviders($migration);
        } else {
            self::createProviders();
        }
        self::createIdentities();
        self::createSessions();
        self::createLogoutTokens();
        self::createLegacyUsers($upgrading);

        $migration->executeMigration();
    }

    /**
     * Removes everything the plugin stored. GLPI users are kept. The plugin declares no right and
     * no configuration value of its own.
     */
    public static function uninstall(): void
    {
        global $DB;

        // First: updating a rule needs the criteria of the plugin, which read the providers table.
        self::deactivateRules();

        $DB->delete(DisplayPreference::getTable(), ['itemtype' => Provider::class]);

        foreach (self::TABLES as $table) {
            $DB->dropTable($table, true);
        }
    }

    private static function createProviders(): void
    {
        $columns = [];
        foreach (self::PROVIDER_COLUMNS as $name => $definition) {
            $columns[] = "`$name` $definition";
        }
        $columns[] = 'UNIQUE KEY `issuer_client` (`issuer`, `client_id`)';
        $columns[] = 'KEY `is_active` (`is_active`)';

        self::createTable(self::PROVIDERS, $columns);
    }

    /** Brings an existing providers table to the current columns. Existing values are kept. */
    private static function upgradeProviders(Migration $migration): void
    {
        global $DB;

        $table = self::PROVIDERS;

        // First versions: "user_claim" held the claim of the username.
        if (!$DB->fieldExists($table, 'map_name', false) && $DB->fieldExists($table, 'user_claim', false)) {
            $migration->changeField($table, 'user_claim', 'map_name', self::PROVIDER_COLUMNS['map_name']);
            $migration->migrationOneTable($table);
        }

        foreach (self::PROVIDER_COLUMNS as $name => $definition) {
            if ($name === 'legacy_username_link') {
                continue;
            }
            $options = [];
            if ($name === 'sync_profiles') {
                // Profile synchronisation used to be tied to attribute synchronisation: kept as is.
                $options['update'] = '`sync_on_login`';
            }
            $migration->addField($table, $name, self::UPGRADE_DEFINITIONS[$name] ?? $definition, $options);
        }
        $migration->migrationOneTable($table);

        // New default of the providers created from now on (also repairs an interrupted upgrade).
        foreach (self::UPGRADE_DEFINITIONS as $name => $initial) {
            $default = $DB->listFields($table, false)[$name]['Default'] ?? null;
            if (!str_ends_with(self::PROVIDER_COLUMNS[$name], "DEFAULT '$default'")
                && !str_ends_with(self::PROVIDER_COLUMNS[$name], "DEFAULT $default")) {
                $migration->changeField($table, $name, $name, self::PROVIDER_COLUMNS[$name]);
                $migration->migrationOneTable($table);
            }
        }

        foreach (self::OBSOLETE_PROVIDER_COLUMNS as $name) {
            $migration->dropField($table, $name);
        }
        $migration->migrationOneTable($table);

        // Providers that exist before the upgrade keep finding their users by username until each
        // of them is linked (ADR 004). The column is added with a default of 1, which sets the
        // existing rows in the same statement, then the default becomes 0 for new providers. An
        // interrupted upgrade therefore never leaves existing providers without the flag.
        $migration->addField($table, 'legacy_username_link', 'tinyint NOT NULL DEFAULT 1');
        $migration->migrationOneTable($table);

        $default = $DB->listFields($table, false)['legacy_username_link']['Default'] ?? null;
        if ((string) $default !== '0') {
            $migration->changeField(
                $table,
                'legacy_username_link',
                'legacy_username_link',
                self::PROVIDER_COLUMNS['legacy_username_link'],
            );
            $migration->migrationOneTable($table);
        }
    }

    private static function createIdentities(): void
    {
        $sign = \DBConnection::getDefaultPrimaryKeySignOption();

        self::createTable(self::IDENTITIES, [
            '`identity_hash` char(64) NOT NULL',
            '`issuer` varchar(255) NOT NULL',
            '`sub` varchar(255) NOT NULL',
            "`providers_id` int $sign NOT NULL DEFAULT 0",
            "`users_id` int $sign NOT NULL DEFAULT 0",
            '`issuer_hash` char(64) NOT NULL',
            '`link_method` varchar(32) NOT NULL',
            '`date_creation` timestamp NULL DEFAULT NULL',
            '`last_login` timestamp NULL DEFAULT NULL',
            'UNIQUE KEY `identity_hash` (`identity_hash`)',
            'UNIQUE KEY `users_id_issuer_hash` (`users_id`, `issuer_hash`)',
            'KEY `users_id` (`users_id`)',
        ]);
    }

    private static function createSessions(): void
    {
        $sign = \DBConnection::getDefaultPrimaryKeySignOption();

        self::createTable(self::SESSIONS, [
            '`session_ref` char(64) NOT NULL',
            "`providers_id` int $sign NOT NULL DEFAULT 0",
            "`users_id` int $sign NOT NULL DEFAULT 0",
            '`identity_hash` char(64) NOT NULL',
            '`sid_hash` char(64) DEFAULT NULL',
            '`core_session_uid` varchar(64) DEFAULT NULL',
            '`date_creation` timestamp NULL DEFAULT NULL',
            '`date_closed` timestamp NULL DEFAULT NULL',
            '`date_revoked` timestamp NULL DEFAULT NULL',
            'UNIQUE KEY `session_ref` (`session_ref`)',
            'KEY `identity_hash` (`identity_hash`)',
            'KEY `sid_hash` (`sid_hash`)',
        ]);
    }

    private static function createLogoutTokens(): void
    {
        $sign = \DBConnection::getDefaultPrimaryKeySignOption();

        self::createTable(self::LOGOUT_TOKENS, [
            "`providers_id` int $sign NOT NULL DEFAULT 0",
            '`jti_hash` char(64) NOT NULL',
            '`date_expiration` timestamp NULL DEFAULT NULL',
            'UNIQUE KEY `providers_id_jti_hash` (`providers_id`, `jti_hash`)',
            'KEY `date_expiration` (`date_expiration`)',
        ]);
    }

    /**
     * Created once. On the upgrade of an instance whose providers use the transitional username
     * link, records the accounts the former plugin created: external, no directory, no password,
     * not deleted, not linked yet. Accounts created later by another mechanism are never added.
     *
     * Nothing is recorded when GLPI also authenticates users by REMOTE_USER-like variables or by
     * x509 certificates: their accounts look exactly the same, so none is exempted from the
     * privilege check (security review M2).
     */
    private static function createLegacyUsers(bool $upgrading): void
    {
        global $DB;

        if ($DB->tableExists(self::LEGACY_USERS, false)) {
            return;
        }
        $sign = \DBConnection::getDefaultPrimaryKeySignOption();
        self::createTable(self::LEGACY_USERS, [
            "`users_id` int $sign NOT NULL DEFAULT 0",
            'UNIQUE KEY `users_id` (`users_id`)',
        ]);

        if (
            !$upgrading
            || self::otherExternalAuthenticationConfigured()
            || countElementsInTable(self::PROVIDERS, ['legacy_username_link' => 1]) === 0
        ) {
            return;
        }

        $users = $DB->request([
            'SELECT' => ['id'],
            'FROM'   => \User::getTable(),
            'WHERE'  => [
                'authtype'   => \Auth::EXTERNAL,
                'auths_id'   => 0,
                'is_deleted' => 0,
                'OR'         => [['password' => null], ['password' => '']],
                'NOT'        => ['id' => new QuerySubQuery(['SELECT' => 'users_id', 'FROM' => self::IDENTITIES])],
            ],
        ]);
        foreach ($users as $row) {
            $DB->insert(self::LEGACY_USERS, ['users_id' => (int) $row['id']]);
        }
    }

    /** GLPI settings of the other authentications that create external accounts without directory. */
    private static function otherExternalAuthenticationConfigured(): bool
    {
        global $CFG_GLPI;

        return (int) ($CFG_GLPI['ssovariables_id'] ?? 0) > 0
            || trim((string) ($CFG_GLPI['x509_email_field'] ?? '')) !== '';
    }

    /**
     * Creates a table with an "id" primary key, unless it exists.
     *
     * @param list<string> $definitions column and key definitions, from constants of this class
     */
    private static function createTable(string $table, array $definitions): void
    {
        global $DB;

        if ($DB->tableExists($table, false)) {
            return;
        }
        $charset   = \DBConnection::getDefaultCharset();
        $collation = \DBConnection::getDefaultCollation();
        $sign      = \DBConnection::getDefaultPrimaryKeySignOption();
        $body      = implode(', ', $definitions);

        // Schema statements are not covered by the query builder: same practice as the core.
        $DB->doQuery(
            "CREATE TABLE `$table` (`id` int $sign NOT NULL AUTO_INCREMENT, $body, PRIMARY KEY (`id`))"
            . " ENGINE=InnoDB DEFAULT CHARSET=$charset COLLATE=$collation ROW_FORMAT=DYNAMIC"
        );
    }

    /**
     * Deactivates the authorization rules that use a criterion of the plugin. They are not edited:
     * removing only these criteria could make a rule broader and grant its rights to other users.
     */
    private static function deactivateRules(): void
    {
        global $DB;

        $iterator = $DB->request([
            'SELECT'     => ['r.id', 'r.name'],
            'DISTINCT'   => true,
            'FROM'       => Rule::getTable() . ' AS r',
            'INNER JOIN' => [RuleCriteria::getTable() . ' AS c' => ['ON' => ['c' => 'rules_id', 'r' => 'id']]],
            'WHERE'      => [
                'r.sub_type'  => RuleRight::class,
                'r.is_active' => 1,
                'OR'          => [
                    ['c.criteria' => 'oidc_provider'],
                    ['c.criteria' => ['LIKE', 'oidc\\_claim\\_%']],
                ],
            ],
        ]);

        $names = [];
        foreach (iterator_to_array($iterator, false) as $row) {
            if (!(new RuleRight())->update(['id' => (int) $row['id'], 'is_active' => 0])) {
                throw new \RuntimeException(sprintf('Unable to deactivate the authorization rule %d.', $row['id']));
            }
            $names[] = (string) $row['name'];
        }

        if ($names !== []) {
            Session::addMessageAfterRedirect(
                htmlescape(sprintf(
                    __('Authorization rules using OpenID Connect criteria have been deactivated: %s', 'oidcsso'),
                    implode(', ', $names),
                )),
                false,
                WARNING,
            );
        }
    }
}
