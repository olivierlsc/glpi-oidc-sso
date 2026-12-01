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

namespace GlpiPlugin\Oidcsso\Tests\Lifecycle;

use GlpiPlugin\Oidcsso\Install\Schema;
use GlpiPlugin\Oidcsso\Provider;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Installation, upgrade and removal of the plugin schema.
 *
 * DESTRUCTIVE: drops the plugin tables and commits. It only runs when OIDCSSO_SCHEMA_TESTS=1, which
 * "docker/e2e.sh lifecycle" sets on the disposable test stack. It is not part of the default suites.
 * The tables are installed again, empty, at the end.
 */
final class SchemaLifecycleTest extends TestCase
{
    /** Columns of earlier versions dropped by the upgrade. */
    private const OBSOLETE_COLUMNS = [
        'verify_signature', 'user_claim', 'map_roles', 'role_rules', 'map_groups', 'group_rules',
        'map_entities', 'entity_rules', 'rights_mode', 'sync_entity', 'reauth_enabled',
    ];

    private const OLD_FIXTURES = ['e098a4b.sql', 'pre_mapping.sql'];

    /** @var list<int> */
    private array $rules = [];

    protected function setUp(): void
    {
        if (getenv('OIDCSSO_SCHEMA_TESTS') !== '1') {
            $this->markTestSkipped('Destructive: run with "docker/e2e.sh lifecycle <11|12>".');
        }
        require_once dirname(__DIR__, 2) . '/hook.php';
        $this->dropTables();
    }

    protected function tearDown(): void
    {
        if (getenv('OIDCSSO_SCHEMA_TESTS') !== '1') {
            return;
        }
        $this->dropTables();
        $this->install();
        // After the installation: deleting a rule calls the plugin criteria, which need the tables.
        foreach ($this->rules as $id) {
            (new \Rule())->delete(['id' => $id], true);
        }
    }

    private function dropTables(): void
    {
        global $DB;

        foreach (Schema::TABLES as $table) {
            $DB->doQuery("DROP TABLE IF EXISTS `$table`");
        }
        $DB->clearSchemaCache();
    }

    /** The function GLPI calls to install and to upgrade. */
    private function install(): void
    {
        global $DB;

        ob_start();
        try {
            $this->assertTrue(plugin_oidcsso_install());
        } finally {
            ob_end_clean();
        }
        $DB->clearSchemaCache();
    }

    private function uninstall(): void
    {
        global $DB;

        ob_start();
        try {
            $this->assertTrue(plugin_oidcsso_uninstall());
        } finally {
            ob_end_clean();
        }
        $DB->clearSchemaCache();
    }

    private function load(string $fixture): void
    {
        global $DB;

        $sql = (string) file_get_contents(dirname(__DIR__) . '/Fixtures/schema/' . $fixture);
        $sql = (string) preg_replace('/^--.*$/m', '', $sql);
        foreach (preg_split('/;\s*$/m', $sql, -1, PREG_SPLIT_NO_EMPTY) as $statement) {
            if (trim($statement) !== '') {
                $DB->doQuery($statement);
            }
        }
        $DB->clearSchemaCache();
    }

    /** @return list<array<string,mixed>> */
    private function select(string $sql): array
    {
        global $DB;

        return $DB->doQuery($sql)->fetch_all(MYSQLI_ASSOC);
    }

    /** @return array<string,string> "table.column" => definition */
    private function columns(): array
    {
        $columns = [];
        foreach ($this->select(
            'SELECT table_name AS t, column_name AS c, column_type AS ty, is_nullable AS n, column_default AS d,'
            . ' collation_name AS co, extra AS e FROM information_schema.columns'
            . " WHERE table_schema = DATABASE() AND table_name LIKE 'glpi\\_plugin\\_oidcsso\\_%' ORDER BY 1, 2"
        ) as $row) {
            // "int(10) unsigned" and "int unsigned" are the same type.
            $type = preg_replace('/int\(\d+\)/', 'int', $row['ty']);
            $columns["{$row['t']}.{$row['c']}"] = implode('|', [$type, $row['n'], $row['d'] ?? '-', $row['co'] ?? '-', $row['e']]);
        }

        return $columns;
    }

    /** @return array<string,string> "table.index" => "unique|columns" */
    private function indexes(): array
    {
        $indexes = [];
        foreach ($this->select(
            'SELECT table_name AS t, index_name AS i, non_unique AS u,'
            . ' GROUP_CONCAT(column_name ORDER BY seq_in_index) AS c FROM information_schema.statistics'
            . " WHERE table_schema = DATABASE() AND table_name LIKE 'glpi\\_plugin\\_oidcsso\\_%' GROUP BY 1, 2, 3 ORDER BY 1, 2"
        ) as $row) {
            $indexes["{$row['t']}.{$row['i']}"] = ($row['u'] ? 'index|' : 'unique|') . $row['c'];
        }

        return $indexes;
    }

    /** @return array<int,array<string,mixed>> providers by id */
    private function providers(): array
    {
        return array_column($this->select('SELECT * FROM `' . Schema::PROVIDERS . '` ORDER BY id'), null, 'id');
    }

    public function testAFreshInstallationCreatesTheDocumentedSchema(): void
    {
        $this->install();

        $names = [];
        foreach (array_keys($this->columns()) as $key) {
            [$table, $column] = explode('.', $key);
            $names[substr($table, strlen('glpi_plugin_oidcsso_'))][] = $column;
        }
        $this->assertEqualsCanonicalizing(['providers', 'identities', 'sessions', 'logout_tokens', 'legacy_users'], array_keys($names));
        $this->assertEqualsCanonicalizing(
            ['id', 'identity_hash', 'issuer', 'sub', 'providers_id', 'users_id', 'issuer_hash', 'link_method', 'date_creation', 'last_login'],
            $names['identities'],
        );
        $this->assertEqualsCanonicalizing(
            ['id', 'session_ref', 'providers_id', 'users_id', 'identity_hash', 'sid_hash', 'core_session_uid', 'date_creation', 'date_closed', 'date_revoked'],
            $names['sessions'],
        );
        $this->assertEqualsCanonicalizing(['id', 'providers_id', 'jti_hash', 'date_expiration'], $names['logout_tokens']);
        $this->assertEqualsCanonicalizing(['id', 'users_id'], $names['legacy_users']);

        $indexes = $this->indexes();
        $unique  = [
            'providers.issuer_client'                => 'issuer,client_id',
            'identities.identity_hash'               => 'identity_hash',
            'identities.users_id_issuer_hash'        => 'users_id,issuer_hash',
            'sessions.session_ref'                   => 'session_ref',
            'logout_tokens.providers_id_jti_hash'    => 'providers_id,jti_hash',
            'legacy_users.users_id'                  => 'users_id',
        ];
        foreach ($unique as $index => $columns) {
            $this->assertSame("unique|$columns", $indexes["glpi_plugin_oidcsso_$index"] ?? null, $index);
        }
        foreach (['sessions.identity_hash', 'sessions.sid_hash', 'logout_tokens.date_expiration', 'identities.users_id'] as $index) {
            $this->assertArrayHasKey("glpi_plugin_oidcsso_$index", $indexes);
        }

        $columns = $this->columns();
        foreach ([
            'signing_algs' => "'RS256'", 'clock_skew' => '60', 'provision_users' => '1', 'link_by_email' => '0',
            'link_by_username' => '1', 'link_privileged' => '0', 'legacy_username_link' => '0', 'mfa_policy' => "'glpi_totp'",
            'is_auto_redirect' => '0', 'backchannel_logout_enabled' => '0',
        ] as $column => $default) {
            $this->assertSame($default, explode('|', $columns[Schema::PROVIDERS . ".$column"])[2], $column);
        }
        $this->assertSame([], $this->providers());
    }

    public function testInstallingAgainChangesNeitherTheSchemaNorTheData(): void
    {
        global $DB;

        $this->install();
        $DB->insert(Schema::PROVIDERS, [
            'name' => 'a', 'issuer' => 'https://a.example.org', 'client_id' => 'a', 'provision_users' => 0, 'clock_skew' => 5,
        ]);
        $DB->insert(Schema::LOGOUT_TOKENS, ['providers_id' => 1, 'jti_hash' => str_repeat('a', 64)]);
        $before = [$this->columns(), $this->indexes(), $this->providers()];

        $this->install();
        $this->install();

        $this->assertSame($before, [$this->columns(), $this->indexes(), $this->providers()]);
        $this->assertSame(0, (int) $before[2][array_key_first($before[2])]['legacy_username_link']);
        $this->assertCount(1, $this->select('SELECT id FROM `' . Schema::LOGOUT_TOKENS . '`'));
    }

    /** @return iterable<string,array{string}> */
    public static function oldSchemas(): iterable
    {
        foreach (self::OLD_FIXTURES as $fixture) {
            yield $fixture => [$fixture];
        }
    }

    /**
     * Security review M2: the upgrade records the accounts of the former plugin, and only them; none
     * when GLPI also authenticates by server variables, whose accounts look the same.
     */
    #[DataProvider('oldSchemas')]
    public function testTheUpgradeRecordsTheAccountsOfTheFormerPlugin(string $fixture): void
    {
        global $DB, $CFG_GLPI;

        $users = [];
        $add = static function (array $fields) use ($DB, &$users): int {
            $DB->insert(\User::getTable(), $fields + [
                'name' => 'phpunit-legacy-' . bin2hex(random_bytes(4)), 'auths_id' => 0, 'is_active' => 1, 'is_deleted' => 0,
            ]);
            return $users[] = (int) $DB->insertId();
        };
        try {
            $former  = $add(['authtype' => \Auth::EXTERNAL, 'password' => '']);
            $add(['authtype' => \Auth::DB_GLPI, 'password' => 'a-hash']);
            $add(['authtype' => \Auth::EXTERNAL, 'password' => '', 'is_deleted' => 1]);

            $this->load($fixture);
            $this->install();
            $recorded = array_map('intval', array_column(iterator_to_array($DB->request(['FROM' => Schema::LEGACY_USERS]), false), 'users_id'));
            $this->assertContains($former, $recorded);
            $this->assertSame([], array_values(array_diff(array_intersect($users, $recorded), [$former])), 'only the former plugin account');

            // A fresh install records nothing.
            $this->dropTables();
            $this->install();
            $this->assertSame(0, countElementsInTable(Schema::LEGACY_USERS));

            // GLPI also authenticates by server variables: nothing is recorded.
            $this->dropTables();
            $this->load($fixture);
            $previous = $CFG_GLPI['ssovariables_id'] ?? 0;
            $CFG_GLPI['ssovariables_id'] = 1;
            try {
                $this->install();
            } finally {
                $CFG_GLPI['ssovariables_id'] = $previous;
            }
            $this->assertSame(0, countElementsInTable(Schema::LEGACY_USERS));
        } finally {
            $DB->delete(\User::getTable(), ['id' => $users]);
        }
    }

    #[DataProvider('oldSchemas')]
    public function testAnUpgradeReachesTheFreshSchema(string $fixture): void
    {
        $this->install();
        $fresh = [$this->columns(), $this->indexes()];
        $this->dropTables();
        $this->load($fixture);

        $this->install();

        // The obsolete columns are dropped (architecture §11): same schema as a fresh install.
        $this->assertSame($fresh[0], $this->columns());
        $this->assertSame($fresh[1], $this->indexes());
    }

    #[DataProvider('oldSchemas')]
    public function testAnUpgradeKeepsTheProvidersAndFlagsThem(string $fixture): void
    {
        $this->load($fixture);
        $before = $this->providers();
        $this->assertCount(2, $before, 'Precondition: the fixture holds two providers');

        $this->install();
        $after = $this->providers();

        $this->assertSame(array_keys($before), array_keys($after));
        foreach ($before as $id => $row) {
            if (isset($row['user_claim'])) {
                $this->assertSame($row['user_claim'], $after[$id]['map_name']);
                unset($row['user_claim']);
            }
            foreach ($row as $column => $value) {
                if (in_array($column, self::OBSOLETE_COLUMNS, true)) {
                    $this->assertArrayNotHasKey($column, $after[$id], "$column is dropped");
                    continue;
                }
                $this->assertSame($value, $after[$id][$column], "$column of provider $id");
            }
            $this->assertEquals(1, $after[$id]['legacy_username_link']);
            $this->assertEquals(1, $after[$id]['provision_users']);
            $this->assertEquals(0, $after[$id]['link_by_email']);
            // Existing providers keep the behaviour they had (ADR 004 addendum).
            $this->assertEquals(0, $after[$id]['link_by_username']);
            $this->assertEquals(0, $after[$id]['link_privileged']);
            $this->assertEquals(0, $after[$id]['backchannel_logout_enabled']);
            $this->assertSame('glpi_totp', $after[$id]['mfa_policy']);
            $this->assertSame('RS256', $after[$id]['signing_algs']);
        }
    }

    #[DataProvider('oldSchemas')]
    public function testAfterAnUpgradeNewProvidersLinkByUsernameByDefault(string $fixture): void
    {
        global $DB;

        $this->load($fixture);

        $this->install();
        $DB->insert(Schema::PROVIDERS, ['name' => 'new', 'issuer' => 'https://new.example.org', 'client_id' => 'new']);

        $this->assertSame('1', explode('|', $this->columns()[Schema::PROVIDERS . '.link_by_username'])[2]);
        $rows = array_values($this->providers());
        $this->assertEquals(0, $rows[0]['link_by_username']);
        $this->assertEquals(0, $rows[1]['link_by_username']);
        $this->assertEquals(1, $rows[2]['link_by_username'], 'A provider created after the upgrade');
        $this->assertEquals(0, $rows[2]['legacy_username_link']);
    }

    public function testProfileSynchronisationFollowsTheFormerAttributeSynchronisation(): void
    {
        $this->load('pre_mapping.sql');

        $this->install();

        foreach ($this->providers() as $provider) {
            $this->assertSame($provider['sync_on_login'], $provider['sync_profiles'], $provider['name']);
        }
    }

    #[DataProvider('oldSchemas')]
    public function testRunningTheUpgradeAgainKeepsTheChoicesOfTheAdministrator(string $fixture): void
    {
        global $DB;

        $this->load($fixture);
        $this->install();
        $id = array_key_first($this->providers());
        $DB->update(Schema::PROVIDERS, ['legacy_username_link' => 0, 'provision_users' => 0, 'sync_profiles' => 0], ['id' => $id]);
        $DB->insert(Schema::PROVIDERS, ['name' => 'new', 'issuer' => 'https://new.example.org', 'client_id' => 'new']);
        $before = [$this->columns(), $this->indexes(), $this->providers()];

        $this->install();

        $this->assertSame($before, [$this->columns(), $this->indexes(), $this->providers()]);
        $new = array_values($this->providers())[2];
        $this->assertEquals(0, $new['legacy_username_link'], 'A provider created after the upgrade is not flagged');
    }

    public function testAnInterruptedUpgradeIsCompleted(): void
    {
        global $DB;

        $this->load('e098a4b.sql');
        $this->install();
        // Stopped after the column was added, before its default changed and the last tables created.
        $DB->doQuery('ALTER TABLE `' . Schema::PROVIDERS . '` ALTER `legacy_username_link` SET DEFAULT 1');
        $DB->doQuery('DROP TABLE `' . Schema::SESSIONS . '`');
        // The default of "link_by_username" was 0 before the decision of 2026-11-30.
        $DB->doQuery('ALTER TABLE `' . Schema::PROVIDERS . '` ALTER `link_by_username` SET DEFAULT 0');
        $DB->clearSchemaCache();
        $flags = array_column($this->providers(), 'legacy_username_link');
        $links = array_column($this->providers(), 'link_by_username');

        $this->install();

        $this->assertSame($flags, array_column($this->providers(), 'legacy_username_link'));
        $this->assertSame($links, array_column($this->providers(), 'link_by_username'), 'Existing providers keep their value');
        $this->assertSame('0', explode('|', $this->columns()[Schema::PROVIDERS . '.legacy_username_link'])[2]);
        $this->assertSame('1', explode('|', $this->columns()[Schema::PROVIDERS . '.link_by_username'])[2]);
        $this->assertTrue($DB->tableExists(Schema::SESSIONS, false));
    }

    /** The re-authentication setting of the withdrawn GLPI 12 strategy is dropped (ADR 016). */
    public function testTheUpgradeDropsTheReAuthenticationSetting(): void
    {
        global $DB;

        $this->install();
        $DB->doQuery('ALTER TABLE `' . Schema::PROVIDERS . '` ADD `reauth_enabled` tinyint NOT NULL DEFAULT 1');
        $DB->clearSchemaCache();
        $this->assertArrayHasKey(Schema::PROVIDERS . '.reauth_enabled', $this->columns(), 'Precondition');

        $this->install();

        $this->assertArrayNotHasKey(Schema::PROVIDERS . '.reauth_enabled', $this->columns());
    }

    private function rule(string $criterion, int $active = 1, string $type = 'RuleRight', array $more = []): int
    {
        $id = (int) (new $type())->add([
            'name' => 'phpunit-lifecycle-' . bin2hex(random_bytes(4)), 'sub_type' => $type, 'match' => 'AND',
            'is_active' => $active, 'entities_id' => 0,
        ]);
        $this->assertGreaterThan(0, $id);
        $this->rules[] = $id;
        global $DB;
        foreach ([$criterion, ...$more] as $name) {
            // Written directly: the criteria of the plugin are not all declared by a provider.
            $DB->insert('glpi_rulecriterias', ['rules_id' => $id, 'criteria' => $name, 'condition' => 0, 'pattern' => '1']);
        }

        return $id;
    }

    /** @return array{int, int} active flag and number of criteria */
    private function ruleState(int $id): array
    {
        $rule = new \Rule();
        $this->assertTrue($rule->getFromDB($id), 'The rule must still exist');

        return [(int) $rule->fields['is_active'], countElementsInTable('glpi_rulecriterias', ['rules_id' => $id])];
    }

    public function testUninstallingDropsThePluginDataAndDeactivatesItsRulesOnly(): void
    {
        global $DB;

        $this->install();
        $disabled = [
            $this->rule('oidc_provider'),
            $this->rule('oidc_claim_roles'),
            $this->rule('LOGIN', more: ['oidc_claim_org']),
        ];
        $untouched = [
            'core criterion'        => $this->rule('LOGIN'),
            'similar name'          => $this->rule('oidcXclaimXroles'),
            'another kind of rule'  => $this->rule('oidc_provider', type: 'RuleImportEntity'),
        ];
        $inactive = $this->rule('oidc_provider', 0);
        $states   = array_map($this->ruleState(...), [...$disabled, ...array_values($untouched), $inactive]);
        $users    = countElementsInTable('glpi_users');
        $DB->insert('glpi_displaypreferences', ['itemtype' => Provider::class, 'num' => 3, 'rank' => 1, 'users_id' => 0]);
        $preferences = countElementsInTable('glpi_displaypreferences', ['NOT' => ['itemtype' => Provider::class]]);
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];

        $this->uninstall();

        $this->assertSame([], $this->columns(), 'Every plugin table is dropped');
        foreach ($disabled as $index => $id) {
            $this->assertSame([0, $states[$index][1]], $this->ruleState($id), "plugin rule $index is deactivated, not edited");
        }
        foreach ($untouched as $label => $id) {
            $this->assertSame([1, 1], $this->ruleState($id), $label);
        }
        $this->assertSame([0, 1], $this->ruleState($inactive));
        $this->assertSame($users, countElementsInTable('glpi_users'));
        $this->assertSame(0, countElementsInTable('glpi_displaypreferences', ['itemtype' => Provider::class]));
        $this->assertSame($preferences, countElementsInTable('glpi_displaypreferences', ['NOT' => ['itemtype' => Provider::class]]));
        $message = implode(' ', $_SESSION['MESSAGE_AFTER_REDIRECT'][WARNING] ?? []);
        foreach ($disabled as $id) {
            $rule = new \Rule();
            $rule->getFromDB($id);
            $this->assertStringContainsString($rule->fields['name'], $message);
        }
    }

    public function testThePluginCanBeInstalledAgainAfterItsRemoval(): void
    {
        $this->install();
        $fresh = [$this->columns(), $this->indexes()];

        $this->uninstall();
        $this->uninstall(); // nothing left to remove: no error
        $this->install();

        $this->assertSame($fresh, [$this->columns(), $this->indexes()]);
    }
}
