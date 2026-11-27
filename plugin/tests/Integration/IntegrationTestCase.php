<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace GlpiPlugin\Oidcsso\Tests\Integration;

use GlpiPlugin\Oidcsso\Provider;
use PHPUnit\Framework\TestCase;

/**
 * Each test runs in a transaction rolled back at the end: the GLPI database is not modified.
 * (The tables are InnoDB; no DDL statement is used.)
 */
abstract class IntegrationTestCase extends TestCase
{
    protected function setUp(): void
    {
        global $DB;
        $DB->beginTransaction();
    }

    protected function tearDown(): void
    {
        global $DB;
        $DB->rollBack();
    }

    /** Saves a provider in the database and returns it. */
    protected function createProvider(array $fields = []): Provider
    {
        global $DB;
        $DB->insert(Provider::getTable(), $fields + [
            'name' => 'phpunit', 'issuer' => 'https://op.example.org', 'client_id' => 'phpunit-' . uniqid(),
            'client_secret' => 'x', 'map_name' => 'preferred_username',
        ]);
        $p = new Provider();
        $p->getFromDB($DB->insertId());
        return $p;
    }
}
