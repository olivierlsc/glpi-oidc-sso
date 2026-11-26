<?php

namespace GlpiPlugin\Oidcsso\Tests\Integration;

use GlpiPlugin\Oidcsso\Provider;
use PHPUnit\Framework\TestCase;

/**
 * Chaque test s'exécute dans une transaction annulée à la fin : la base GLPI n'est pas modifiée.
 * (Les tables sont InnoDB ; aucune instruction DDL n'est utilisée.)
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

    /** Enregistre un fournisseur en base et le renvoie. */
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
