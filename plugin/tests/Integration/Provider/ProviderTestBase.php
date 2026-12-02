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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Provider;

use Glpi\DBAL\QueryExpression;
use GlpiPlugin\Oidcsso\Provider;
use GlpiPlugin\Oidcsso\Tests\Integration\IntegrationTestCase;

/** Providers saved through the model, as the form and the API do. */
abstract class ProviderTestBase extends IntegrationTestCase
{
    /** @var array<mixed>|null */
    private ?array $session;

    protected function setUp(): void
    {
        global $DB;

        parent::setUp();
        $this->session = $_SESSION ?? null;
        $_SESSION['glpi_currenttime']       = date('Y-m-d H:i:s');
        $_SESSION['MESSAGE_AFTER_REDIRECT'] = [];
        // Rolled back with the transaction: providers of the instance must not interfere.
        $DB->update(Provider::getTable(), ['is_active' => 0, 'is_auto_redirect' => 0], [new QueryExpression('true')]);
    }

    protected function tearDown(): void
    {
        $_SESSION = $this->session ?? [];
        parent::tearDown();
    }

    /** @return array<string,mixed> a valid submission */
    protected function input(array $fields = []): array
    {
        return $fields + [
            'name'          => 'phpunit',
            'issuer'        => 'https://op.example.org',
            'client_id'     => 'phpunit-' . bin2hex(random_bytes(6)),
            'client_secret' => 'phpunit-secret',
            'map_name'      => 'sub',
        ];
    }

    protected function add(array $fields = []): Provider
    {
        $id = (new Provider())->add($this->input($fields));
        $this->assertNotFalse($id, 'Refused: ' . $this->messages());

        return $this->load((int) $id);
    }

    protected function load(int $id): Provider
    {
        $provider = new Provider();
        $this->assertTrue($provider->getFromDB($id));

        return $provider;
    }

    protected function messages(int $level = ERROR): string
    {
        return html_entity_decode(implode(' | ', $_SESSION['MESSAGE_AFTER_REDIRECT'][$level] ?? []), ENT_QUOTES | ENT_HTML5);
    }
}
