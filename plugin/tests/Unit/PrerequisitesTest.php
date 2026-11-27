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

namespace GlpiPlugin\Oidcsso\Tests\Unit;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Requirements declared by setup.php. */
final class PrerequisitesTest extends TestCase
{
    public function testTheRunningEnvironmentSatisfiesThePrerequisites(): void
    {
        $this->expectOutputString('');

        $this->assertTrue(plugin_oidcsso_check_prerequisites());
    }

    /** @return iterable<string,array{?string,bool}> */
    public static function joseVersions(): iterable
    {
        yield 'absent' => [null, false];
        yield '5.x' => ['5.5.1.0', false];
        yield 'below 6.10' => ['6.9.0.0', false];
        yield '6.10' => ['6.10.0.0', true];
        yield '6.x' => ['6.11.1.0', true];
        yield '7.0' => ['7.0.0.0', true];
        yield '7.x' => ['7.2.1.0', true];
        yield '8.0' => ['8.0.0.0', false];
        yield 'branch' => ['dev-main', false];
    }

    #[DataProvider('joseVersions')]
    public function testTheSupportedJoseLibraryVersions(?string $version, bool $supported): void
    {
        $this->assertSame($supported, plugin_oidcsso_is_supported_jwt_version($version));
    }

    public function testTheRequirementsAnnounceGlpi11AndPhp82(): void
    {
        $requirements = plugin_version_oidcsso()['requirements'];

        $this->assertSame('11.0.0', $requirements['glpi']['min']);
        $this->assertSame(PLUGIN_OIDCSSO_MAX_GLPI, $requirements['glpi']['max']);
        // Beyond GLPI 11 the suite may run on a copy declaring another maximum (E2E_MAX_GLPI).
        if (version_compare(GLPI_VERSION, '12.0.0-dev', '<')) {
            $this->assertSame('11.9.99', $requirements['glpi']['max']);
        }
        $this->assertSame('8.2', $requirements['php']['min']);
        $this->assertSame('GPL-3.0-or-later', plugin_version_oidcsso()['license']);
    }
}
