<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/**
 * Test bootstrap: boots GLPI ("production" kernel, like bin/console) to get its classes, $DB and the
 * cache. To be run in the `glpi` container (see `make test`).
 * Integration tests run in a transaction rolled back at the end: the database is not modified.
 */

use Symfony\Component\HttpFoundation\Request;

$glpi = getenv('GLPI_ROOT') ?: '/var/www/glpi';
require $glpi . '/vendor/autoload.php';

$kernel = new Glpi\Kernel\Kernel('production');
$kernel->boot();
$GLOBALS['kernel'] = $kernel;
$kernel->getContainer()->get('request_stack')->push(Request::create('http://localhost:8080/'));

require_once __DIR__ . '/../setup.php';

// Test classes (namespace GlpiPlugin\Oidcsso\Tests\ -> tests/).
spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Oidcsso\\Tests\\';
    if (str_starts_with($class, $prefix)) {
        $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        if (is_file($file)) {
            require_once $file;
        }
    }
});
