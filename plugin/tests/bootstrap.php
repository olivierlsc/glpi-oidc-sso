<?php

/**
 * Bootstrap des tests : démarre GLPI (noyau « production », comme bin/console) pour disposer des classes,
 * de $DB et du cache. À exécuter dans le conteneur `glpi` (voir `make test`).
 * Les tests d'intégration travaillent dans une transaction annulée à la fin : la base n'est pas modifiée.
 */

use Symfony\Component\HttpFoundation\Request;

$glpi = getenv('GLPI_ROOT') ?: '/var/www/glpi';
require $glpi . '/vendor/autoload.php';

$kernel = new Glpi\Kernel\Kernel('production');
$kernel->boot();
$GLOBALS['kernel'] = $kernel;
$kernel->getContainer()->get('request_stack')->push(Request::create('http://localhost:8080/'));

require_once __DIR__ . '/../setup.php';

// Classes de base des tests (namespace GlpiPlugin\Oidcsso\Tests\ -> tests/).
spl_autoload_register(static function (string $class): void {
    $prefix = 'GlpiPlugin\\Oidcsso\\Tests\\';
    if (str_starts_with($class, $prefix)) {
        $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, strlen($prefix))) . '.php';
        if (is_file($file)) {
            require_once $file;
        }
    }
});
