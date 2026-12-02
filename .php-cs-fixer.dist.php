<?php

use PhpCsFixer\Config;
use PhpCsFixer\Finder;

/**
 * OIDC SSO plugin for GLPI: PHP-CS-Fixer configuration, rules of GLPI 12 (.php-cs-fixer.dist.php of
 * the core) with the PHP 8.2 migration set, the minimum PHP version of the plugin.
 * Run with "make cs-check" / "make cs-fix" (see tools/README.md).
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

$finder = (new Finder())
    ->in([__DIR__ . '/plugin', __DIR__ . '/tools/phpstan'])
    ->exclude(['vendor', 'locales'])
    ->append([__FILE__, __DIR__ . '/rector.php']);

return (new Config())
    ->setUnsupportedPhpVersionAllowed(true) // the GLPI images run a newer PHP
    ->setCacheFile('/tmp/php-cs-fixer.cache')
    ->setRules([
        '@PER-CS3x0'                  => true,
        '@PHP8x2Migration'            => true,
        'fully_qualified_strict_types' => ['import_symbols' => true],
        'ordered_imports'             => ['imports_order' => ['class', 'const', 'function']],
        'no_unused_imports'           => true,
        'heredoc_indentation'         => false,
        'phpdoc_scalar'               => true,
        'phpdoc_types'                => true,
    ])
    ->setFinder($finder);
