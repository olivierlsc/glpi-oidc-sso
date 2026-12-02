<?php

/**
 * OIDC SSO plugin for GLPI: Rector configuration, based on PluginsRector.php of GLPI 12: GLPI rules,
 * dead code and the PHP 8.2 sets (minimum PHP version of the plugin). The "code quality" and "coding
 * style" sets are left out: they rewrite security conditions (De Morgan, "=== true" removed) into
 * forms that are harder to review. Imports are left to PHP-CS-Fixer.
 * Run in the official GLPI image with "make rector-check" / "make rector-fix" (see tools/README.md).
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

use Rector\CodeQuality\Rector\Identical\SimplifyBoolIdenticalTrueRector;
use Rector\CodingStyle\Rector\FuncCall\FunctionFirstClassCallableRector;
use Rector\Config\RectorConfig;
use Rector\DeadCode\Rector\Cast\RecastingRemovalRector;
use Rector\DeadCode\Rector\If_\UnwrapFutureCompatibleIfPhpVersionRector;
use Rector\Php81\Rector\Array_\ArrayToFirstClassCallableRector;
use Rector\Php82\Rector\Class_\ReadOnlyClassRector;
use RectorGlpi\Set\GlpiSetList;

return RectorConfig::configure()
    ->withPaths([
        __DIR__ . '/plugin/src',
        __DIR__ . '/plugin/front',
        __DIR__ . '/plugin/setup.php',
        __DIR__ . '/plugin/hook.php',
    ])
    ->withBootstrapFiles([__DIR__ . '/tools/phpstan/bootstrap.php'])
    ->withCache('/tmp/rector')
    ->withSets([GlpiSetList::GLPI_DEFAULT_SET])
    ->withPreparedSets(deadCode: true)
    ->withPhpSets(php82: true)
    ->withSkip([
        // Would remove the PHP version check of setup.php, which must run on an older PHP.
        UnwrapFutureCompatibleIfPhpVersionRector::class,
        // GLPI expects array or string callables in $PLUGIN_HOOKS, not closures.
        ArrayToFirstClassCallableRector::class,
        FunctionFirstClassCallableRector::class,
        // Casts and strict "=== true" comparisons on values whose type differs between GLPI 11 and
        // 12, or that come from the provider, are kept on purpose.
        RecastingRemovalRector::class,
        SimplifyBoolIdenticalTrueRector::class,
        // Explicit readonly properties are kept; readonly classes would change every signature.
        ReadOnlyClassRector::class,
    ]);
