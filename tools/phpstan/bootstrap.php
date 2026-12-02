<?php

/**
 * OIDC SSO plugin for GLPI: PHPStan bootstrap, run in the official GLPI image.
 *
 * Loads the GLPI autoloader, then runs the class_alias() of plugin/src/Compat/ProviderBase.php,
 * which PHPStan cannot follow statically: the parent class of the Provider model then matches
 * the analysed GLPI version.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

require '/var/www/glpi/vendor/autoload.php';

$compat = dirname(__DIR__, 2) . '/plugin/src/Compat/';
require $compat . (
    (new ReflectionProperty(CommonGLPI::class, 'rightname'))->hasType() ? 'TypedRightnameItem.php' : 'UntypedRightnameItem.php'
);
require $compat . 'ProviderBase.php';
