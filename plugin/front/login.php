<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

use GlpiPlugin\Oidcsso\Oidc;
use GlpiPlugin\Oidcsso\Provider;

global $CFG_GLPI;

$provider = new Provider();
$id       = (int) ($_GET['id'] ?? 0);

try {
    if (!$id || !$provider->getFromDB($id) || !$provider->fields['is_active']) {
        throw new RuntimeException('Unknown or inactive provider.');
    }
    $redirect = (string) ($_GET['redirect'] ?? '');
    Html::redirect((new Oidc($provider))->buildAuthorizationUrl($redirect));
} catch (\Glpi\Exception\RedirectException $e) {
    throw $e; // thrown by Html::redirect(): let it propagate
} catch (Throwable $e) {
    Toolbox::logInFile('oidcsso', 'login: ' . $e->getMessage() . "\n");
    Html::nullHeader('Login', $CFG_GLPI['root_doc'] . '/index.php');
    echo '<div class="container-tight py-6 text-center"><div class="alert alert-danger">'
        . __s('Single sign-on is currently unavailable.', 'oidcsso')
        . '</div><a href="' . $CFG_GLPI['root_doc'] . '/index.php">' . __s('Back to the login page', 'oidcsso') . '</a></div>';
    Html::nullFooter();
}
