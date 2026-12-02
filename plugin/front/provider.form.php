<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

use GlpiPlugin\Oidcsso\Compat\CompatFactory;
use GlpiPlugin\Oidcsso\Provider;

// GLPI 12: ask for a re-authentication before the right check (no-op on GLPI 11).
CompatFactory::get()->checkReAuthentication(Provider::class);

Session::checkRight(Provider::$rightname, UPDATE);

$provider = new Provider();

if (isset($_POST['add'])) {
    $provider->check(-1, CREATE, $_POST);
    if ($newID = $provider->add($_POST)) {
        Html::redirect($provider->getFormURLWithID($newID));
    }
    Html::back();
} elseif (isset($_POST['update'])) {
    $provider->check($_POST['id'], UPDATE);
    $provider->update($_POST);
    Html::back();
} elseif (isset($_POST['purge'])) {
    $provider->check($_POST['id'], PURGE);
    $provider->delete($_POST, true);
    $provider->redirectToList();
}

Html::header(Provider::getTypeName(1), $_SERVER['PHP_SELF'], 'config', Provider::class);
$id = (int) ($_GET['id'] ?? 0);
// No identifier: empty form of a new provider.
$provider->display($id > 0 ? ['id' => $id] : []);
Html::footer();
