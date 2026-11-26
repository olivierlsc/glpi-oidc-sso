<?php

/**
 *  @package    oidcsso
 *  @version    dev
 *  @author
 *  @copyright  Copyright (c) 2026
 *  @license    Usage interne
 */

use GlpiPlugin\Oidcsso\Provider;

include '../../../inc/includes.php';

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
$provider->display(['id' => (int) ($_GET['id'] ?? 0)]);
Html::footer();
