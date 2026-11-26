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

Session::checkRight(Provider::$rightname, READ);

Html::header(Provider::getTypeName(Session::getPluralNumber()), $_SERVER['PHP_SELF'], 'config', Provider::class);
Search::show(Provider::class);
Html::footer();
