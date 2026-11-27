<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

use GlpiPlugin\Oidcsso\Provider;

Session::checkRight(Provider::$rightname, READ);

Html::header(Provider::getTypeName(Session::getPluralNumber()), $_SERVER['PHP_SELF'], 'config', Provider::class);
Search::show(Provider::class);
Html::footer();
