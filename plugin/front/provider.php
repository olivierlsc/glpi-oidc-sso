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

Session::checkRight(Provider::$rightname, READ);

Html::header(Provider::getTypeName(Session::getPluralNumber()), $_SERVER['PHP_SELF'], 'config', Provider::class);
Search::show(Provider::class);
Html::footer();
