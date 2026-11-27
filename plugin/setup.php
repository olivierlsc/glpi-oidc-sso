<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

use Composer\InstalledVersions;
use Glpi\Plugin\Hooks;

// Replaced by `make package` from the git tags: keep the "dev" value here.
define('PLUGIN_OIDCSSO_VERSION', 'dev');
define('PLUGIN_OIDCSSO_MIN_GLPI', '11.0.0');
define('PLUGIN_OIDCSSO_MAX_GLPI', '11.9.99');
define('PLUGIN_OIDCSSO_MIN_PHP', '8.2');

/**
 * Called by GLPI when it boots, before the session starts.
 */
function plugin_oidcsso_boot(): void
{
    // Reserved for the paths served without a session (SessionManager::registerPluginStatelessPath()).
    // None yet: the current callback script opens the GLPI session, so it cannot be stateless.
}

/**
 * Called by GLPI on every request, to declare the hooks.
 */
function plugin_init_oidcsso(): void
{
    global $PLUGIN_HOOKS; // NOSONAR - name imposed by GLPI

    // Read by GLPI 11 only. The string key avoids a constant that GLPI 12 removed.
    $PLUGIN_HOOKS['csrf_compliant']['oidcsso'] = true;

    if (!Plugin::isPluginActive('oidcsso')) {
        return;
    }

    // Re-encrypted by GLPI when its encryption key changes.
    $PLUGIN_HOOKS[Hooks::SECURED_FIELDS]['oidcsso'] = ['glpi_plugin_oidcsso_providers.client_secret'];

    // Pages reachable without a session (start of the flow and redirect URI of the provider).
    \Glpi\Http\Firewall::addPluginStrategyForLegacyScripts(
        'oidcsso',
        '#^/front/(login|callback)\.php$#',
        \Glpi\Http\Firewall::STRATEGY_NO_CHECK
    );

    // Single logout: on GLPI logout, redirect to the provider (GLPI has no logout hook).
    if (str_ends_with((string) parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/front/logout.php')) {
        \GlpiPlugin\Oidcsso\Provider::logoutRedirect();
    }

    // OIDC claims usable as criteria of the GLPI authorization rules (see Rights and hook.php).
    $PLUGIN_HOOKS[Hooks::USE_RULES]['oidcsso'] = [\RuleRight::class];

    // "Sign in with ..." buttons on the login page.
    $PLUGIN_HOOKS[Hooks::DISPLAY_LOGIN]['oidcsso'] = [\GlpiPlugin\Oidcsso\Provider::class, 'displayLoginButtons'];

    // Administrators ("config" right) manage the identity providers from the Setup menu.
    if (Session::getLoginUserID() && Session::haveRight('config', READ)) {
        $PLUGIN_HOOKS[Hooks::MENU_TOADD]['oidcsso']  = ['config' => \GlpiPlugin\Oidcsso\Provider::class];
        $PLUGIN_HOOKS[Hooks::CONFIG_PAGE]['oidcsso'] = 'front/provider.php';
    }
}

/**
 * Name, version and requirements of the plugin.
 */
function plugin_version_oidcsso(): array
{
    return [
        'name'         => 'OIDC SSO',
        'version'      => PLUGIN_OIDCSSO_VERSION,
        'author'       => 'Olivier LIN-SI-CHENG',
        'license'      => 'GPL-3.0-or-later',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_OIDCSSO_MIN_GLPI,
                'max' => PLUGIN_OIDCSSO_MAX_GLPI,
            ],
            'php' => [
                'min' => PLUGIN_OIDCSSO_MIN_PHP,
            ],
        ],
    ];
}

/**
 * Checked by GLPI before installation and activation; the output explains a refusal.
 */
function plugin_oidcsso_check_prerequisites(): bool
{
    if (version_compare(PHP_VERSION, PLUGIN_OIDCSSO_MIN_PHP, '<')) {
        echo sprintf(__('This plugin requires PHP %s or later.', 'oidcsso'), PLUGIN_OIDCSSO_MIN_PHP);
        return false;
    }

    // The JOSE library is the one shipped by GLPI (ADR 001).
    $jwt = InstalledVersions::isInstalled('firebase/php-jwt')
        ? InstalledVersions::getVersion('firebase/php-jwt')
        : null;
    if (!plugin_oidcsso_is_supported_jwt_version($jwt)) {
        echo sprintf(
            __('This plugin requires the PHP library %s, normally provided by GLPI.', 'oidcsso'),
            'firebase/php-jwt ^6.10 || ^7.0'
        );
        return false;
    }

    return true;
}

/**
 * @param string|null $version version reported by Composer, null when the library is absent
 */
function plugin_oidcsso_is_supported_jwt_version(?string $version): bool
{
    return $version !== null
        && version_compare($version, '6.10', '>=')
        && version_compare($version, '8', '<');
}
