<?php

/**
 *  @package    oidcsso
 *  @version    dev
 *  @author
 *  @copyright  Copyright (c) 2026
 *  @license    Usage interne
 */

// Remplacée par `make package` à partir des tags git : ne pas modifier la valeur « dev ».
define('PLUGIN_OIDCSSO_VERSION', 'dev');
define('PLUGIN_OIDCSSO_MIN_GLPI', '11.0.0');
define('PLUGIN_OIDCSSO_MAX_GLPI', '11.9.99');

/**
 * Initialisation du plugin (appelée par GLPI à chaque requête).
 */
function plugin_init_oidcsso(): void
{
    global $PLUGIN_HOOKS; // NOSONAR - nom imposé par GLPI

    $PLUGIN_HOOKS['csrf_compliant']['oidcsso'] = true;

    // Pages accessibles sans session (démarrage du flux et redirect_uri de l'OP).
    \Glpi\Http\Firewall::addPluginStrategyForLegacyScripts(
        'oidcsso',
        '#^/front/(login|callback)\.php$#',
        \Glpi\Http\Firewall::STRATEGY_NO_CHECK
    );

    // Déconnexion unique : à la déconnexion GLPI, redirige vers l'OP (aucun hook de déconnexion dans GLPI).
    if (str_ends_with((string) parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH), '/front/logout.php')) {
        \GlpiPlugin\Oidcsso\Provider::logoutRedirect();
    }

    // Claims OIDC utilisables comme critères des règles d'habilitation de GLPI (voir Rights et hook.php).
    $PLUGIN_HOOKS['use_rules']['oidcsso'] = [\RuleRight::class];

    // Boutons « Se connecter avec … » sur la page de login.
    $PLUGIN_HOOKS['display_login']['oidcsso'] = [\GlpiPlugin\Oidcsso\Provider::class, 'displayLoginButtons'];

    // Les administrateurs (droit « config ») gèrent les fournisseurs d'identité depuis Configuration.
    if (Session::getLoginUserID() && Session::haveRight('config', READ)) {
        $PLUGIN_HOOKS['menu_toadd']['oidcsso']   = ['config' => \GlpiPlugin\Oidcsso\Provider::class];
        $PLUGIN_HOOKS['config_page']['oidcsso']  = 'front/provider.php';
    }
}

/**
 * Nom, version et compatibilité du plugin.
 */
function plugin_version_oidcsso(): array
{
    return [
        'name'         => 'Plugin Template',
        'version'      => PLUGIN_OIDCSSO_VERSION,
        'author'       => '',
        'license'      => 'Usage interne',
        'requirements' => [
            'glpi' => [
                'min' => PLUGIN_OIDCSSO_MIN_GLPI,
                'max' => PLUGIN_OIDCSSO_MAX_GLPI,
            ],
        ],
    ];
}
