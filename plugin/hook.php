<?php

/**
 *  @package    oidcsso
 *  @version    dev
 *  @author
 *  @copyright  Copyright (c) 2026
 *  @license    Usage interne
 */

/**
 * Installation du plugin (tables, configuration, droits…).
 */
function plugin_oidcsso_install(): bool
{
    $migration = new Migration(PLUGIN_OIDCSSO_VERSION);
    \GlpiPlugin\Oidcsso\Provider::install($migration);
    $migration->executeMigration();
    return true;
}

/**
 * Désinstallation du plugin.
 */
function plugin_oidcsso_uninstall(): bool
{
    \GlpiPlugin\Oidcsso\Provider::uninstall();
    return true;
}

/**
 * Critères OIDC ajoutés aux règles d'affectation d'habilitations (hook « use_rules »).
 */
function plugin_oidcsso_getRuleCriteria(array $args): array
{
    return ($args['rule_itemtype'] ?? '') === RuleRight::class ? \GlpiPlugin\Oidcsso\Rights::criteria() : [];
}

/**
 * Valeurs des critères OIDC lors de l'évaluation des règles.
 */
function plugin_oidcsso_ruleCollectionPrepareInputDataForProcess(array $args): array
{
    return ($args['rule_itemtype'] ?? '') === RuleRight::class
        ? \GlpiPlugin\Oidcsso\Rights::ruleInput((array) ($args['values']['params'] ?? []))
        : [];
}
