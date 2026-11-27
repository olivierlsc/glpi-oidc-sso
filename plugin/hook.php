<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

/**
 * Plugin installation and upgrade.
 */
function plugin_oidcsso_install(): bool
{
    $migration = new Migration(PLUGIN_OIDCSSO_VERSION);
    \GlpiPlugin\Oidcsso\Provider::install($migration);
    $migration->executeMigration();
    return true;
}

/**
 * Plugin uninstallation.
 */
function plugin_oidcsso_uninstall(): bool
{
    \GlpiPlugin\Oidcsso\Provider::uninstall();
    return true;
}

/**
 * OIDC criteria added to the authorization assignment rules ("use_rules" hook).
 */
function plugin_oidcsso_getRuleCriteria(array $args): array
{
    return ($args['rule_itemtype'] ?? '') === RuleRight::class ? \GlpiPlugin\Oidcsso\Rights::criteria() : [];
}

/**
 * Values of the OIDC criteria when the rules are evaluated.
 */
function plugin_oidcsso_ruleCollectionPrepareInputDataForProcess(array $args): array
{
    return ($args['rule_itemtype'] ?? '') === RuleRight::class
        ? \GlpiPlugin\Oidcsso\Rights::ruleInput((array) ($args['values']['params'] ?? []))
        : [];
}
