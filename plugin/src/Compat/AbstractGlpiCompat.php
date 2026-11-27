<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

declare(strict_types=1);

namespace GlpiPlugin\Oidcsso\Compat;

use Glpi\Exception\Http\AccessDeniedHttpException;

/**
 * Behaviour written the same way for every supported GLPI version.
 */
abstract class AbstractGlpiCompat implements GlpiCompat
{
    public function createExternalAuth(\User $user): \Auth
    {
        $auth = new \Auth();
        $auth->user = $user;
        $auth->auth_succeded = true;
        $auth->extauth = 1;
        $auth->user_present = true;

        return $auth;
    }

    public function initSession(\Auth $auth): void
    {
        \Session::init($auth);
    }

    public function redirectAfterLogin(string $returnTo): never
    {
        // Throws a RedirectException for a logged in user and returns false otherwise.
        \Auth::redirectIfAuthenticated($returnTo);

        throw new AccessDeniedHttpException('No user is logged in.');
    }

    public function overrideCoreLogoutRedirect(string $url): void
    {
        global $CFG_GLPI;

        // front/logout.php redirects to "ssologout_url" when both settings are filled.
        if ((int) ($CFG_GLPI['ssovariables_id'] ?? 0) <= 0) {
            $CFG_GLPI['ssovariables_id'] = 1;
        }
        $CFG_GLPI['ssologout_url'] = $url;
    }

    public function isReplica(): bool
    {
        global $DB;

        // isSlave() is the only name on GLPI 11, and is deprecated where isReplica() exists.
        return method_exists($DB, 'isReplica') ? $DB->isReplica() : $DB->isSlave();
    }

    public function reAuthFailedUrl(): string
    {
        global $CFG_GLPI;

        return $CFG_GLPI['root_doc'] . '/ReAuth/Prompt?failed=1';
    }
}
