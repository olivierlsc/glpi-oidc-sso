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

namespace GlpiPlugin\Oidcsso\Identity;

/**
 * Outcome of a login step.
 *
 * $returnTo is the final post-login target (from AuthorizationFlow::$returnTo), untrusted: it is
 * only ever given to Compat::redirectAfterLogin(), which relies on Auth::redirectIfAuthenticated()
 * and Toolbox::manageRedirect() to keep it inside GLPI. With LoginStep::MfaRequired the controller
 * ignores it and redirects to /mfa; completeMfa() returns Done with the same value.
 */
final readonly class LoginOutcome
{
    public function __construct(
        public LoginStep $step,
        public string $returnTo,
    ) {
    }
}
