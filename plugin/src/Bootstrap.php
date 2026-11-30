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

namespace GlpiPlugin\Oidcsso;

use Glpi\Http\SessionManager;

/**
 * Work done by the plugin hooks of setup.php (architecture §10).
 */
final class Bootstrap
{
    /**
     * Paths served without a session, relative to the plugin (SessionManager matches them against
     * the part after /plugins/oidcsso or /marketplace/oidcsso).
     */
    public const STATELESS_PATHS = [
        '#^/front/callback\.php$#',
        '#^/backchannel-logout/\d+$#',
    ];

    /** plugin_oidcsso_boot(): before the session starts. */
    public static function onBoot(): void
    {
        foreach (self::STATELESS_PATHS as $pattern) {
            SessionManager::registerPluginStatelessPath('oidcsso', $pattern);
        }
    }

    /**
     * plugin_init_oidcsso(), plugin active: revocation of the OIDC session, RP-initiated logout on
     * the core logout script, re-authentication strategy (GLPI 12).
     *
     * Never throws: an exception raised while GLPI boots escapes the HTTP error handling
     * (12.0.2 src/Glpi/Kernel/Kernel.php:193). Errors are logged and the request goes on.
     */
    public static function onInit(): void
    {
        try {
            if (session_status() === PHP_SESSION_ACTIVE) {
                $logout = Services::logoutService();
                $logout->enforceRevocation();
                if (self::isCoreLogoutRequest()) {
                    $logout->prepareCoreLogout();
                }
            }

            $compat = Services::compat();
            if ($compat->supportsReAuth()) {
                $compat->registerReAuthStrategy(Services::reAuthService());
            }
        } catch (\Throwable $e) {
            try {
                Services::logger()->error('Plugin initialisation failed: ' . $e::class . ' in ' . basename($e->getFile()) . ':' . $e->getLine());
            } catch (\Throwable) {
                // Nothing more can be done without breaking the request.
            }
        }
    }

    private static function isCoreLogoutRequest(): bool
    {
        global $CFG_GLPI;

        // The core script only, not a plugin script with the same name.
        $path = parse_url((string) ($_SERVER['REQUEST_URI'] ?? ''), PHP_URL_PATH);

        return $path === $CFG_GLPI['root_doc'] . '/front/logout.php';
    }
}
