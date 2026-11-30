/**
 * OIDC SSO plugin for GLPI: follows the sign-in link marked "data-oidcsso-auto" (ADR 008).
 *
 * The server decides when a link is marked (never with "noAUTO" or after an error): this script
 * adds no rule of its own.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Olivier LIN-SI-CHENG
 */
(function () {
    'use strict';

    const follow = function () {
        const link = document.querySelector('a[data-oidcsso-auto]');
        if (link !== null && link.origin === window.location.origin) {
            // The login page leaves no history entry: "back" does not start the sign-in again.
            window.location.replace(link.href);
        }
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', follow, {once: true});
    } else {
        follow();
    }
})();
