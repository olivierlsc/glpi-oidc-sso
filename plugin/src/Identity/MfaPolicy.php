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
 * Second factor policy of a provider (ADR 006), stored in the `mfa_policy` column.
 *
 * - GlpiTotp: users with GLPI 2FA enabled must give a TOTP or backup code on a plugin page before
 *   the GLPI session is opened; users with mandatory 2FA not configured are refused
 *   (`mfa_setup_required`), except during the core grace period.
 * - TrustProvider: no GLPI TOTP, the OP is responsible for MFA. Explicit setting, logged in the
 *   GLPI event of every login. There is no implicit bypass.
 */
enum MfaPolicy: string
{
    case GlpiTotp = 'glpi_totp';
    case TrustProvider = 'trust_provider';
}
