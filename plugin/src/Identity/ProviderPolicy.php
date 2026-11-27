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
 * Identity-related settings of one provider, built by Provider::toPolicy() from the provider row.
 *
 * Every value is required: defaults belong to the schema and to the provider form, not to this
 * object, so that no default is decided here.
 */
final readonly class ProviderPolicy
{
    /**
     * @param array<string,string> $attributeMap GLPI user field => claim name (from the map_* columns,
     *                                           e.g. 'name' => 'preferred_username', 'email' => 'email')
     * @param list<string>         $ruleClaims   Claims passed to the authorization rules as criteria
     */
    public function __construct(
        public int $providerId,
        public string $providerName,
        public array $attributeMap,
        public array $ruleClaims,
        public bool $provisionUsers,      // provision_users (ADR 005)
        public bool $linkByEmail,         // link_by_email (ADR 004)
        public bool $linkByUsername,      // link_by_username (ADR 004)
        public bool $legacyUsernameLink,  // legacy_username_link (ADR 004, migrated providers)
        public bool $linkPrivileged,      // link_privileged (ADR 004)
        public bool $syncAttributes,      // sync_on_login
        public bool $syncProfiles,        // sync_profiles
        public bool $syncGroups,          // sync_groups
        public MfaPolicy $mfaPolicy,      // mfa_policy (ADR 006)
        public bool $rpLogout,            // logout_enabled (ADR 009)
        public bool $reauthEnabled,       // reauth_enabled (ADR 007, GLPI 12 only)
        public bool $backchannelLogout,   // backchannel_logout_enabled (ADR 009, ADR 014): checked by the
                                          // controller before the logout token is validated
    ) {
    }
}
