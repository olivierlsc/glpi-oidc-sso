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

namespace GlpiPlugin\Oidcsso\Storage;

use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver;
use GlpiPlugin\Oidcsso\Oidc\ProviderConfig;
use GlpiPlugin\Oidcsso\Provider;

/**
 * Active providers, read from the database. No right is checked: the sign-in routes that use it
 * are anonymous.
 *
 * Identity settings are given by ProviderPolicyRepository: Identity\Port\PolicyResolver declares
 * the same method name with another return type, so one class cannot implement both interfaces.
 */
final class ProviderRepository implements ProviderResolver
{
    public function get(int $providerId): ProviderConfig
    {
        return $this->getActive($providerId)->toConfig();
    }

    /** @throws UnknownProviderException unknown or inactive */
    public function getActive(int $providerId): Provider
    {
        $provider = new Provider();
        if ($providerId <= 0 || !$provider->getFromDB($providerId) || (int) $provider->fields['is_active'] !== 1) {
            throw new UnknownProviderException();
        }

        return $provider;
    }
}
