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

namespace GlpiPlugin\Oidcsso\Tests\Fixtures\Identity;

use GlpiPlugin\Oidcsso\Identity\Port\PolicyResolver;
use GlpiPlugin\Oidcsso\Identity\ProviderPolicy;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;

/** PolicyResolver over a list of policies; a provider that is not listed is unknown or inactive. */
final class FakePolicies implements PolicyResolver
{
    /** @var array<int,ProviderPolicy> */
    public array $policies = [];

    public function __construct(ProviderPolicy ...$policies)
    {
        foreach ($policies as $policy) {
            $this->policies[$policy->providerId] = $policy;
        }
    }

    public function get(int $providerId): ProviderPolicy
    {
        return $this->policies[$providerId] ?? throw new UnknownProviderException();
    }
}
