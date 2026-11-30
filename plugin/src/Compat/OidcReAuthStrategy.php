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

use Glpi\Security\ReAuth\ReAuthStrategyInterface;
use GlpiPlugin\Oidcsso\Http\Pages;
use GlpiPlugin\Oidcsso\Identity\ReAuthService;
use Symfony\Component\HttpFoundation\Request;

/**
 * GLPI 12 re-authentication through the provider (ADR 007). Loaded only on GLPI 12, where the core
 * interface exists (Glpi12Compat). Verified out of band like the core CAS strategy: the browser is
 * sent to the provider with prompt=login and max_age=0, and /callback/continue completes it.
 */
final class OidcReAuthStrategy implements ReAuthStrategyInterface
{
    /** Below the core TOTP strategy (100), above the CAS one (50). */
    public const PRIORITY = 60;

    public function __construct(private readonly ReAuthService $service)
    {
    }

    public function verify(int $users_id, Request $request): bool
    {
        // A submission to the core verify endpoint (a stale prompt, for instance) never succeeds.
        return false;
    }

    public function getVerifyUrl(): string
    {
        return Pages::url('reauth/start');
    }

    public function getVerifyHttpMethod(): string
    {
        return 'GET';
    }

    public function isAvailable(int $users_id, int $entities_id = 0): bool
    {
        return $this->service->isAvailable($users_id);
    }

    public function getLabel(): string
    {
        return __('Identity provider', 'oidcsso');
    }

    public function getPromptTemplate(): string
    {
        return '@oidcsso/reauth_prompt.html.twig';
    }

    public function getPriority(): int
    {
        return self::PRIORITY;
    }
}
