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

namespace GlpiPlugin\Oidcsso\Controller;

use Glpi\Controller\AbstractController;
use Glpi\Exception\Http\AccessDeniedHttpException;
use Glpi\Exception\Http\NotFoundHttpException;
use Glpi\Http\Firewall;
use Glpi\Security\Attribute\SecurityStrategy;
use GlpiPlugin\Oidcsso\Http\Pages;
use GlpiPlugin\Oidcsso\Services;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * GLPI 12 re-authentication through the provider (ADR 007): verify URL of
 * Compat\OidcReAuthStrategy. The way back goes through the redirect URI, then
 * /callback/continue, which completes it.
 */
final class ReAuthController extends AbstractController
{
    #[Route(path: '/reauth/start', name: 'reauth_start', methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_AUTHENTICATED)]
    public function start(): Response
    {
        $compat = Services::compat();
        if (!$compat->supportsReAuth()) {
            throw new NotFoundHttpException();
        }
        // Being available is not enough: a higher priority strategy may be the selected one.
        if (!$compat->isOidcReAuthSelected()) {
            throw new AccessDeniedHttpException();
        }

        try {
            $url = Services::reAuthService()->start((int) $_SESSION['glpiID']);
        } catch (\Throwable $e) {
            Services::logger()->warning('Re-authentication not started: ' . $e::class . '.');

            return new RedirectResponse($compat->reAuthFailedUrl());
        }

        return Pages::noStore(new RedirectResponse($url));
    }
}
