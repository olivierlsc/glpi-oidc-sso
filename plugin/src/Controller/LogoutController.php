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
use Glpi\Http\Firewall;
use Glpi\Security\Attribute\SecurityStrategy;
use GlpiPlugin\Oidcsso\Http\Pages;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Post-logout redirect URI registered at the providers (ADR 009). Never redirects by itself, so
 * that an automatic redirection to a provider does not sign the user in again at once.
 */
final class LogoutController extends AbstractController
{
    #[Route(path: '/logout/complete', name: 'logout_complete', methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function signedOut(): Response
    {
        return Pages::noStore($this->render('@oidcsso/signed_out.html.twig', [
            'login_url' => Pages::localLoginUrl(),
        ]));
    }
}
