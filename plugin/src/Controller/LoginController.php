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
use GlpiPlugin\Oidcsso\Oidc\AuthorizationOptions;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Services;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Start of the sign-in: sends the browser to the provider (architecture §3.1).
 */
final class LoginController extends AbstractController
{
    /** Longest return target kept in the flow; a longer one is dropped. */
    private const MAX_RETURN_TO_LENGTH = 2048;

    #[Route(path: '/login/{id}', name: 'login', requirements: ['id' => '\d+'], methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function start(Request $request, int $id): Response
    {
        // Kept as given: the core only follows GLPI-internal targets (Auth::redirectIfAuthenticated()).
        $returnTo = $request->query->all()['redirect'] ?? '';
        if (!is_string($returnTo) || strlen($returnTo) > self::MAX_RETURN_TO_LENGTH) {
            $returnTo = '';
        }

        try {
            $url = Services::oidc()->startAuthorization(
                Services::providers()->get($id),
                new AuthorizationOptions(purpose: FlowPurpose::Login, returnTo: $returnTo),
            );
        } catch (\Throwable $e) {
            return Pages::fromException($e, Pages::url('login/' . $id, $returnTo !== '' ? ['redirect' => $returnTo] : []));
        }

        return Pages::noStore(new RedirectResponse($url));
    }
}
