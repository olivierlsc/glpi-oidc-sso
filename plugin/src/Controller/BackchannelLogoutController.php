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
use GlpiPlugin\Oidcsso\Oidc\Exception\OidcException;
use GlpiPlugin\Oidcsso\Services;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Back-Channel Logout 1.0 endpoint, called by the provider server, without session nor cookie
 * (stateless path registered in plugin_oidcsso_boot()). Order of architecture §9: the provider
 * and its back-channel switch are checked before the token is read, so that a disabled provider
 * never fetches keys nor records a token identifier.
 */
final class BackchannelLogoutController extends AbstractController
{
    #[Route(path: '/backchannel-logout/{id}', name: 'backchannel_logout', requirements: ['id' => '\d+'], methods: ['POST'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function logout(Request $request, int $id): Response
    {
        $logger = Services::logger();
        try {
            $provider = Services::providers()->get($id);
            if (!Services::policies()->get($id)->backchannelLogout) {
                $logger->notice('Back-channel logout refused: disabled for this provider.', ['provider' => $id]);

                return self::invalidRequest();
            }

            $token = $request->request->all()['logout_token'] ?? null;
            if (!is_string($token) || $token === '') {
                $logger->notice('Back-channel logout refused: no logout_token.', ['provider' => $id]);

                return self::invalidRequest();
            }

            $notice = Services::oidc()->validateLogoutToken($provider, $token);
            Services::logoutService()->handleBackchannel($notice);
        } catch (OidcException $e) {
            $logger->notice('Back-channel logout refused: ' . $e->reason() . '.', ['provider' => $id]);

            return self::invalidRequest();
        } catch (\Throwable $e) {
            $logger->error('Back-channel logout failed: ' . $e::class . '.', ['provider' => $id]);

            return self::invalidRequest();
        }

        return self::noStore(new Response('', Response::HTTP_OK));
    }

    /** Back-Channel Logout 1.0 §2.8: the reason is logged, never returned. */
    private static function invalidRequest(): Response
    {
        return self::noStore(new JsonResponse(['error' => 'invalid_request'], Response::HTTP_BAD_REQUEST));
    }

    private static function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
