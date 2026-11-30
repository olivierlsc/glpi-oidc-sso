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
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Provider;
use GlpiPlugin\Oidcsso\Services;
use Session;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Discovery test of the provider form (ADR 015). Answers an HTML fragment with status 200, for
 * a success as for a protocol failure; the form script refuses anything else.
 */
final class ProviderTestController extends AbstractController
{
    #[Route(path: '/provider/{id}/discovery-test', name: 'provider_discovery_test', requirements: ['id' => '\d+'], methods: ['POST'])]
    #[SecurityStrategy(Firewall::STRATEGY_ADMIN_ACCESS)]
    public function test(int $id): Response
    {
        Services::compat()->checkReAuthentication(Provider::class);
        Session::checkRight(Provider::$rightname, UPDATE);

        $variables = ['success' => false, 'reason' => null, 'metadata' => null];
        try {
            // An inactive provider is tested as well: it is the moment to fix it.
            $provider = new Provider();
            if (!$provider->getFromDB($id)) {
                throw new UnknownProviderException();
            }
            $config = $provider->toConfig();

            $variables['metadata'] = Services::oidc()->discover($config, true);
            $variables['success']  = true;
            $variables['usable_algorithms'] = array_values(array_intersect(
                $config->allowedAlgorithms,
                Services::jwtVerifier()->supportedAlgorithms(),
            ));
        } catch (OidcException $e) {
            Services::logger()->notice('Discovery test failed: ' . $e->reason() . '.', ['provider' => $id]);
            $variables['reason'] = $e->reason();
        }

        $response = $this->render('@oidcsso/discovery_result.html.twig', $variables);
        $response->headers->set('Cache-Control', 'no-store');

        return $response;
    }
}
