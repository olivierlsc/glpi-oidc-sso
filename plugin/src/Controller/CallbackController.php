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
use Glpi\Toolbox\FrontEnd;
use GlpiPlugin\Oidcsso\Http\Pages;
use GlpiPlugin\Oidcsso\Identity\LoginStep;
use GlpiPlugin\Oidcsso\Services;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Routing\Attribute\Route;

/**
 * Return from the provider (ADR 010).
 *
 * The redirect URI is served without a session: under SameSite=Strict the cross-site request
 * carries no session cookie, and starting a session there would replace the browser's one. It only
 * hands the parameters to /callback/continue, a same-site navigation that carries the cookie.
 */
final class CallbackController extends AbstractController
{
    /** Parameters of the authorization response forwarded by the bounce page. Never "redirect". */
    public const FORWARDED_PARAMETERS = ['code', 'state', 'iss', 'error', 'error_description'];

    /** Longest value forwarded; a longer one is dropped (and the response then fails). */
    private const MAX_PARAMETER_LENGTH = 4096;

    /** Redirect URI registered at the providers: same path as the former script (ADR 011). */
    #[Route(path: '/front/callback.php', name: 'callback', methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function bounce(Request $request): Response
    {
        global $CFG_GLPI;

        $response = $this->render('@oidcsso/callback_bounce.html.twig', [
            'continue_url'   => Pages::url('callback/continue', self::forwardedParameters($request)),
            // Anonymous page: a cache key derived from the version, never the version itself (as GLPI
            // does for the plugin files of its pages).
            'stylesheet_url' => Pages::url('css/callback.css', ['v' => FrontEnd::getVersionCacheKey(PLUGIN_OIDCSSO_VERSION)]),
            'logo_url'       => $CFG_GLPI['root_doc'] . '/pics/logos/logo-GLPI-250-black.png',
        ]);

        return Pages::noStore($response);
    }

    #[Route(path: '/callback/continue', name: 'callback_continue', methods: ['GET'])]
    #[SecurityStrategy(Firewall::STRATEGY_NO_CHECK)]
    public function continue(Request $request): Response
    {
        try {
            $result = Services::oidc()->completeAuthorization(self::forwardedParameters($request), Services::providers());
            $outcome = Services::loginService()->login($result, Services::policies()->get($result->flow->providerId));
        } catch (\Throwable $e) {
            return Pages::fromException($e);
        }

        if ($outcome->step === LoginStep::MfaRequired) {
            // The final target stays in the pending login; the second factor comes first.
            return Pages::noStore(new RedirectResponse(Pages::url('mfa')));
        }

        // Outside the try: the core answers with a RedirectException (architecture §6). The target
        // is the one of the flow only; the request "redirect" parameter is never forwarded here.
        Services::compat()->redirectAfterLogin($outcome->returnTo);
    }

    /**
     * Allowed parameters of the authorization response, as strings.
     *
     * @return array<string,string>
     */
    public static function forwardedParameters(Request $request): array
    {
        $query      = $request->query->all();
        $parameters = [];
        foreach (self::FORWARDED_PARAMETERS as $name) {
            $value = $query[$name] ?? null;
            if (is_string($value) && strlen($value) <= self::MAX_PARAMETER_LENGTH) {
                $parameters[$name] = $value;
            }
        }

        return $parameters;
    }
}
