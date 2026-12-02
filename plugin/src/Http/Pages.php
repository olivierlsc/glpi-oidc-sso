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

namespace GlpiPlugin\Oidcsso\Http;

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Oidcsso\Identity\Exception\AccountRefusedException;
use GlpiPlugin\Oidcsso\Identity\Exception\MfaFailedException;
use GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException;
use GlpiPlugin\Oidcsso\Oidc\Exception\OidcException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Services;
use Symfony\Component\HttpFoundation\Response;

/**
 * URLs and responses shared by the controllers (architecture §9). Not a controller: GLPI loads
 * every class of src/Controller/ as one.
 */
final class Pages
{
    /**
     * Browser URL of a plugin route, under the GLPI root (never the URL base, never /marketplace).
     *
     * @param array<string, scalar> $query
     */
    public static function url(string $path, array $query = []): string
    {
        global $CFG_GLPI;

        $url = $CFG_GLPI['root_doc'] . '/plugins/oidcsso/' . ltrim($path, '/');

        return $query === [] ? $url : $url . '?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    /** GLPI login form, without the automatic redirection to a provider (ADR 008). */
    public static function localLoginUrl(): string
    {
        global $CFG_GLPI;

        return $CFG_GLPI['root_doc'] . '/index.php?noAUTO=1';
    }

    /**
     * Error page of a refused or failed sign-in. Only the reason code is shown, never what the
     * provider sent; the detail goes to the log.
     */
    public static function error(string $reason, int $status, ?string $retryUrl = null): Response
    {
        $response = new Response(
            TemplateRenderer::getInstance()->render('@oidcsso/error.html.twig', [
                'reason'          => $reason,
                'retry_url'       => $retryUrl,
                'local_login_url' => self::localLoginUrl(),
            ]),
            $status,
        );

        return self::noStore($response);
    }

    /** Error page for an exception of the plugin; anything else is logged and answered with 500. */
    public static function fromException(\Throwable $e, ?string $retryUrl = null): Response
    {
        $logger = Services::logger();

        if ($e instanceof OidcException) {
            $status = match (true) {
                $e instanceof TransportException     => 502,
                $e instanceof ConfigurationException => 500,
                default                              => 400,
            };
            $logger->warning('Sign-in failed: ' . $e::class . ' (' . $e->reason() . ').');

            return self::error($e->reason(), $status, $retryUrl);
        }
        if ($e instanceof AccountRefusedException) {
            // Already logged and recorded in the GLPI events by the identity layer.
            return self::error($e->reason(), 403, $retryUrl);
        }
        if ($e instanceof MfaFailedException) {
            return self::error($e->reason(), 400, $retryUrl);
        }

        $logger->error('Unexpected error during sign-in: ' . $e::class . ' in ' . basename($e->getFile()) . ':' . $e->getLine());

        return self::error('internal_error', 500, $retryUrl);
    }

    /** Pages of the sign-in flow are personal and short-lived: never cached, never referred. */
    public static function noStore(Response $response): Response
    {
        $response->headers->set('Cache-Control', 'no-store');
        $response->headers->set('Referrer-Policy', 'no-referrer');

        return $response;
    }
}
