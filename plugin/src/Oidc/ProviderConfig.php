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

namespace GlpiPlugin\Oidcsso\Oidc;

/**
 * Provider settings the protocol layer needs, built by the core (Provider::toConfig()).
 */
final readonly class ProviderConfig
{
    /**
     * @param string       $issuer            exact configured value, compared with === (Discovery 1.0 §4.3)
     * @param list<string> $scopes            always contains "openid"
     * @param list<string> $allowedAlgorithms stored value; only those also in JwtVerifier::supportedAlgorithms() are usable
     * @param int          $clockSkew         seconds, 0..300
     * @param string       $redirectUri       built from GLPI url_base, never from the Host header
     * @param string       $postLogoutRedirectUri built from GLPI url_base
     * @param bool         $allowInsecureHttp PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP === true (test stacks only)
     */
    public function __construct(
        public int $id,
        public string $issuer,
        public string $clientId,
        #[\SensitiveParameter]
        public string $clientSecret,
        public array $scopes,
        public array $allowedAlgorithms,
        public int $clockSkew,
        public string $redirectUri,
        public string $postLogoutRedirectUri,
        public bool $allowInsecureHttp,
    ) {}

    /** Keeps the client secret out of var_dump() and print_r() output. */
    public function __debugInfo(): array
    {
        $data = get_object_vars($this);
        $data['clientSecret'] = '[redacted]';

        return $data;
    }
}
