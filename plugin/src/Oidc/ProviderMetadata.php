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
 * Validated provider metadata (OpenID Connect Discovery 1.0 §3, RFC 9207 §3,
 * Back-Channel Logout 1.0 §2.1). Defaults for omitted members are applied by the builder.
 */
final readonly class ProviderMetadata
{
    /**
     * @param list<string>      $tokenEndpointAuthMethods ['client_secret_basic'] when omitted (Discovery 1.0 §3)
     * @param list<string>|null $codeChallengeMethods     null when not advertised
     * @param list<string>      $idTokenSigningAlgorithms
     * @param bool              $issParameterSupported    authorization_response_iss_parameter_supported, false when omitted
     * @param bool              $backchannelLogoutSupported        false when omitted
     * @param bool              $backchannelLogoutSessionSupported false when omitted
     */
    public function __construct(
        public string $issuer,
        public string $authorizationEndpoint,
        public string $tokenEndpoint,
        public string $jwksUri,
        public ?string $userinfoEndpoint,
        public ?string $endSessionEndpoint,
        public array $tokenEndpointAuthMethods,
        public ?array $codeChallengeMethods,
        public array $idTokenSigningAlgorithms,
        public bool $issParameterSupported,
        public bool $backchannelLogoutSupported,
        public bool $backchannelLogoutSessionSupported,
    ) {
    }
}
