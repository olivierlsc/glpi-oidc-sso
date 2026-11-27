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

use GlpiPlugin\Oidcsso\Oidc\Exception\AuthorizationResponseException;
use GlpiPlugin\Oidcsso\Oidc\Exception\ConfigurationException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidLogoutTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidStateException;
use GlpiPlugin\Oidcsso\Oidc\Exception\InvalidTokenException;
use GlpiPlugin\Oidcsso\Oidc\Exception\IssuerMismatchException;
use GlpiPlugin\Oidcsso\Oidc\Exception\ProviderErrorException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TokenEndpointException;
use GlpiPlugin\Oidcsso\Oidc\Exception\TransportException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UserinfoException;
use GlpiPlugin\Oidcsso\Oidc\Jose\JwtVerifier;
use GlpiPlugin\Oidcsso\Oidc\Port\FlowStore;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
use GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver;
use GlpiPlugin\Oidcsso\Oidc\Port\ReplayStore;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;
use Psr\SimpleCache\CacheInterface;

/**
 * OpenID Connect relying party: Authorization Code flow with PKCE S256, ID token and UserInfo
 * validation (ADR 012), RP-Initiated Logout URL and back-channel logout token validation.
 *
 * Knows nothing about GLPI. Creates no account and no session: it returns a verified identity or
 * throws an OidcException. Never logs codes, tokens, secrets, states, nonces or code verifiers.
 */
final class OidcClient
{
    public function __construct(
        private readonly HttpClient $http,
        private readonly CacheInterface $cache,
        private readonly ClockInterface $clock,
        private readonly FlowStore $flows,
        private readonly ReplayStore $replay,
        private readonly JwtVerifier $jwt,
        private readonly ?LoggerInterface $logger = null,
    ) {
    }

    /**
     * Discovery with cache (1 h). issuer === configured issuer, required endpoints, https.
     *
     * @throws ConfigurationException|TransportException
     */
    public function discover(ProviderConfig $provider, bool $refresh = false): ProviderMetadata
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Creates state (32 bytes), nonce (32 bytes) and code verifier (64 bytes), base64url encoded,
     * saves the flow under sha256(state) and returns the authorization URL (response_type=code,
     * response_mode absent i.e. query, code_challenge_method=S256). Refuses an OP that advertises
     * code_challenge_methods_supported without S256.
     *
     * @throws ConfigurationException|TransportException
     */
    public function startAuthorization(ProviderConfig $provider, AuthorizationOptions $options): string
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Order: state -> flow taken; provider resolved; RFC 9207 iss; OP error; code; token request;
     * ID token; UserInfo; re-authentication checks.
     *
     * @param array<string,mixed> $query
     * @throws InvalidStateException|UnknownProviderException|IssuerMismatchException
     * @throws ProviderErrorException|AuthorizationResponseException
     * @throws TokenEndpointException|InvalidTokenException
     * @throws UserinfoException|TransportException|ConfigurationException
     */
    public function completeAuthorization(array $query, ProviderResolver $providers): AuthenticationResult
    {
        throw new \LogicException('not implemented');
    }

    /**
     * null when the OP has no end_session_endpoint. Parameters: id_token_hint, client_id,
     * post_logout_redirect_uri (RP-Initiated Logout 1.0 §2).
     */
    public function buildEndSessionUrl(ProviderConfig $provider, #[\SensitiveParameter] string $idTokenHint): ?string
    {
        throw new \LogicException('not implemented');
    }

    /**
     * Back-Channel Logout 1.0 §2.6; jti recorded through ReplayStore.
     *
     * @throws InvalidLogoutTokenException|TransportException|ConfigurationException
     */
    public function validateLogoutToken(ProviderConfig $provider, #[\SensitiveParameter] string $logoutToken): LogoutNotice
    {
        throw new \LogicException('not implemented');
    }
}
