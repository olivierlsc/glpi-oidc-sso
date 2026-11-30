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

namespace GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc;

use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\AuthorizationOptions;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\Jose\FirebaseJwtVerifier;
use GlpiPlugin\Oidcsso\Oidc\Jose\JwtVerifier;
use GlpiPlugin\Oidcsso\Oidc\OidcClient;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
use GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver;
use GlpiPlugin\Oidcsso\Oidc\ProviderConfig;
use GlpiPlugin\Oidcsso\Tests\Fixtures\FrozenClock;

/**
 * An OpenID provider and an OidcClient wired to it: simulated HTTP, controlled clock, in-memory
 * stores, the real FirebaseJwtVerifier and keys generated for the test.
 */
final class FakeOp
{
    public const ISSUER       = 'https://op.example.org';
    public const CLIENT_ID    = 'client-1';
    public const CLIENT_SECRET = 's3cr+t :';
    public const REDIRECT_URI = 'https://glpi.example.org/plugins/oidcsso/front/callback.php';
    public const PROVIDER_ID  = 7;
    public const NOW          = 1_800_000_000;

    public const AUTHORIZATION = self::ISSUER . '/authorize';
    public const TOKEN         = self::ISSUER . '/token';
    public const JWKS          = self::ISSUER . '/jwks';
    public const USERINFO      = self::ISSUER . '/userinfo';
    public const END_SESSION   = self::ISSUER . '/logout';
    public const DISCOVERY     = self::ISSUER . '/.well-known/openid-configuration';

    public const ACCESS_TOKEN = 'access-token-canary';
    public const CODE         = 'authorization-code-canary';

    public FrozenClock $clock;
    public FakeHttp $http;
    public ArrayCache $cache;
    public ArrayFlowStore $flows;
    public ArrayReplayStore $replay;
    public CollectingLogger $logger;
    public JwtVerifier $verifier;
    public OidcClient $client;
    public ProviderConfig $config;
    public TestKey $key;

    /** @var array<string,mixed> */
    public array $discovery;

    /** @var list<array<string,mixed>> */
    public array $keys;

    /**
     * @param array<string,mixed> $discovery members added to (or, with null, removed from) the discovery document
     * @param array<string,mixed> $config    ProviderConfig constructor arguments to replace
     */
    public function __construct(array $discovery = [], array $config = [], ?JwtVerifier $verifier = null)
    {
        $this->clock    = new FrozenClock(self::NOW);
        $this->http     = new FakeHttp();
        $this->cache    = new ArrayCache($this->clock);
        $this->flows    = new ArrayFlowStore();
        $this->replay   = new ArrayReplayStore();
        $this->logger   = new CollectingLogger();
        $this->verifier = $verifier ?? new FirebaseJwtVerifier($this->logger);
        $this->key      = TestKey::rsa();
        $this->keys     = [$this->key->jwk()];

        $this->config = new ProviderConfig(...($config + [
            'id'                    => self::PROVIDER_ID,
            'issuer'                => self::ISSUER,
            'clientId'              => self::CLIENT_ID,
            'clientSecret'          => self::CLIENT_SECRET,
            'scopes'                => ['openid', 'profile', 'email'],
            'allowedAlgorithms'     => ['RS256', 'ES256'],
            'clockSkew'             => 60,
            'redirectUri'           => self::REDIRECT_URI,
            'postLogoutRedirectUri' => 'https://glpi.example.org/plugins/oidcsso/logout/complete',
            'allowInsecureHttp'     => false,
        ]));

        $this->discovery = array_filter($discovery + [
            'issuer'                 => self::ISSUER,
            'authorization_endpoint' => self::AUTHORIZATION,
            'token_endpoint'         => self::TOKEN,
            'jwks_uri'               => self::JWKS,
            'userinfo_endpoint'      => self::USERINFO,
            'end_session_endpoint'   => self::END_SESSION,
        ], static fn (mixed $value): bool => $value !== null);

        $this->http->route(self::DISCOVERY, fn (): HttpResponse => $this->json($this->discovery));
        $this->http->route(self::JWKS, fn (): HttpResponse => $this->json(['keys' => $this->keys]));
        $this->http->json(self::USERINFO, ['sub' => 'user-1']);

        $this->client = new OidcClient($this->http, $this->cache, $this->clock, $this->flows, $this->replay, $this->verifier, $this->logger);
    }

    public function resolver(): ProviderResolver
    {
        $config = $this->config;

        return new class ($config) implements ProviderResolver {
            public function __construct(private readonly ProviderConfig $config)
            {
            }

            public function get(int $providerId): ProviderConfig
            {
                if ($providerId !== $this->config->id) {
                    throw new UnknownProviderException();
                }

                return $this->config;
            }
        };
    }

    /** @param array<mixed> $body */
    public function json(array $body, int $status = 200): HttpResponse
    {
        return new HttpResponse($status, ['content-type' => ['application/json']], json_encode($body, JSON_THROW_ON_ERROR));
    }

    /**
     * Starts an authorization and reads back what a browser would carry.
     *
     * @return array{url:string, state:string, nonce:string, query:array<string,string>}
     */
    public function start(?AuthorizationOptions $options = null): array
    {
        $url   = $this->client->startAuthorization($this->config, $options ?? new AuthorizationOptions());
        $query = [];
        parse_str((string) parse_url($url, PHP_URL_QUERY), $query);

        return ['url' => $url, 'state' => $query['state'], 'nonce' => $query['nonce'], 'query' => $query];
    }

    /**
     * Claims of a valid ID token for the started flow.
     *
     * @param array<string,mixed> $overrides replaces a claim; null removes it
     * @return array<string,mixed>
     */
    public function claims(array $started, array $overrides = []): array
    {
        return array_filter($overrides + [
            'iss'   => self::ISSUER,
            'aud'   => self::CLIENT_ID,
            'sub'   => 'user-1',
            'iat'   => $this->clock->time,
            'exp'   => $this->clock->time + 300,
            'nonce' => $started['nonce'],
        ], static fn (mixed $value): bool => $value !== null);
    }

    /**
     * Makes the token endpoint return $idToken (a valid one for the flow when null), with the
     * access token and a Bearer token type unless $response replaces them.
     *
     * @param array<string,mixed> $response members of the token response (null removes one)
     */
    public function serveToken(array $started, ?string $idToken = null, array $response = []): void
    {
        $idToken ??= Jwt::sign($this->claims($started), $this->key);
        $this->http->route(self::TOKEN, fn (): HttpResponse => $this->json(array_filter(
            $response + ['access_token' => self::ACCESS_TOKEN, 'token_type' => 'Bearer', 'id_token' => $idToken],
            static fn (mixed $value): bool => $value !== null,
        )));
    }

    /**
     * Callback query of the provider for the started flow.
     *
     * @param array<string,mixed> $replace members to replace; null removes one
     * @return array<string,mixed>
     */
    public function callback(array $started, array $replace = []): array
    {
        return array_filter($replace + ['code' => self::CODE, 'state' => $started['state']], static fn (mixed $value): bool => $value !== null);
    }

    public function complete(array $started, array $replace = []): AuthenticationResult
    {
        return $this->client->completeAuthorization($this->callback($started, $replace), $this->resolver());
    }

    /**
     * Whole flow with a signed ID token.
     *
     * @param array<string,mixed> $claims claims replacing the defaults (null removes one)
     * @param array<string,mixed> $header header members replacing the defaults (null removes one)
     */
    public function login(array $claims = [], array $header = [], ?TestKey $key = null, ?AuthorizationOptions $options = null): AuthenticationResult
    {
        $started = $this->start($options);
        $this->serveToken($started, Jwt::sign($this->claims($started, $claims), $key ?? $this->key, $header));

        return $this->complete($started);
    }

    /** Token endpoint call of the last exchange, as received by the provider. */
    public function tokenRequest(): array
    {
        return $this->http->last(self::TOKEN);
    }
}
