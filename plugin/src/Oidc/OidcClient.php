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
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownKeyIdException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException;
use GlpiPlugin\Oidcsso\Oidc\Exception\UserinfoException;
use GlpiPlugin\Oidcsso\Oidc\Internal\Base64Url;
use GlpiPlugin\Oidcsso\Oidc\Internal\Json;
use GlpiPlugin\Oidcsso\Oidc\Jose\JwtVerifier;
use GlpiPlugin\Oidcsso\Oidc\Port\FlowStore;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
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
    /** Discovery document cache lifetime, seconds. */
    public const DISCOVERY_TTL = 3600;

    /** JWKS cache lifetime, seconds (ADR 012). */
    public const JWKS_TTL = 3600;

    /** Minimum delay between two JWKS refreshes caused by an unknown "kid", per JWKS (ADR 012). */
    public const JWKS_REFRESH_INTERVAL = 60;

    /** Upper bound of the clock skew, seconds (ADR 012). */
    public const MAX_CLOCK_SKEW = 300;

    /** Core 1.0 §2: "sub" is at most 255 ASCII characters. */
    private const MAX_SUBJECT_LENGTH = 255;

    /** Back-Channel Logout 1.0 §2.4. */
    private const BACKCHANNEL_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

    /** Sanitising of an OAuth "error" code before logging (ADR 014, 14). */
    private const OAUTH_ERROR_PATTERN = '/^[A-Za-z0-9_.-]{1,64}$/D';

    /** Core 1.0 §3.1.2.1. */
    private const PROMPT_VALUES = ['none', 'login', 'consent', 'select_account'];

    private const STATE_BYTES = 32;
    private const NONCE_BYTES = 32;
    /** 64 bytes give an 86-character verifier (RFC 7636 §4.1: 43 to 128). */
    private const VERIFIER_BYTES = 64;

    private const CACHE_PREFIX = 'plugin_oidcsso_';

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
     * Discovery with cache (1 h). issuer === configured issuer (Discovery 1.0 §4.3), required
     * endpoints, https unless ProviderConfig::$allowInsecureHttp. A cached document is validated
     * again on every read.
     *
     * @throws ConfigurationException|TransportException
     */
    public function discover(ProviderConfig $provider, bool $refresh = false): ProviderMetadata
    {
        $this->checkConfiguredIssuer($provider);
        $cacheKey = $this->cacheKey('discovery', $provider->issuer . "\n" . ($provider->allowInsecureHttp ? '1' : '0'));

        if (!$refresh) {
            $cached = $this->cacheGet($cacheKey);
            if (is_array($cached)) {
                try {
                    return $this->parseMetadata($cached, $provider);
                } catch (ConfigurationException) {
                    // Stale or tampered entry: fetched again below.
                }
            }
        }

        // Discovery 1.0 §4: a terminating "/" of the issuer is removed before appending.
        $url      = rtrim($provider->issuer, '/') . '/.well-known/openid-configuration';
        $response = $this->http->get($url, ['Accept' => 'application/json']);
        if ($response->status !== 200) {
            $this->logger?->warning(sprintf('Provider %d: discovery returned HTTP %d.', $provider->id, $response->status));
            throw new ConfigurationException(ConfigurationException::DISCOVERY_HTTP_ERROR, 'Discovery document unavailable.');
        }
        $document = Json::decodeObject($response->body);
        if ($document === null) {
            throw new ConfigurationException(ConfigurationException::DISCOVERY_INVALID_JSON, 'Discovery document is not a JSON object.');
        }

        $metadata = $this->parseMetadata($document, $provider);
        $this->cacheSet($cacheKey, $document, self::DISCOVERY_TTL);

        return $metadata;
    }

    /**
     * Creates state (32 bytes), nonce (32 bytes) and code verifier (64 bytes), base64url encoded,
     * saves the flow under sha256(state) and returns the authorization URL (response_type=code,
     * response_mode absent i.e. query, code_challenge_method=S256). Refuses an OP that advertises
     * code_challenge_methods_supported without S256.
     *
     * @throws ConfigurationException|TransportException
     * @throws \InvalidArgumentException programming error: prompt or max_age out of range
     */
    public function startAuthorization(ProviderConfig $provider, AuthorizationOptions $options): string
    {
        if ($options->prompt !== null) {
            $values = explode(' ', $options->prompt);
            if (array_diff($values, self::PROMPT_VALUES) !== [] || count(array_unique($values)) !== count($values)) {
                throw new \InvalidArgumentException('Unsupported prompt value.');
            }
        }
        if ($options->maxAge !== null && $options->maxAge < 0) {
            throw new \InvalidArgumentException('max_age must not be negative.');
        }

        // Fails before the user is sent to the provider when no ID token could be verified.
        $this->usableAlgorithms($provider);
        $metadata = $this->discover($provider);
        if ($metadata->codeChallengeMethods !== null && !in_array('S256', $metadata->codeChallengeMethods, true)) {
            throw new ConfigurationException(ConfigurationException::PKCE_S256_UNSUPPORTED, 'Provider does not advertise PKCE S256.');
        }
        $this->clientAuthMethod($metadata);

        $state    = Base64Url::encode(random_bytes(self::STATE_BYTES));
        $nonce    = Base64Url::encode(random_bytes(self::NONCE_BYTES));
        $verifier = Base64Url::encode(random_bytes(self::VERIFIER_BYTES));
        $now      = $this->now();

        $this->flows->save(hash('sha256', $state), new AuthorizationFlow(
            $provider->id,
            $nonce,
            $verifier,
            $options->purpose,
            $options->returnTo,
            $options->usersId,
            $options->expectedSubject,
            $options->maxAge,
            $now,
            $now + AuthorizationFlow::LIFETIME,
        ));

        $parameters = [
            'response_type'         => 'code',
            'client_id'             => $provider->clientId,
            'redirect_uri'          => $provider->redirectUri,
            'scope'                 => implode(' ', self::scopes($provider->scopes)),
            'state'                 => $state,
            'nonce'                 => $nonce,
            'code_challenge'        => Base64Url::encode(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ];
        if ($options->prompt !== null) {
            $parameters['prompt'] = $options->prompt;
        }
        if ($options->maxAge !== null) {
            $parameters['max_age'] = (string) $options->maxAge;
        }

        return self::appendQuery($metadata->authorizationEndpoint, $parameters);
    }

    /**
     * Order: state -> flow taken; provider resolved; RFC 9207 iss; OP error; code; token request;
     * ID token; UserInfo; re-authentication checks.
     *
     * The flow is removed by FlowStore::take() before any check, so a state is single use even
     * when the callback fails.
     *
     * @param array<string,mixed> $query
     * @throws InvalidStateException|UnknownProviderException|IssuerMismatchException
     * @throws ProviderErrorException|AuthorizationResponseException
     * @throws TokenEndpointException|InvalidTokenException
     * @throws UserinfoException|TransportException|ConfigurationException
     */
    public function completeAuthorization(#[\SensitiveParameter] array $query, ProviderResolver $providers): AuthenticationResult
    {
        // 1. state
        $state = $query['state'] ?? null;
        if (!is_string($state) || $state === '') {
            throw new InvalidStateException(InvalidStateException::STATE_MISSING, 'Authorization response has no state.');
        }
        $flow = $this->flows->take(hash('sha256', $state));
        if ($flow === null) {
            throw new InvalidStateException(InvalidStateException::STATE_UNKNOWN, 'No pending flow matches the state.');
        }
        if ($flow->expiresAt <= $this->now()) {
            throw new InvalidStateException(InvalidStateException::STATE_EXPIRED, 'The pending flow has expired.');
        }

        // 2. provider bound to the flow
        $provider = $providers->get($flow->providerId);
        if ($provider->id !== $flow->providerId) {
            throw new UnknownProviderException('Provider resolver returned another provider.');
        }
        $metadata = $this->discover($provider);

        // 3. RFC 9207 §2.4
        if (array_key_exists('iss', $query)) {
            if (!is_string($query['iss']) || $query['iss'] !== $provider->issuer) {
                throw new IssuerMismatchException(IssuerMismatchException::ISS_MISMATCH, 'Authorization response iss does not match the provider issuer.');
            }
        } elseif ($metadata->issParameterSupported) {
            throw new IssuerMismatchException(IssuerMismatchException::ISS_MISSING, 'Authorization response has no iss although the provider advertises it.');
        }

        // 4. error response; error_description and error_uri are never read
        if (array_key_exists('error', $query)) {
            $exception = new ProviderErrorException(is_string($query['error']) ? $query['error'] : '');
            $this->logger?->notice(sprintf('Provider %d returned error "%s".', $provider->id, $exception->error));
            throw $exception;
        }

        // 5. code
        $code = $query['code'] ?? null;
        if (!is_string($code) || $code === '') {
            throw new AuthorizationResponseException(AuthorizationResponseException::CODE_MISSING, 'Authorization response has no code.');
        }

        // 6. token request
        [$idToken, $accessToken] = $this->requestTokens($provider, $metadata, $code, $flow);

        // 7. ID token
        $now    = $this->now();
        $skew   = self::skew($provider);
        $claims = $this->verifyToken($provider, $metadata, $idToken, 'JWT');
        $this->checkIdTokenClaims($claims, $provider, $flow, $now, $skew);
        unset($claims['nonce']);

        // 8. UserInfo (Core 1.0 §5.3.2); ID token claims win
        if ($metadata->userinfoEndpoint !== null) {
            $userinfo = $this->fetchUserinfo($metadata->userinfoEndpoint, $accessToken, $claims['sub']);
            unset($userinfo['nonce']);
            $claims += $userinfo;
        }

        // 9. re-authentication: same subject
        if ($flow->purpose === FlowPurpose::ReAuth && $flow->expectedSubject !== null && $claims['sub'] !== $flow->expectedSubject) {
            throw new InvalidTokenException(InvalidTokenException::SUBJECT_CHANGED, 'Re-authentication returned another subject.');
        }

        $identity = new VerifiedIdentity(
            $provider->id,
            $provider->issuer,
            $claims['sub'],
            $claims,
            ($claims['email_verified'] ?? null) === true,
            self::numericDate($claims['auth_time'] ?? null),
            is_string($claims['sid'] ?? null) && $claims['sid'] !== '' ? $claims['sid'] : null,
            is_string($claims['acr'] ?? null) ? $claims['acr'] : null,
            self::stringList($claims['amr'] ?? null) ?? [],
            (int) self::numericDate($claims['exp']),
        );

        return new AuthenticationResult($flow, $identity, $idToken);
    }

    /**
     * null when the OP has no end_session_endpoint. Parameters: id_token_hint, client_id,
     * post_logout_redirect_uri (RP-Initiated Logout 1.0 §2). Empty values are omitted.
     *
     * @throws ConfigurationException|TransportException discovery failure (ADR 015, 2); callers
     *         fall back to the local logout
     */
    public function buildEndSessionUrl(ProviderConfig $provider, #[\SensitiveParameter] string $idTokenHint): ?string
    {
        $endpoint = $this->discover($provider)->endSessionEndpoint;
        if ($endpoint === null) {
            return null;
        }

        $parameters = [];
        if ($idTokenHint !== '') {
            $parameters['id_token_hint'] = $idTokenHint;
        }
        $parameters['client_id'] = $provider->clientId;
        if ($provider->postLogoutRedirectUri !== '') {
            $parameters['post_logout_redirect_uri'] = $provider->postLogoutRedirectUri;
        }

        return self::appendQuery($endpoint, $parameters);
    }

    /**
     * Back-Channel Logout 1.0 §2.6, in the order of the specification: signature and alg, iss,
     * aud, iat, exp, sub or sid, events, no nonce, jti; "typ", when present, is "logout+jwt" or
     * "JWT" (ADR 015, 5: explicit typing is only RECOMMENDED, §2.4 and §4.1).
     * The jti is recorded through ReplayStore until exp plus the clock skew.
     *
     * @throws InvalidLogoutTokenException|TransportException|ConfigurationException
     */
    public function validateLogoutToken(ProviderConfig $provider, #[\SensitiveParameter] string $logoutToken): LogoutNotice
    {
        $metadata = $this->discover($provider);

        try {
            $claims = $this->verifyToken($provider, $metadata, $logoutToken, 'logout+jwt');
            if (($claims['iss'] ?? null) !== $provider->issuer) {
                throw new InvalidTokenException(InvalidTokenException::ISS, 'Logout token iss does not match the provider issuer.');
            }
            if (!self::audienceContains($claims['aud'] ?? null, $provider->clientId)) {
                throw new InvalidTokenException(InvalidTokenException::AUD, 'Logout token aud does not contain the client id.');
            }
            if (self::numericDate($claims['iat'] ?? null) === null) {
                throw new InvalidTokenException(InvalidTokenException::IAT, 'Logout token has no valid iat.');
            }
        } catch (InvalidTokenException $e) {
            throw InvalidLogoutTokenException::fromTokenFailure($e);
        }

        $subject   = self::nonEmptyString($claims['sub'] ?? null, self::MAX_SUBJECT_LENGTH);
        $sessionId = self::nonEmptyString($claims['sid'] ?? null, PHP_INT_MAX);
        if (
            ($subject === null && $sessionId === null)
            || (array_key_exists('sub', $claims) && $subject === null)
            || (array_key_exists('sid', $claims) && $sessionId === null)
        ) {
            throw new InvalidLogoutTokenException(InvalidLogoutTokenException::NO_SUB_OR_SID, 'Logout token has no valid sub or sid.');
        }

        $events = $claims['events'] ?? null;
        if (!is_array($events) || !array_key_exists(self::BACKCHANNEL_EVENT, $events) || !is_array($events[self::BACKCHANNEL_EVENT])) {
            throw new InvalidLogoutTokenException(InvalidLogoutTokenException::EVENTS, 'Logout token has no back-channel logout event.');
        }

        if (array_key_exists('nonce', $claims)) {
            throw new InvalidLogoutTokenException(InvalidLogoutTokenException::NONCE_PRESENT, 'Logout token carries a nonce.');
        }

        $jti = self::nonEmptyString($claims['jti'] ?? null, PHP_INT_MAX);
        if ($jti === null) {
            throw new InvalidLogoutTokenException(InvalidLogoutTokenException::JTI_MISSING, 'Logout token has no jti.');
        }

        $expiresAt = (int) self::numericDate($claims['exp']) + self::skew($provider);
        if (!$this->replay->remember($provider->id, $jti, $expiresAt)) {
            throw new InvalidLogoutTokenException(InvalidLogoutTokenException::REPLAY, 'Logout token jti was already used.');
        }

        return new LogoutNotice($provider->id, $provider->issuer, $subject, $sessionId, $jti);
    }

    // --- Discovery ------------------------------------------------------------------------------

    /** @throws ConfigurationException insecure_url */
    private function checkConfiguredIssuer(ProviderConfig $provider): void
    {
        $parts  = parse_url($provider->issuer);
        $scheme = is_array($parts) ? strtolower((string) ($parts['scheme'] ?? '')) : '';
        $host   = is_array($parts) ? (string) ($parts['host'] ?? '') : '';
        if ($host === '' || !($scheme === 'https' || ($scheme === 'http' && $provider->allowInsecureHttp))) {
            throw new ConfigurationException(ConfigurationException::INSECURE_URL, 'Configured issuer is not an https URL.');
        }
    }

    /**
     * @param array<array-key,mixed> $document
     * @throws ConfigurationException
     */
    private function parseMetadata(array $document, ProviderConfig $provider): ProviderMetadata
    {
        $issuer = $document['issuer'] ?? null;
        if (!is_string($issuer) || $issuer === '') {
            throw self::invalidMetadata('issuer');
        }
        if ($issuer !== $provider->issuer) {
            throw new ConfigurationException(ConfigurationException::ISSUER_MISMATCH_DISCOVERY, 'Discovery issuer differs from the configured issuer.');
        }

        $authorizationEndpoint = $this->requiredUrl($document, 'authorization_endpoint', $provider);
        $tokenEndpoint         = $this->requiredUrl($document, 'token_endpoint', $provider);
        $jwksUri               = $this->requiredUrl($document, 'jwks_uri', $provider);
        $userinfoEndpoint      = $this->optionalUrl($document, 'userinfo_endpoint', $provider);
        $endSessionEndpoint    = $this->optionalUrl($document, 'end_session_endpoint', $provider);

        return new ProviderMetadata(
            $issuer,
            $authorizationEndpoint,
            $tokenEndpoint,
            $jwksUri,
            $userinfoEndpoint,
            $endSessionEndpoint,
            self::optionalStringList($document, 'token_endpoint_auth_methods_supported') ?? ['client_secret_basic'],
            self::optionalStringList($document, 'code_challenge_methods_supported'),
            self::optionalStringList($document, 'id_token_signing_alg_values_supported') ?? [],
            self::optionalBool($document, 'authorization_response_iss_parameter_supported'),
            self::optionalBool($document, 'backchannel_logout_supported'),
            self::optionalBool($document, 'backchannel_logout_session_supported'),
        );
    }

    /**
     * @param array<array-key,mixed> $document
     * @throws ConfigurationException
     */
    private function requiredUrl(array $document, string $member, ProviderConfig $provider): string
    {
        $url = $this->optionalUrl($document, $member, $provider);
        if ($url === null) {
            throw self::invalidMetadata($member);
        }

        return $url;
    }

    /**
     * Absolute http(s) URL with a host, no user information and no fragment; https unless
     * allowInsecureHttp. null when the member is absent or null.
     *
     * @param array<array-key,mixed> $document
     * @throws ConfigurationException
     */
    private function optionalUrl(array $document, string $member, ProviderConfig $provider): ?string
    {
        $url = $document[$member] ?? null;
        if ($url === null) {
            return null;
        }
        if (!is_string($url) || $url === '' || preg_match('/[\x00-\x20\x7F]/', $url) === 1) {
            throw self::invalidMetadata($member);
        }
        $parts = parse_url($url);
        if (
            !is_array($parts)
            || !isset($parts['scheme'], $parts['host'])
            || $parts['host'] === ''
            || isset($parts['user'])
            || isset($parts['pass'])
            || isset($parts['fragment'])
        ) {
            throw self::invalidMetadata($member);
        }
        $scheme = strtolower($parts['scheme']);
        if ($scheme !== 'https' && $scheme !== 'http') {
            throw self::invalidMetadata($member);
        }
        if ($scheme === 'http' && !$provider->allowInsecureHttp) {
            throw new ConfigurationException(ConfigurationException::INSECURE_URL, sprintf('Provider metadata "%s" is not https.', $member));
        }

        return $url;
    }

    /**
     * @param array<array-key,mixed> $document
     * @return list<string>|null
     * @throws ConfigurationException
     */
    private static function optionalStringList(array $document, string $member): ?array
    {
        if (!isset($document[$member])) {
            return null;
        }
        $list = self::stringList($document[$member]);
        if ($list === null) {
            throw self::invalidMetadata($member);
        }

        return $list;
    }

    /**
     * @param array<array-key,mixed> $document
     * @throws ConfigurationException
     */
    private static function optionalBool(array $document, string $member): bool
    {
        if (!isset($document[$member])) {
            return false;
        }
        if (!is_bool($document[$member])) {
            throw self::invalidMetadata($member);
        }

        return $document[$member];
    }

    private static function invalidMetadata(string $member): ConfigurationException
    {
        return new ConfigurationException(
            ConfigurationException::DISCOVERY_INVALID_METADATA,
            sprintf('Provider metadata "%s" is missing or invalid.', $member),
        );
    }

    // --- Token endpoint -------------------------------------------------------------------------

    /**
     * Client authentication from the metadata (ADR 012): client_secret_basic when advertised
     * (default when omitted), else client_secret_post.
     *
     * @throws ConfigurationException no_client_auth_method
     */
    private function clientAuthMethod(ProviderMetadata $metadata): string
    {
        foreach (['client_secret_basic', 'client_secret_post'] as $method) {
            if (in_array($method, $metadata->tokenEndpointAuthMethods, true)) {
                return $method;
            }
        }

        throw new ConfigurationException(ConfigurationException::NO_CLIENT_AUTH_METHOD, 'Provider supports neither client_secret_basic nor client_secret_post.');
    }

    /**
     * @return array{0: string, 1: string} ID token and access token
     * @throws ConfigurationException|TokenEndpointException|TransportException
     */
    private function requestTokens(
        ProviderConfig $provider,
        ProviderMetadata $metadata,
        #[\SensitiveParameter] string $code,
        AuthorizationFlow $flow,
    ): array {
        $form = [
            'grant_type'    => 'authorization_code',
            'code'          => $code,
            'redirect_uri'  => $provider->redirectUri,
            'code_verifier' => $flow->codeVerifier,
        ];
        $headers = ['Accept' => 'application/json'];

        if ($this->clientAuthMethod($metadata) === 'client_secret_basic') {
            // RFC 6749 §2.3.1: both values form-encoded before the Basic encoding.
            $headers['Authorization'] = 'Basic ' . base64_encode(urlencode($provider->clientId) . ':' . urlencode($provider->clientSecret));
        } else {
            $form['client_id']     = $provider->clientId;
            $form['client_secret'] = $provider->clientSecret;
        }

        $response = $this->http->postForm($metadata->tokenEndpoint, $form, $headers);
        $body     = Json::decodeObject($response->body);

        if ($response->status !== 200) {
            $error = is_string($body['error'] ?? null) && preg_match(self::OAUTH_ERROR_PATTERN, $body['error']) === 1
                ? $body['error']
                : 'unrecognized';
            $this->logger?->warning(sprintf(
                'Provider %d: token endpoint returned HTTP %d, error "%s".',
                $provider->id,
                $response->status,
                $error,
            ));
            throw TokenEndpointException::forHttpStatus($response->status, 'Token endpoint refused the code exchange.');
        }
        if ($body === null) {
            throw new TokenEndpointException(TokenEndpointException::INVALID_JSON, 'Token response is not a JSON object.');
        }
        // RFC 6749 §5.1 and Core 1.0 §3.1.3.3: case insensitive "Bearer".
        if (!is_string($body['token_type'] ?? null) || strcasecmp($body['token_type'], 'Bearer') !== 0) {
            throw new TokenEndpointException(TokenEndpointException::TOKEN_TYPE_INVALID, 'Token response token_type is not Bearer.');
        }
        $idToken = $body['id_token'] ?? null;
        if (!is_string($idToken) || $idToken === '') {
            throw new TokenEndpointException(TokenEndpointException::NO_ID_TOKEN, 'Token response has no id_token.');
        }
        $accessToken = $body['access_token'] ?? null;
        if (!is_string($accessToken) || $accessToken === '') {
            // RFC 6749 §5.1: access_token is REQUIRED (ADR 015, 1).
            throw new TokenEndpointException(TokenEndpointException::NO_ACCESS_TOKEN, 'Token response has no access_token.');
        }

        return [$idToken, $accessToken];
    }

    // --- Tokens ---------------------------------------------------------------------------------

    /**
     * Algorithms allowed by the provider and verifiable by the library.
     *
     * @return list<string>
     * @throws ConfigurationException jose_unavailable or alg_unsupported
     */
    private function usableAlgorithms(ProviderConfig $provider): array
    {
        $supported = $this->jwt->supportedAlgorithms();
        if ($supported === []) {
            throw new ConfigurationException(ConfigurationException::JOSE_UNAVAILABLE, 'No JWT verification library is usable.');
        }
        $usable = array_values(array_filter(
            $provider->allowedAlgorithms,
            static fn (mixed $algorithm): bool => is_string($algorithm) && in_array($algorithm, $supported, true),
        ));
        if ($usable === []) {
            throw new ConfigurationException(ConfigurationException::ALG_UNSUPPORTED, 'None of the allowed algorithms can be verified.');
        }

        return $usable;
    }

    /**
     * Signature, header and time window; one JWKS refresh on an unknown "kid", at most every
     * JWKS_REFRESH_INTERVAL seconds per JWKS, never when the JWKS was just downloaded.
     *
     * @return array<array-key,mixed> payload
     * @throws InvalidTokenException|ConfigurationException|TransportException
     */
    private function verifyToken(ProviderConfig $provider, ProviderMetadata $metadata, #[\SensitiveParameter] string $token, string $typ): array
    {
        $algorithms       = $this->usableAlgorithms($provider);
        [$jwks, $fetched] = $this->jwks($metadata, false);

        try {
            return $this->jwt->verify($token, $jwks, $algorithms, self::skew($provider), $this->now(), $typ);
        } catch (UnknownKeyIdException $e) {
            if ($fetched || !$this->mayRefreshJwks($metadata)) {
                throw $e;
            }
            $this->logger?->info(sprintf('Provider %d: unknown signing key, JWKS reloaded.', $provider->id));
            [$jwks] = $this->jwks($metadata, true);

            return $this->jwt->verify($token, $jwks, $algorithms, self::skew($provider), $this->now(), $typ);
        }
    }

    /**
     * @return array{0: array{keys: list<array<array-key,mixed>>}, 1: bool} JWKS and whether it was downloaded now
     * @throws ConfigurationException|TransportException
     */
    private function jwks(ProviderMetadata $metadata, bool $refresh): array
    {
        $cacheKey = $this->cacheKey('jwks', $metadata->jwksUri);
        if (!$refresh) {
            $cached = $this->cacheGet($cacheKey);
            if (is_array($cached) && is_array($cached['keys'] ?? null) && array_is_list($cached['keys'])) {
                return [['keys' => array_values(array_filter($cached['keys'], 'is_array'))], false];
            }
        }

        $response = $this->http->get($metadata->jwksUri, ['Accept' => 'application/jwk-set+json, application/json']);
        if ($response->status !== 200) {
            $this->logger?->warning(sprintf('JWKS download returned HTTP %d.', $response->status));
            throw new ConfigurationException(ConfigurationException::JWKS_HTTP_ERROR, 'JWKS unavailable.');
        }
        $document = Json::decodeObject($response->body);
        if ($document === null || !is_array($document['keys'] ?? null) || !array_is_list($document['keys'])) {
            throw new ConfigurationException(ConfigurationException::JWKS_INVALID, 'JWKS is not a JSON object with a keys list.');
        }

        // RFC 7517 §5: members that are not JWK objects are ignored.
        $jwks = ['keys' => array_values(array_filter($document['keys'], 'is_array'))];
        $this->cacheSet($cacheKey, $jwks, self::JWKS_TTL);

        return [$jwks, true];
    }

    private function mayRefreshJwks(ProviderMetadata $metadata): bool
    {
        $cacheKey = $this->cacheKey('jwks_refresh', $metadata->jwksUri);
        $now      = $this->now();
        $last     = $this->cacheGet($cacheKey);
        if (is_int($last) && $last <= $now && $now - $last < self::JWKS_REFRESH_INTERVAL) {
            return false;
        }
        // Recorded before the download: a failing download is rate limited too.
        $this->cacheSet($cacheKey, $now, self::JWKS_REFRESH_INTERVAL);

        return true;
    }

    /**
     * ID token claims (Core 1.0 §3.1.3.7, ADR 012). exp, nbf and the future side of iat are
     * already checked by the verifier.
     *
     * @param array<array-key,mixed> $claims
     * @throws InvalidTokenException
     */
    private function checkIdTokenClaims(array $claims, ProviderConfig $provider, AuthorizationFlow $flow, int $now, int $skew): void
    {
        if (($claims['iss'] ?? null) !== $provider->issuer) {
            throw new InvalidTokenException(InvalidTokenException::ISS, 'ID token iss does not match the provider issuer.');
        }

        $audiences = self::audiences($claims['aud'] ?? null);
        if ($audiences === null || !in_array($provider->clientId, $audiences, true)) {
            throw new InvalidTokenException(InvalidTokenException::AUD, 'ID token aud does not contain the client id.');
        }
        if (array_key_exists('azp', $claims)) {
            if ($claims['azp'] !== $provider->clientId) {
                throw new InvalidTokenException(InvalidTokenException::AZP, 'ID token azp is not the client id.');
            }
        } elseif (count(array_unique($audiences)) > 1) {
            throw new InvalidTokenException(InvalidTokenException::AZP, 'ID token has several audiences and no azp.');
        }

        if (self::numericDate($claims['exp'] ?? null) === null) {
            throw new InvalidTokenException(InvalidTokenException::EXP, 'ID token has no valid exp.');
        }
        $iat = self::numericDate($claims['iat'] ?? null);
        if ($iat === null || $iat > $now + $skew || $iat < $flow->createdAt - $skew) {
            throw new InvalidTokenException(InvalidTokenException::IAT, 'ID token iat is missing or outside the flow window.');
        }

        $nonce = $claims['nonce'] ?? null;
        if (!is_string($nonce) || !hash_equals($flow->nonce, $nonce)) {
            throw new InvalidTokenException(InvalidTokenException::NONCE, 'ID token nonce does not match the flow.');
        }

        if (self::nonEmptyString($claims['sub'] ?? null, self::MAX_SUBJECT_LENGTH) === null) {
            throw new InvalidTokenException(InvalidTokenException::SUB, 'ID token sub is missing or invalid.');
        }

        if ($flow->maxAge !== null) {
            // Core 1.0 §3.1.2.1: max_age is the allowed age of the authentication when the request
            // was made, i.e. at the start of the flow.
            $authTime = self::numericDate($claims['auth_time'] ?? null);
            if ($authTime === null || $authTime > $now + $skew || $authTime < $flow->createdAt - $flow->maxAge - $skew) {
                throw new InvalidTokenException(InvalidTokenException::AUTH_TIME, 'ID token auth_time is missing or too old.');
            }
        }
    }

    /**
     * Core 1.0 §5.3.2: JSON only (application/jwt is out of scope), sub identical to the ID token.
     *
     * @return array<array-key,mixed>
     * @throws UserinfoException|TransportException
     */
    private function fetchUserinfo(string $endpoint, #[\SensitiveParameter] string $accessToken, string $subject): array
    {
        $response = $this->http->get($endpoint, [
            'Authorization' => 'Bearer ' . $accessToken,
            'Accept'        => 'application/json',
        ]);
        if ($response->status !== 200) {
            $this->logger?->warning(sprintf('UserInfo returned HTTP %d.', $response->status));
            throw new UserinfoException(UserinfoException::USERINFO_HTTP_ERROR, 'UserInfo request failed.');
        }
        if (str_starts_with(self::contentType($response), 'application/jwt')) {
            throw new UserinfoException(UserinfoException::USERINFO_INVALID, 'Signed or encrypted UserInfo is not supported.');
        }
        $userinfo = Json::decodeObject($response->body);
        if ($userinfo === null || !is_string($userinfo['sub'] ?? null)) {
            throw new UserinfoException(UserinfoException::USERINFO_INVALID, 'UserInfo is not a JSON object with a sub.');
        }
        if ($userinfo['sub'] !== $subject) {
            throw new UserinfoException(UserinfoException::USERINFO_SUB_MISMATCH, 'UserInfo sub differs from the ID token sub.');
        }

        return $userinfo;
    }

    // --- Helpers --------------------------------------------------------------------------------

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }

    private static function skew(ProviderConfig $provider): int
    {
        return max(0, min(self::MAX_CLOCK_SKEW, $provider->clockSkew));
    }

    /**
     * "openid" first, no duplicate, no empty value.
     *
     * @param array<mixed> $scopes
     * @return list<string>
     */
    private static function scopes(array $scopes): array
    {
        $list = ['openid'];
        foreach ($scopes as $scope) {
            if (is_string($scope) && $scope !== '' && !in_array($scope, $list, true)) {
                $list[] = $scope;
            }
        }

        return $list;
    }

    /**
     * Appends parameters, keeping a query already present in the endpoint (RFC 6749 §3.1).
     *
     * @param array<string,string> $parameters
     */
    private static function appendQuery(string $endpoint, #[\SensitiveParameter] array $parameters): string
    {
        $query = http_build_query($parameters, '', '&', PHP_QUERY_RFC3986);
        if (!str_contains($endpoint, '?')) {
            return $endpoint . '?' . $query;
        }

        return $endpoint . (str_ends_with($endpoint, '?') || str_ends_with($endpoint, '&') ? '' : '&') . $query;
    }

    /** @return list<string>|null "aud" as a non-empty list of strings, null when invalid */
    private static function audiences(mixed $aud): ?array
    {
        if (is_string($aud)) {
            return [$aud];
        }
        $list = self::stringList($aud);

        return $list === null || $list === [] ? null : $list;
    }

    private static function audienceContains(mixed $aud, string $clientId): bool
    {
        $audiences = self::audiences($aud);

        return $audiences !== null && in_array($clientId, $audiences, true);
    }

    /** @return list<string>|null */
    private static function stringList(mixed $value): ?array
    {
        if (!is_array($value) || !array_is_list($value)) {
            return null;
        }
        foreach ($value as $item) {
            if (!is_string($item)) {
                return null;
            }
        }

        return $value;
    }

    private static function nonEmptyString(mixed $value, int $maxLength): ?string
    {
        return is_string($value) && $value !== '' && strlen($value) <= $maxLength ? $value : null;
    }

    /** NumericDate (RFC 7519 §2) floored to an int; null when not a finite number in range. */
    private static function numericDate(mixed $value): ?int
    {
        if ((!is_int($value) && !is_float($value)) || (is_float($value) && !is_finite($value))) {
            return null;
        }
        if ($value < 0 || $value > 253402300799) {
            return null;
        }

        return (int) floor($value);
    }

    private static function contentType(HttpResponse $response): string
    {
        return strtolower(trim($response->headers['content-type'][0] ?? ''));
    }

    /**
     * PSR-16 keys: prefix plus a truncated sha256, within the 64 characters every implementation
     * must accept and without reserved characters.
     */
    private function cacheKey(string $kind, string $subject): string
    {
        return self::CACHE_PREFIX . $kind . '_' . substr(hash('sha256', $subject), 0, 32);
    }

    /** Cache failures never block a login: they are logged and the value is fetched again. */
    private function cacheGet(string $key): mixed
    {
        try {
            return $this->cache->get($key);
        } catch (\Throwable $e) {
            $this->logger?->warning('Cache read failed: ' . $e::class);
            return null;
        }
    }

    private function cacheSet(string $key, mixed $value, int $ttl): void
    {
        try {
            $this->cache->set($key, $value, $ttl);
        } catch (\Throwable $e) {
            $this->logger?->warning('Cache write failed: ' . $e::class);
        }
    }
}
