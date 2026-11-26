<?php

/**
 *  @package    oidcsso
 *  @version    dev
 *  @author
 *  @copyright  Copyright (c) 2026
 *  @license    Usage interne
 */

namespace GlpiPlugin\Oidcsso;

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use RuntimeException;
use Toolbox;

/**
 * Client OpenID Connect (Authorization Code Flow + PKCE), OIDC Core 1.0 / Discovery 1.0.
 */
class Oidc
{
    // Le cookie de session GLPI est SameSite=Strict : il n'est pas renvoyé au retour de l'OP (navigation
    // inter-sites). L'état du flux est donc gardé dans le cache serveur, indexé par `state`, et lié au navigateur
    // par un cookie dédié SameSite=Lax.
    private const BIND_COOKIE = 'oidcsso_bind';
    private const FLOW_TTL    = 600;
    private const LEEWAY      = 60;

    /** ID token brut de la dernière authentification (id_token_hint de la déconnexion). */
    private string $idToken = '';

    public function __construct(private readonly Provider $provider)
    {
    }

    /** OIDC Discovery : <issuer>/.well-known/openid-configuration, `issuer` vérifié (Discovery §4.3). */
    public function discover(): array
    {
        $issuer = $this->provider->fields['issuer'];
        $conf   = $this->getJson('GET', $issuer . '/.well-known/openid-configuration');
        if (($conf['issuer'] ?? null) !== $issuer) {
            throw new RuntimeException('The issuer of the discovery document does not match the configured issuer.');
        }
        foreach (['authorization_endpoint', 'token_endpoint', 'jwks_uri'] as $k) {
            if (empty($conf[$k])) {
                throw new RuntimeException("Discovery document without \"$k\".");
            }
        }
        return $conf;
    }

    /**
     * Démarre le flux : mémorise state / nonce / code_verifier en session et retourne l'URL d'autorisation.
     */
    public function buildAuthorizationUrl(string $redirect_after = ''): string
    {
        $conf     = $this->discover();
        $state    = self::random();
        $nonce    = self::random();
        $verifier = self::random(48);

        $bind = self::random();
        self::cache()->set(self::flowKey($state), [
            'provider' => (int) $this->provider->getID(),
            'nonce'    => $nonce,
            'verifier' => $verifier,
            'redirect' => $redirect_after,
            'bind'     => hash('sha256', $bind),
        ], self::FLOW_TTL);
        self::setBindCookie($bind, time() + self::FLOW_TTL);

        $query = http_build_query([
            'response_type'         => 'code',
            'client_id'             => $this->provider->fields['client_id'],
            'redirect_uri'          => Provider::getRedirectUri(),
            'scope'                 => $this->provider->fields['scope'],
            'state'                 => $state,
            'nonce'                 => $nonce,
            'code_challenge'        => self::b64url(hash('sha256', $verifier, true)),
            'code_challenge_method' => 'S256',
        ], '', '&', PHP_QUERY_RFC3986);

        $sep = str_contains($conf['authorization_endpoint'], '?') ? '&' : '?';
        return $conf['authorization_endpoint'] . $sep . $query;
    }

    /**
     * Traite le retour de l'OP : retourne les claims validés (ID token + UserInfo) et l'URL de redirection.
     *
     * @return array{claims: array, redirect: string}
     */
    public static function handleCallback(array $query): array
    {
        if (isset($query['error'])) {
            throw new RuntimeException('Error returned by the provider: ' . (string) $query['error']);
        }
        $state = (string) ($query['state'] ?? '');
        $flow  = $state !== '' ? self::cache()->get(self::flowKey($state)) : null;
        if ($state !== '') {
            self::cache()->delete(self::flowKey($state)); // usage unique
        }
        if (!is_array($flow)) {
            throw new RuntimeException('No authentication in progress (unknown or expired state).');
        }
        $bind = (string) ($_COOKIE[self::BIND_COOKIE] ?? '');
        self::setBindCookie('', time() - 3600);
        if ($bind === '' || !hash_equals($flow['bind'], hash('sha256', $bind))) {
            throw new RuntimeException('Invalid state: the flow was not started by this browser.');
        }
        if (empty($query['code'])) {
            throw new RuntimeException('Authorization code missing.');
        }

        $provider = new Provider();
        if (!$provider->getFromDB($flow['provider']) || !$provider->fields['is_active']) {
            throw new RuntimeException('Unknown or inactive provider.');
        }

        $oidc = new self($provider);
        return [
            'claims'   => $oidc->fetchClaims((string) $query['code'], $flow),
            'id_token' => $oidc->idToken,
            'redirect' => $flow['redirect'],
            'provider' => $provider,
        ];
    }

    private function fetchClaims(string $code, array $flow): array
    {
        $conf = $this->discover();

        $form    = [
            'grant_type'    => 'authorization_code',
            'code'          => $code,
            'redirect_uri'  => Provider::getRedirectUri(),
            'code_verifier' => $flow['verifier'],
        ];
        $options = [];
        $methods = $conf['token_endpoint_auth_methods_supported'] ?? ['client_secret_basic'];
        if (in_array('client_secret_basic', $methods, true)) {
            $options['auth'] = [
                rawurlencode($this->provider->fields['client_id']),
                rawurlencode($this->provider->getClientSecret()),
            ];
        } else {
            $form['client_id']     = $this->provider->fields['client_id'];
            $form['client_secret'] = $this->provider->getClientSecret();
        }
        $options['form_params'] = $form;

        $token = $this->getJson('POST', $conf['token_endpoint'], $options);
        if (empty($token['id_token'])) {
            throw new RuntimeException('No id_token in the token response.');
        }

        $claims        = $this->validateIdToken((string) $token['id_token'], $conf, $flow['nonce']);
        $this->idToken = (string) $token['id_token'];

        // Claims complémentaires (OIDC Core §5.3) ; `sub` doit correspondre (§5.3.2).
        if (!empty($conf['userinfo_endpoint']) && !empty($token['access_token'])) {
            $info = $this->getJson('GET', $conf['userinfo_endpoint'], [
                'headers' => ['Authorization' => 'Bearer ' . $token['access_token']],
            ]);
            if (($info['sub'] ?? null) === $claims['sub']) {
                $claims += $info;
            }
        }
        return $claims;
    }

    /** Validation de l'ID token (OIDC Core §3.1.3.7) : signature JWKS (optionnelle), iss, aud/azp, exp, nonce. */
    private function validateIdToken(string $jwt, array $conf, string $nonce): array
    {
        JWT::$leeway = self::LEEWAY;
        if (!empty($this->provider->fields['verify_signature'])) {
            $jwks = $this->getJson('GET', $conf['jwks_uri']);
            $keys = JWK::parseKeySet($jwks, 'RS256'); // algorithme imposé par la clé : « none » impossible
            $claims = (array) JWT::decode($jwt, $keys); // vérifie signature, exp, nbf, iat
        } else {
            // Signature non vérifiée (option désactivée). Le jeton vient directement du endpoint token en TLS
            // (OIDC Core §3.1.3.7 pt 6) ; les contrôles de contenu ci-dessous restent appliqués.
            $parts = explode('.', $jwt);
            $claims = count($parts) === 3 ? json_decode(JWT::urlsafeB64Decode($parts[1]), true) : null;
            if (!is_array($claims)) {
                throw new RuntimeException('Invalid ID token: malformed.');
            }
            $now = time();
            if (isset($claims['exp']) && $claims['exp'] + JWT::$leeway <= $now) {
                throw new RuntimeException('Invalid ID token: expired.');
            }
            if (isset($claims['nbf']) && $claims['nbf'] - JWT::$leeway > $now) {
                throw new RuntimeException('Invalid ID token: not yet valid.');
            }
        }

        $client_id = $this->provider->fields['client_id'];
        $aud       = (array) ($claims['aud'] ?? []);

        if (($claims['iss'] ?? null) !== $this->provider->fields['issuer']) {
            throw new RuntimeException('Invalid ID token: iss.');
        }
        if (!in_array($client_id, $aud, true) || (count($aud) > 1 && ($claims['azp'] ?? null) !== $client_id)) {
            throw new RuntimeException('Invalid ID token: aud.');
        }
        if (!isset($claims['exp'], $claims['iat']) || empty($claims['sub'])) {
            throw new RuntimeException('Invalid ID token: missing exp, iat or sub.');
        }
        if (!isset($claims['nonce']) || !hash_equals($nonce, (string) $claims['nonce'])) {
            throw new RuntimeException('Invalid ID token: nonce.');
        }
        return $claims;
    }

    /**
     * RP-Initiated Logout : URL de l'end_session_endpoint de l'OP, ou null si l'OP ne le propose pas.
     */
    public function buildLogoutUrl(string $id_token): ?string
    {
        $endpoint = $this->discover()['end_session_endpoint'] ?? '';
        if ($endpoint === '' || !preg_match('#^https?://#i', (string) $endpoint)) {
            return null;
        }
        return $endpoint . (str_contains($endpoint, '?') ? '&' : '?') . http_build_query([
            'id_token_hint'            => $id_token,
            'client_id'                => $this->provider->fields['client_id'],
            'post_logout_redirect_uri' => Provider::getPostLogoutRedirectUri(),
        ], '', '&', PHP_QUERY_RFC3986);
    }

    protected function getJson(string $method, string $url, array $options = []): array
    {
        try {
            $client   = Toolbox::getGuzzleClient();
            $response = $client->request($method, $url, $options + ['timeout' => 10, 'headers' => ['Accept' => 'application/json']]);
            $data     = json_decode((string) $response->getBody(), true, 512, JSON_THROW_ON_ERROR);
        } catch (\Throwable $e) {
            throw new RuntimeException("Request to $url failed: " . $e->getMessage(), 0, $e);
        }
        if (!is_array($data)) {
            throw new RuntimeException("Unexpected response from $url.");
        }
        return $data;
    }

    private static function cache(): \Psr\SimpleCache\CacheInterface
    {
        global $GLPI_CACHE; // NOSONAR - cache imposé par GLPI
        return $GLPI_CACHE;
    }

    private static function flowKey(string $state): string
    {
        return 'oidcsso_flow_' . hash('sha256', $state);
    }

    private static function setBindCookie(string $value, int $expires): void
    {
        setcookie(self::BIND_COOKIE, $value, [
            'expires'  => $expires,
            'path'     => '/',
            'secure'   => !empty($_SERVER['HTTPS']),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    private static function random(int $bytes = 32): string
    {
        return self::b64url(random_bytes($bytes));
    }

    private static function b64url(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }
}
