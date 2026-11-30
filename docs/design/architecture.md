# OIDC SSO for GLPI: architecture and contracts

Scope: version 1 described in [spec.md](spec.md). Decisions are in [decisions/](decisions/).
Core references give the tag (11.0.13 or 12.0.2 when not stated otherwise), the file and the line; see
[section 13](#13-verified-facts-and-assumptions).

## 1. Layers and dependency rule

```
Browser / OP ──> Controller (core)  ──> Identity (identity) ──> Oidc (protocol)
                     │                       │                     ▲
                     └──────> Compat (core) <┘      ports implemented by Storage/Compat (core)
setup.php hooks ──> Bootstrap (core) ──> Identity\LogoutService, Compat
```

- `Oidc` knows nothing about GLPI: no global, no GLPI class, no `$_SESSION`. Its ports
  (HTTP, cache, clock, flow store, replay store, provider resolver) are injected.
- `Identity` uses GLPI objects (`User`, `Profile_User`, `Group_User`, rules, `Session`) and
  `Oidc` value objects. Version differences go through `Compat`.
- `Compat` is the only place that knows GLPI 11 from 12. Selection is by feature detection
  (`interface_exists(Glpi\Security\ReAuth\ReAuthStrategyInterface::class)`, `method_exists`),
  never by `version_compare` outside `Compat`.
- Controllers are thin: read the request, call one service, map exceptions to responses.

## 2. Target tree and owners

```
plugin/
  setup.php, hook.php                    glpi-plugin-core
  composer.json                          glpi-plugin-core (dev tools only, no runtime "require" besides php)
  front/provider.php, provider.form.php  glpi-plugin-core (no include, no exit)
  public/css/oidcsso.css                 glpi-ui-dev
  public/js/auto-redirect.js             glpi-ui-dev
  src/Provider.php                       glpi-plugin-core (CommonDBTM; class name kept, see §9)
  src/Bootstrap.php                      glpi-plugin-core (wiring called from setup.php)
  src/Install/Schema.php                 glpi-plugin-core (install, upgrade, uninstall)
  src/Compat/                            glpi-plugin-core
  src/Controller/                        glpi-plugin-core
  src/Storage/                           glpi-plugin-core (implementations of Oidc ports)
  src/Oidc/                              oidc-protocol-dev
  src/Identity/                          glpi-identity-dev
  templates/                             glpi-ui-dev
  locales/                               glpi-ui-dev
  tests/, phpunit.xml.dist               oidc-test-engineer
```

Removed at the end of the migration: `front/login.php`, `front/callback.php`, `src/Oidc.php`,
`src/Rights.php` (moved to `src/Identity/`), identity and logout code inside `src/Provider.php`.
A file `src/Oidc.php` (class `GlpiPlugin\Oidcsso\Oidc`) and a directory `src/Oidc/` can coexist
under PSR-4 during the transition.

## 3. Request flows

### 3.1 Login

```
GET /plugins/oidcsso/login/{id}?redirect=..        LoginController::start   (stateful, NO_CHECK)
  OidcClient::startAuthorization() -> flow saved in $_SESSION, 302 to authorization_endpoint
GET /plugins/oidcsso/front/callback.php?code&state&iss   CallbackController::bounce (STATELESS)
  200 HTML page, meta refresh to /callback/continue?<same allowed parameters>
GET /plugins/oidcsso/callback/continue?...          CallbackController::continue (stateful, NO_CHECK)
  OidcClient::completeAuthorization()   -> AuthenticationResult
  purpose=login : LoginService::login() -> Done | MfaRequired
  purpose=reauth: ReAuthService::complete() -> core re-authentication replay
GET|POST /plugins/oidcsso/mfa                       MfaController (stateful, NO_CHECK)
```

The bounce route is stateless on purpose: under `SameSite=Strict` the cross-site callback
request carries no session cookie; a stateful route would start a new session and overwrite
the browser cookie, losing the flow (ADR 010).

### 3.2 Logout

```
GET /front/logout.php (core)
  plugin_init -> Bootstrap -> LogoutService::prepareCoreLogout()
     sets the in-request core SSO logout URL to the OP end_session URL (Compat)
  core logout.php -> Session::cleanOnLogout() -> redirect (OP or core login page)
GET /plugins/oidcsso/logout/complete               LogoutController::signedOut (NO_CHECK)
POST /plugins/oidcsso/backchannel-logout/{id}      BackchannelLogoutController (STATELESS)
any request -> plugin_init -> LogoutService::enforceRevocation()
```

## 4. Contracts: `GlpiPlugin\Oidcsso\Oidc` (owner: oidc-protocol-dev)

All classes `final`, value objects `readonly`, PHP 8.2 syntax (no typed class constants, no
`#[\Override]`). Secrets are passed with `#[\SensitiveParameter]`. Exceptions to `final`: the
abstract `Exception\OidcException` and `Exception\InvalidTokenException`, base of
`UnknownKeyIdException` (ADR 014).

### 4.1 Value objects

```php
namespace GlpiPlugin\Oidcsso\Oidc;

final readonly class ProviderConfig
{
    /** @param list<string> $scopes  @param list<string> $allowedAlgorithms */
    public function __construct(
        public int $id,
        public string $issuer,                 // exact configured value, compared with ===
        public string $clientId,
        #[\SensitiveParameter] public string $clientSecret,
        public array $scopes,                  // always contains "openid"
        public array $allowedAlgorithms,       // stored value; only those also in JwtVerifier::supportedAlgorithms() are usable
        public int $clockSkew,                 // seconds, 0..300
        public string $redirectUri,            // from url_base
        public string $postLogoutRedirectUri,  // from url_base
        public bool $allowInsecureHttp,        // PLUGIN_OIDCSSO_ALLOW_INSECURE_HTTP
    ) {}
}

final readonly class ProviderMetadata
{
    /** @param list<string> $tokenEndpointAuthMethods @param list<string>|null $codeChallengeMethods
     *  @param list<string> $idTokenSigningAlgorithms */
    public function __construct(
        public string $issuer,
        public string $authorizationEndpoint,
        public string $tokenEndpoint,
        public string $jwksUri,
        public ?string $userinfoEndpoint,
        public ?string $endSessionEndpoint,
        public array $tokenEndpointAuthMethods,      // ['client_secret_basic'] when omitted (Discovery §3)
        public ?array $codeChallengeMethods,         // null when not advertised
        public array $idTokenSigningAlgorithms,
        public bool $issParameterSupported,          // RFC 9207 §3, false when omitted
        public bool $backchannelLogoutSupported,
        public bool $backchannelLogoutSessionSupported,
    ) {}
}

enum FlowPurpose: string { case Login = 'login'; case ReAuth = 'reauth'; }

final readonly class AuthorizationOptions
{
    public function __construct(
        public FlowPurpose $purpose = FlowPurpose::Login,
        public string $returnTo = '',          // opaque here; validated by GLPI at the end
        public ?string $prompt = null,         // 'login' for re-authentication
        public ?int $maxAge = null,            // 0 for re-authentication
        public ?int $usersId = null,           // re-authentication: current GLPI user
        public ?string $expectedSubject = null,// re-authentication: linked sub
    ) {}
}

final readonly class AuthorizationFlow      // what FlowStore keeps; toArray()/fromArray()
{
    public function __construct(
        public int $providerId,
        #[\SensitiveParameter] public string $nonce,
        #[\SensitiveParameter] public string $codeVerifier,
        public FlowPurpose $purpose,
        public string $returnTo,
        public ?int $usersId,
        public ?string $expectedSubject,
        public ?int $maxAge,
        public int $createdAt,
        public int $expiresAt,                 // createdAt + 600
    ) {}
}

final readonly class VerifiedIdentity       // toArray()/fromArray() (kept in session for MFA)
{
    /** @param array<string,mixed> $claims ID token claims without "nonce" (removed by OidcClient
     *  after its check, ADR 014), then UserInfo claims not already present (a UserInfo "nonce" is
     *  dropped too)
     *  @param list<string> $amr */
    public function __construct(
        public int $providerId,
        public string $issuer,
        public string $subject,
        public array $claims,
        public bool $emailVerified,            // true only if the claim is boolean true
        public ?int $authTime,
        public ?string $sessionId,             // "sid"
        public ?string $acr,
        public array $amr,
        public int $expiresAt,
    ) {}
}

final readonly class AuthenticationResult
{
    public function __construct(
        public AuthorizationFlow $flow,
        public VerifiedIdentity $identity,
        #[\SensitiveParameter] public string $idToken,   // kept only for id_token_hint
    ) {}
}

final readonly class LogoutNotice
{
    public function __construct(
        public int $providerId,
        public string $issuer,
        public ?string $subject,
        public ?string $sessionId,
        public string $jti,
    ) {}
}
```

### 4.2 Ports (implemented outside `Oidc`)

```php
namespace GlpiPlugin\Oidcsso\Oidc\Port;

interface HttpClient
{
    /** 1xx/2xx/4xx/5xx responses are returned, not thrown; a 3xx is never returned. TLS always
     *  verified, connect 5 s, total 10 s, body > 1 MiB => TransportException too_large.
     *  Redirects: at most 3, same scheme; more, a scheme change, or a missing or invalid Location
     *  => TransportException http_redirect.
     *  @param array<string,string> $headers @throws TransportException */
    public function get(string $url, array $headers = []): HttpResponse;

    /** Same limits; no redirect followed: any 3xx => TransportException http_redirect.
     *  @param array<string,string> $form @param array<string,string> $headers @throws TransportException */
    public function postForm(string $url, array $form, array $headers = []): HttpResponse;
}

final readonly class HttpResponse
{
    /** @param array<string,list<string>> $headers lower-case names */
    public function __construct(public int $status, public array $headers, public string $body) {}
}

interface FlowStore
{
    public function save(string $stateHash, AuthorizationFlow $flow): void;
    /** Returns and deletes the flow; null only when unknown or unreadable. An expired flow is
     *  returned (and deleted): OidcClient checks expiresAt with its clock and raises
     *  state_expired (ADR 014, 18). Deletion happens before any check. save() may prune
     *  expired entries. */
    public function take(string $stateHash): ?AuthorizationFlow;
}

interface ReplayStore
{
    /** @return bool false when (providerId, jti) was already recorded and is not expired */
    public function remember(int $providerId, string $jti, int $expiresAt): bool;
}

interface ProviderResolver
{
    /** @throws UnknownProviderException unknown or inactive */
    public function get(int $providerId): ProviderConfig;
}
```

Cache and clock are PSR interfaces shipped by GLPI: `Psr\SimpleCache\CacheInterface`
(psr/simple-cache 3.0.0) and `Psr\Clock\ClockInterface` (psr/clock 1.0.0). Logging uses an
optional `Psr\Log\LoggerInterface`.

### 4.3 JOSE

```php
namespace GlpiPlugin\Oidcsso\Oidc\Jose;

interface JwtVerifier
{
    /** Algorithms this implementation can verify (asymmetric only); [] when the library is
     *  absent or out of range. There is no SUPPORTED constant: the set depends on the library.
     *  @return list<string> e.g. RS256 RS384 RS512 ES256 ES384 [PS256] */
    public function supportedAlgorithms(): array;

    /**
     * Checks the header (alg in $allowedAlgorithms and in supportedAlgorithms(), never "none" nor
     * HS*; typ when $expectedTyp is given; jku, x5u, jwk, x5c ignored), selects the key by "kid" in
     * $jwks (single compatible key if no kid), verifies the signature, then exp (required), nbf and
     * iat with $clockSkew, all against $now.
     * @param array{keys: list<array<string,mixed>>} $jwks
     * @param list<string> $allowedAlgorithms
     * @param int $now Unix time read by the caller from its ClockInterface; required (ADR 014)
     * @return array<string,mixed> payload
     * @throws UnknownKeyIdException   no usable key matches (caller may refresh JWKS once)
     * @throws InvalidTokenException   any other token failure
     * @throws ConfigurationException  jose_unavailable
     */
    public function verify(#[\SensitiveParameter] string $jwt, array $jwks, array $allowedAlgorithms,
                           int $clockSkew, int $now, ?string $expectedTyp = null): array;
}
```

Implementation `final class FirebaseJwtVerifier implements JwtVerifier`, constructor
`__construct(?LoggerInterface $logger = null)` (logs ignored keys and library errors, never the
token), on `firebase/php-jwt` shipped by GLPI (ADR 001). The constructor never throws and does no
I/O: the library check (`class_exists`, `Composer\InstalledVersions` against `^6.10 || ^7.0`)
runs lazily in `supportedAlgorithms()` and `verify()`. `Services` passes its logger. It sets
`JWT::$leeway = $clockSkew` and `JWT::$timestamp = $now` for the call only and restores them in
`finally`. Keys are parsed one by one (`kty` RSA or EC, `use` absent or `sig`, `alg` absent or
equal to the header `alg`); an unusable key (bad parameters, below the library minimum size) is
ignored and logged, so a token signed with it fails with `kid`. Library errors map to reasons:
malformed compact form, base64 or JSON -> `malformed`; signature -> `signature`; expired ->
`exp`; "before valid" -> `nbf` or `iat` (checked by the verifier itself to tell them apart).

### 4.4 Facade used by controllers and Identity

```php
namespace GlpiPlugin\Oidcsso\Oidc;

final class OidcClient
{
    public function __construct(
        HttpClient $http, CacheInterface $cache, ClockInterface $clock,
        FlowStore $flows, ReplayStore $replay, JwtVerifier $jwt, ?LoggerInterface $logger = null,
    ) {}

    /** Discovery with cache (1 h). issuer === configured issuer, required endpoints, https.
     *  @throws ConfigurationException|TransportException */
    public function discover(ProviderConfig $provider, bool $refresh = false): ProviderMetadata;

    /** Creates state (32 bytes), nonce (32 bytes), verifier (64 bytes, base64url), saves the flow
     *  under sha256(state), returns the authorization URL (response_type=code, response_mode
     *  absent i.e. query, S256). Refuses an OP that advertises code_challenge_methods without S256.
     *  @throws ConfigurationException|TransportException
     *  @throws \InvalidArgumentException programming error: prompt not in OIDC values, maxAge < 0 */
    public function startAuthorization(ProviderConfig $provider, AuthorizationOptions $options): string;

    /** Order: state -> flow taken; provider resolved; RFC 9207 iss; OP error; code; token
     *  request; ID token; UserInfo; re-authentication checks.
     *  @param array<string,mixed> $query
     *  @throws InvalidStateException|UnknownProviderException|IssuerMismatchException
     *  @throws ProviderErrorException|AuthorizationResponseException
     *  @throws TokenEndpointException|InvalidTokenException
     *  @throws UserinfoException|TransportException|ConfigurationException */
    public function completeAuthorization(array $query, ProviderResolver $providers): AuthenticationResult;

    /** null when the OP has no end_session_endpoint. Parameters: id_token_hint, client_id,
     *  post_logout_redirect_uri (RP-Initiated Logout 1.0 §2).
     *  @throws ConfigurationException|TransportException discovery failure (ADR 015) */
    public function buildEndSessionUrl(ProviderConfig $provider, #[\SensitiveParameter] string $idTokenHint): ?string;

    /** Back-Channel Logout 1.0 §2.6; jti recorded through ReplayStore.
     *  @throws InvalidLogoutTokenException|TransportException|ConfigurationException */
    public function validateLogoutToken(ProviderConfig $provider, #[\SensitiveParameter] string $logoutToken): LogoutNotice;
}
```

Validation rules are listed in [ADR 012](decisions/012-token-validation-policy.md); each one
has a negative test.

### 4.5 Exceptions (`GlpiPlugin\Oidcsso\Oidc\Exception`)

`OidcException` (abstract, extends `RuntimeException`) is the base; `reason(): string` is a stable
code, safe to log and to show as reference. Messages never contain secrets, codes, tokens,
states, nonces, verifiers nor response bodies. **The list below is closed** (ADR 014): each code
is a class constant, a new code is an architect change. `OidcException::UNSPECIFIED`
(`unspecified`) belongs to the list as the fallback for a reason that fails the pattern: it is a
programming-error marker, never raised on purpose; a test asserts that every constant of every
subclass matches the pattern. HTTP status on the plugin error page:
400 for all, except `TransportException` and `ConfigurationException` (502 and 500).

| Class | Reason | Raised when |
|---|---|---|
| `ConfigurationException` | `issuer_mismatch_discovery` | metadata `issuer` !== configured issuer (Discovery §4.3) |
| | `insecure_url` | issuer or an endpoint not `https` (unless `allowInsecureHttp`) |
| | `discovery_http_error` | discovery response status is not 200 |
| | `discovery_invalid_json` | discovery body is not a JSON object |
| | `discovery_invalid_metadata` | `issuer`, `authorization_endpoint`, `token_endpoint` or `jwks_uri` missing, not a string or not an absolute URL; an optional member used by the plugin has a wrong type |
| | `jwks_http_error` | JWKS response status is not 200 |
| | `jwks_invalid` | JWKS body is not a JSON object with a `keys` list |
| | `pkce_s256_unsupported` | `code_challenge_methods_supported` present without `S256` |
| | `no_client_auth_method` | neither `client_secret_basic` nor `client_secret_post` advertised |
| | `alg_unsupported` | `allowedAlgorithms` ∩ `supportedAlgorithms()` is empty (checked in `startAuthorization()` and `validateLogoutToken()`) |
| | `jose_unavailable` | `firebase/php-jwt` absent or outside `^6.10 \|\| ^7.0` (`Composer\InstalledVersions`) |
| `TransportException` | `timeout` | connect (5 s) or total (10 s) timeout |
| | `tls` | certificate or host name verification failed, when the adapter can tell |
| | `connect_failed` | any other failure before a response: DNS, refused, private network blocked on 12, unclassified transport error |
| | `too_large` | body above 1 MiB |
| | `http_redirect` | see §4.2: a 3xx is never returned to the caller |
| `UnknownProviderException` | `unknown_provider` | unknown or inactive provider |
| `InvalidStateException` | `state_missing` | `state` absent, empty or not a string |
| | `state_unknown` | no flow under sha256(state), including unreadable stored data |
| | `state_expired` | flow found but `expiresAt` passed |
| `IssuerMismatchException` | `iss_mismatch` | `iss` present and !== provider issuer, or not a string |
| | `iss_missing` | `iss` absent while advertised (RFC 9207 §2.4) |
| `ProviderErrorException` | `op_error` | `error` present; `$error` keeps it if it matches `[A-Za-z0-9_.-]{1,64}`, else `unrecognized`; `error_description` and `error_uri` never read |
| `AuthorizationResponseException` (new) | `code_missing` | no error and `code` absent, empty or not a string |
| `TokenEndpointException` | `token_http_<status>` | status other than 200 (`token_http_invalid` outside 100..599); the OAuth `error` of the body may be logged after the same sanitising |
| | `token_invalid_json` | body not a JSON object |
| | `token_type_invalid` | `token_type` absent or not `Bearer` (case-insensitive, RFC 6749 §5.1) |
| | `no_access_token` | `access_token` absent or not a non-empty string (RFC 6749 §5.1; ADR 015) |
| | `no_id_token` | `id_token` absent or not a string |
| `InvalidTokenException` | `malformed` | not three base64url parts, header / payload not a JSON object, too long, `crit` present, `kid` not a non-empty string |
| | `alg` | header `alg` absent, `none`, `HS*`, not allowed or not supported |
| | `kid` | (`UnknownKeyIdException`) no usable key, or several, after one JWKS refresh |
| | `signature` | signature invalid |
| | `typ` | `typ` present and not accepted: ID token `JWT`; logout token `logout+jwt` or `JWT` (ADR 015) |
| | `exp`, `nbf`, `iat` | missing (`exp`, `iat`) or out of the time window with skew; `iat` before flow start |
| | `iss`, `aud`, `azp`, `nonce` | claim checks of ADR 012 |
| | `sub` | absent, not a non-empty string, longer than 255 |
| | `auth_time` | required (`max_age` sent) and absent, not an int, or too old |
| | `subject_changed` | re-authentication `sub` !== `expectedSubject` |
| `UserinfoException` | `userinfo_http_error` | status other than 200 |
| | `userinfo_invalid` | body not a JSON object (`application/jwt` included, out of scope v1), or `sub` missing |
| | `userinfo_sub_mismatch` | `sub` !== ID token `sub` (Core §5.3.2) |
| `InvalidLogoutTokenException` | `events` | `events` missing, not an object, or without the back-channel member |
| | `nonce_present` | `nonce` present |
| | `no_sub_or_sid` | neither `sub` nor `sid` (Back-Channel §2.4) |
| | `jti_missing` | `jti` absent or not a non-empty string (REQUIRED, §2.4) |
| | `replay` | `ReplayStore::remember()` returned false |
| | token reasons | `malformed`, `alg`, `kid`, `signature`, `typ`, `exp`, `iat`, `nbf`, `iss`, `aud`, through `fromTokenFailure()` |

### 4.6 Serialised value objects

`AuthorizationFlow::fromArray()`, `VerifiedIdentity::fromArray()` and `Identity\PendingLogin::fromArray()`
throw `\UnexpectedValueException` on malformed data (message names the key, never the value).
That exception never reaches a controller:

- `Storage\SessionFlowStore::take()` removes the entry first, catches it, logs a warning and
  returns `null`; `OidcClient` then raises `state_unknown`.
- `Identity\LoginService` removes the pending login, catches it and logs: `hasPendingLogin()`
  returns false, `completeMfa()` throws `MfaFailedException` `no_pending_login`.

`Oidc\Internal\ArrayReader` is internal to the plugin; `Identity` may use it.

## 5. Contracts: `GlpiPlugin\Oidcsso\Identity` (owner: glpi-identity-dev)

Identity uses the GLPI globals (`$DB` through `$DB->request()` and `CommonDBTM`, `$CFG_GLPI`)
like core code; collaborators are injected (§5.3). Clarifications of ADR 014 apply.

### 5.1 Value objects and enums

```php
namespace GlpiPlugin\Oidcsso\Identity;

enum MfaPolicy: string { case GlpiTotp = 'glpi_totp'; case TrustProvider = 'trust_provider'; }
enum LinkMethod: string {
    case Existing = 'existing'; case Provisioned = 'provisioned'; case Email = 'email';
    case Username = 'username'; case LegacyUsername = 'legacy_username';
}

final readonly class ProviderPolicy          // built by Provider::toPolicy()
{
    /** @param array<string,string> $attributeMap GLPI field => claim (map_* columns)
     *  @param list<string> $ruleClaims */
    public function __construct(
        public int $providerId, public string $providerName,
        public array $attributeMap, public array $ruleClaims,
        public bool $provisionUsers, public bool $linkByEmail, public bool $linkByUsername,
        public bool $legacyUsernameLink, public bool $linkPrivileged,
        public bool $syncAttributes, public bool $syncProfiles, public bool $syncGroups,
        public MfaPolicy $mfaPolicy, public bool $rpLogout, public bool $reauthEnabled,
        public bool $backchannelLogout,      // NEW: backchannel_logout_enabled (ADR 009, 014)
    ) {}
}

final readonly class ResolvedAccount
{
    public function __construct(public \User $user, public LinkMethod $method, public bool $created) {}
}

enum LoginStep { case Done; case MfaRequired; }
final readonly class LoginOutcome
{
    /** $returnTo: final post-login target (from AuthorizationFlow::$returnTo), untrusted, only
     *  ever given to Compat::redirectAfterLogin(). With MfaRequired the controller ignores it and
     *  redirects to /mfa; completeMfa() returns Done with the same value. */
    public function __construct(public LoginStep $step, public string $returnTo) {}
}

/** NEW. Content of $_SESSION['plugin_oidcsso_pending'], written before Session::init(). */
final readonly class PendingLogin
{
    public const LIFETIME = 300;             // seconds
    public const MAX_ATTEMPTS = 5;           // wrong codes before the pending login is dropped

    public function __construct(
        public int $usersId,
        public VerifiedIdentity $identity,
        #[\SensitiveParameter] public string $idToken,   // for id_token_hint after the session opens
        public string $returnTo,
        public LinkMethod $linkMethod,       // for the GLPI event once the session is open
        public bool $created,
        public int $failedAttempts,
        public int $createdAt,
        public int $expiresAt,               // createdAt + LIFETIME
    ) {}

    /** keys: users_id, identity (VerifiedIdentity::toArray()), id_token, return_to, link_method,
     *  created, failed_attempts, created_at, expires_at */
    public function toArray(): array;
    /** Strict inverse (same rules as AuthorizationFlow::fromArray()).
     *  @throws \UnexpectedValueException */
    public static function fromArray(array $data): self;
    public function withFailedAttempt(): self;
    /** idToken redacted. */
    public function __debugInfo(): array;
}
```

### 5.2 Ports (implemented by glpi-plugin-core)

```php
namespace GlpiPlugin\Oidcsso\Identity\Port;

interface PolicyResolver                     // Storage\ProviderPolicyRepository
{
    /** @throws \GlpiPlugin\Oidcsso\Oidc\Exception\UnknownProviderException unknown or inactive */
    public function get(int $providerId): \GlpiPlugin\Oidcsso\Identity\ProviderPolicy;
}

interface SecondFactor                       // Compat\CoreSecondFactor, wraps Glpi\Security\TOTPManager
{
    public function isEnabled(int $usersId): bool;                     // is2FAEnabled()
    /** @return int 0 optional, 1 mandatory in grace period, 2 mandatory (TOTPManager::ENFORCEMENT_*) */
    public function enforcement(int $usersId): int;                    // get2FAEnforcement()
    /** Consumes one attempt; false when the core limit is reached. Always true when the core
     *  has no limiter (11.0.0 to 11.0.8): PendingLogin::MAX_ATTEMPTS still applies. */
    public function consumeAttempt(int $usersId): bool;               // checkMFARateLimit()
    public function verifyTotp(#[\SensitiveParameter] string $code, int $usersId): bool;
    public function verifyBackupCode(#[\SensitiveParameter] string $code, int $usersId): bool; // consumes the code
    public function clearFailures(int $usersId): void;                // clearMFAFailures(), no-op when absent
}
```

### 5.3 Services and their constructors

```php
namespace GlpiPlugin\Oidcsso\Identity;

use GlpiPlugin\Oidcsso\Compat\GlpiCompat;
use GlpiPlugin\Oidcsso\Oidc\OidcClient;
use GlpiPlugin\Oidcsso\Oidc\Port\ProviderResolver;
use Psr\Clock\ClockInterface;
use Psr\Log\LoggerInterface;

final class AccountResolver
{
    public function __construct(ClockInterface $clock, ?LoggerInterface $logger = null) {}
    /** Link lookup, optional first link, provisioning, attribute sync, authorization rules.
     *  Rules get the e-mail only from the standard "email" claim with email_verified === true
     *  (ADR 015, U1); the stored contact e-mail is refused only when email_verified === false.
     *  Concurrent first logins: the unique index on identities decides; the loser re-reads.
     *  @throws Exception\AccountRefusedException */
    public function resolve(VerifiedIdentity $identity, ProviderPolicy $policy): ResolvedAccount;
}

final class SessionRegistry                  // table glpi_plugin_oidcsso_sessions
{
    public function __construct(ClockInterface $clock) {}
    public function register(int $usersId, VerifiedIdentity $identity, ?string $coreSessionUid): string; // returns session_ref
    public function close(string $sessionRef): void;
    /** New sid after a re-authentication; no-op when $sessionId is null (ADR 015). */
    public function updateSessionId(string $sessionRef, ?string $sessionId): void;
    /** @return list<array{session_ref_hash:string, core_session_uid:?string}> */
    public function revokeMatching(LogoutNotice $notice): array;
    /** true when unknown, closed, revoked or malformed (closed by default). */
    public function isRevoked(string $sessionRef): bool;
    public function purge(): void;            // closed or revoked > 1 day, created > 30 days
}

final class LoginService
{
    public function __construct(
        AccountResolver $accounts, SessionRegistry $sessions, Port\SecondFactor $secondFactor,
        Port\PolicyResolver $policies, GlpiCompat $compat, ClockInterface $clock,
        ?LoggerInterface $logger = null,
    ) {}
    /** Resolves the account, applies the MFA policy, opens the session (Compat::initSession)
     *  or stores a PendingLogin for MfaController.
     *  @throws Exception\AccountRefusedException */
    public function login(AuthenticationResult $result, ProviderPolicy $policy): LoginOutcome;
    /** Re-reads the user (deleted, inactive, validity) before opening the session.
     *  @throws Exception\AccountRefusedException|Exception\MfaFailedException */
    public function completeMfa(?string $totpCode, ?string $backupCode): LoginOutcome;
    public function hasPendingLogin(): bool;
    public function cancelPendingLogin(): void;
}

final class LogoutService
{
    public function __construct(
        SessionRegistry $sessions, OidcClient $oidc, ProviderResolver $providers,
        Port\PolicyResolver $policies, GlpiCompat $compat, ?LoggerInterface $logger = null,
    ) {}
    /** plugin_init on /front/logout.php. Never throws. */
    public function prepareCoreLogout(): void;
    /** plugin_init on every stateful request with an OIDC session. Never throws. */
    public function enforceRevocation(): void;
    /** Precondition: the controller checked ProviderPolicy::$backchannelLogout before
     *  validating the token (§9). @return int number of sessions revoked */
    public function handleBackchannel(LogoutNotice $notice): int;
}

final class ReAuthService                    // used only through Compat on GLPI 12
{
    public function __construct(
        OidcClient $oidc, ProviderResolver $providers, Port\PolicyResolver $policies,
        ClockInterface $clock, ?LoggerInterface $logger = null,
    ) {}
    public function isAvailable(int $usersId): bool;
    /** @throws \GlpiPlugin\Oidcsso\Oidc\Exception\OidcException
     *  @throws \LogicException when isAvailable() is false (controller checks it first) */
    public function start(int $usersId): string;      // authorization URL
    public function complete(AuthenticationResult $result): bool;
}

final class OidcRuleCriteria                 // renamed from RuleCriteria (ADR 014); static only
{
    // same constants and static methods as the lot 1 RuleCriteria
}
```

Wiring: core class `GlpiPlugin\Oidcsso\Services` (§7) builds these objects once per request.
GLPI autowires only `src/Controller/` of a plugin (11.0.13
`src/Glpi/DependencyInjection/PluginContainer.php:182-185`, 12.0.2 `:191-194`), and hooks run
outside the container.

### 5.4 Exceptions (`GlpiPlugin\Oidcsso\Identity\Exception`)

Moved from `Identity\` (ADR 014). Both extend `\RuntimeException`, are `final`, carry `reason()`,
and reject an unknown reason with `\InvalidArgumentException`. Closed lists:

- `AccountRefusedException` (HTTP 403): `not_linked`, `ambiguous_match`,
  `privileged_link_refused`, `already_linked`, `username_taken`, `invalid_claim`, `deleted`,
  `inactive`, `out_of_validity`, `denied_by_rule`, `no_profile`, `mfa_setup_required`,
  `provisioning_disabled`, **`session_failed`** (new).
- `MfaFailedException`: `invalid_code`, `rate_limited` (pending login kept, prompt shown again,
  HTTP 200), **`no_pending_login`** (new: absent, expired, unreadable, or dropped after
  `MAX_ATTEMPTS`; nothing kept; error page with retry link, HTTP 400).

### 5.5 Opening the session (`LoginService`)

After `Compat::initSession($auth)` the session is open only when `$auth->auth_succeded === true`,
`(int) Session::getLoginUserID() === $usersId` and `Session::getCurrentInterface() !== false`.
Otherwise:

1. reason `no_profile` when `$_SESSION['glpiID']` is the expected user and there is no interface;
   `session_failed` in every other case (user not reloadable, deactivated meanwhile, on 12
   `SessionTracker::recordNewSession()` false: no client IP or read-only replica);
2. log `implode('; ', $auth->getErrors())` (`getErr()` does not exist in 12);
3. `Session::destroy()`, because after "no interface" the core leaves `glpiID` in the session
   (11.0.13 `src/Session.php:229-231`, 12.0.2 `src/Session.php:256-259`);
4. throw `AccountRefusedException`.

Session content written after `Session::init()` (which wipes the session):
`$_SESSION['plugin_oidcsso'] = ['provider_id', 'session_ref', 'issuer', 'sub', 'sid',
'id_token', 'auth_time', 'logged_in_at']`. `Session::startImpersonating()` and
`stopImpersonating()` call `Session::init()` and drop it: accepted limitation in version 1
(ADR 015, U2; no RP logout, back-channel logout or OIDC re-authentication for that browser). Pending login before init:
`$_SESSION['plugin_oidcsso_pending'] = PendingLogin::toArray()`. Flows:
`$_SESSION['plugin_oidcsso_flows']` (at most 5).

`completeMfa()`: pending login read (§4.6), expiry checked with the clock, then
`SecondFactor::consumeAttempt()` (false => `rate_limited`), code checked; on a wrong code the
pending login is replaced by `withFailedAttempt()` and dropped at `MAX_ATTEMPTS`
(`no_pending_login` on the next call); on success `clearFailures()`, pending removed, user
re-read, then the session is opened as above.

Privileged account (ADR 004): any assigned profile with UPDATE on `config`, `profile`, `user`
or `rule_ldap`.

## 6. Contracts: `GlpiPlugin\Oidcsso\Compat` (owner: glpi-plugin-core)

```php
namespace GlpiPlugin\Oidcsso\Compat;

interface GlpiCompat
{
    public function httpClient(): \GlpiPlugin\Oidcsso\Oidc\Port\HttpClient;
    /** Auth with user, auth_succeded=true, extauth=1, user_present=true; on 12 setAuthType(Auth::EXTERNAL). */
    public function createExternalAuth(\User $user): \Auth;
    public function initSession(\Auth $auth): void;           // Session::init($auth)
    /** Auth::redirectIfAuthenticated($returnTo): throws Glpi\Exception\RedirectException.
     *  An empty $returnTo makes the core read $_POST['redirect'] then $_GET['redirect']
     *  (11.0.13 src/Auth.php:1638-1644, 12.0.2 :1653-1659): see the rule below. */
    public function redirectAfterLogin(string $returnTo): never;
    public function clearRememberMeCookie(): void;
    public function coreLoginSessionUid(): ?string;           // 12: Session::getLoginSessionUID(); 11: null
    public function revokeCoreSession(string $uid): void;     // 12: SessionTracker::revokeSession(uid, REVOKE_REASON_USER); 11: no-op
    /** In-memory, current request only: makes core front/logout.php redirect to $url. */
    public function overrideCoreLogoutRedirect(string $url): void;
    public function csrfToken(): string;                      // 11: Session::getNewCSRFToken(); 12: ''
    public function isReplica(): bool;                        // isSlave() / isReplica()
    public function supportsReAuth(): bool;
    public function registerReAuthStrategy(\GlpiPlugin\Oidcsso\Identity\ReAuthService $service): void;
    public function isOidcReAuthSelected(): bool;
    /** ReAuthManager::authenticate() then core "pages/redirect_post.html.twig" replay. */
    public function completeReAuth(): \Symfony\Component\HttpFoundation\Response;
    public function reAuthFailedUrl(): string;                // root_doc . '/ReAuth/Prompt?failed=1'
    /** 12: $itemtype::checkReAuthenticationOrRedirect() (throws RedirectException); 11: no-op.
     *  Called by the provider scripts and the discovery test before any right check (ADR 015). */
    public function checkReAuthentication(string $itemtype): void;
}

final class CompatFactory { public static function get(): GlpiCompat; }  // Glpi11Compat | Glpi12Compat
```

`checkMfaRateLimit()` and `clearMfaFailures()` are removed from `GlpiCompat`: the second factor
goes through `Compat\CoreSecondFactor implements Identity\Port\SecondFactor` (§5.2; `TOTPManager`
is `final`, 11.0.13 and 12.0.2 `src/Glpi/Security/TOTPManager.php:62`). Rate limit by
`method_exists(TOTPManager::class, 'checkMFARateLimit')`; the core method throws
`AuthenticationFailedException` when the limit is reached, the adapter returns `false`.

HTTP adapters: GLPI 11 `Toolbox::getGuzzleClient()` (proxy, `proxy_excluded` when `Auth::class`
is in `proxy_exclusions`); GLPI 12 `new Glpi\Toolbox\HttpClient(context: Auth::class)` (proxy and
private networks follow the core settings for authentication endpoints). ADR 002.
Both adapters share `Compat\HttpLimits` (connect 5 s, **10 s for the whole exchange including
redirects**, 1 MiB per body, 3 redirects).

- 12 (`Compat\CoreHttpClient`): `Glpi\Toolbox\HttpClient::request()` throws on 3xx, 4xx and
  5xx; the adapter takes the response from the exception. It sends with `max_redirects` 0 and
  follows redirects itself (GET only, at most 3, same scheme), removes `Authorization`,
  `Proxy-Authorization` and `Cookie` when the origin changes, sets per hop `timeout` and
  `max_duration` to the time left, `Accept-Encoding: identity`, and aborts in `on_progress`
  above 1 MiB. Symfony transport errors map to `timeout`, `tls` or `connect_failed`; the
  exception is not chained (it may hold credentials).
- 11 (`Compat\GuzzleHttpClient`): `Toolbox::getGuzzleClient()` with `http_errors => false`,
  `allow_redirects` (`max` 3, `protocols` the original scheme, no referer; `false` for POST),
  and a middleware run per hop: Guzzle timeouts and sinks are per request, so it sets
  `timeout` / `connect_timeout` to the time left before the 10 s deadline and a sink bounded
  to 1 MiB for each hop.

Lots 2 to 5: `Glpi12Compat::registerReAuthStrategy()` and `isOidcReAuthSelected()` throw
`\LogicException` (not implemented); `Bootstrap::onInit()` must not call them before lot 6,
when `Compat\OidcReAuthStrategy` lands. On 11 they are no-op / `false`.

Rule for `redirectAfterLogin()` (lot 6 controllers): pass the flow or pending-login `returnTo`
only. The core fallback to the request `redirect` parameter must find nothing: the bounce page
forwards only `code`, `state`, `iss`, `error`, `error_description` (ADR 010), `/callback/continue`
and `/mfa` never read nor forward `redirect`, and the MFA forms have no `redirect` field. An
empty `returnTo` then gives the core default page. A controller test covers
`/callback/continue?...&redirect=https://evil.example` (ignored).

`Compat\OidcReAuthStrategy` (loaded only when the core interface exists) implements
`Glpi\Security\ReAuth\ReAuthStrategyInterface`: `verify()` returns `false` (out of band, like the
core CAS strategy), `getVerifyUrl()` = `root_doc/plugins/oidcsso/reauth/start`, method `GET`,
`isAvailable()` delegates to `ReAuthService`, priority 60, prompt template
`@oidcsso/reauth_prompt.html.twig`.

## 7. Storage implementations (owner: glpi-plugin-core)

| Class | Implements | Backend |
|---|---|---|
| `Storage\SessionFlowStore` | `FlowStore` | `$_SESSION['plugin_oidcsso_flows']`, max 5, expired then oldest dropped by `save()`; `take()` unsets the entry, then catches `\UnexpectedValueException` from `fromArray()`, logs and returns `null` (§4.6); it does not filter on expiry |
| `Storage\DbReplayStore` | `ReplayStore` | table `logout_tokens`, insert relies on unique key |
| `Storage\ProviderRepository` | `ProviderResolver` | providers table, `Provider::toConfig()`, secret decrypted with `GLPIKey` |
| `Storage\ProviderPolicyRepository` | `Identity\Port\PolicyResolver` | same table, `Provider::toPolicy()` (fills `backchannelLogout`); two classes because both ports declare `get(int)` with different return types |
| `Compat\CoreSecondFactor` | `Identity\Port\SecondFactor` | `Glpi\Security\TOTPManager` |
| `Storage\FileLogger` | `Psr\Log\LoggerInterface` (psr/log 3.0.2 in both tags) | `Toolbox::logInFile('oidcsso', ...)`, spec §8 |
| cache | `CacheInterface` | global `$GLPI_CACHE` |
| clock | `ClockInterface` | small system clock class |

`GlpiPlugin\Oidcsso\Services` (core, `src/Services.php`): static, lazily built, one instance of
each service per request (`oidc()`, `loginService()`, `logoutService()`, `reAuthService()`,
`providers()`, `compat()`), with a `reset()` for tests. Controllers, `Bootstrap` and
`Compat\OidcReAuthStrategy` use it; `Oidc` and `Identity` never do.

## 8. Database schema

Charset, collation and key signedness from `DBConnection`; all changes through `Migration`;
every step idempotent (field and table existence checks), because the source version is `dev`.

### `glpi_plugin_oidcsso_providers` (existing, extended)

| Column | Type | Note |
|---|---|---|
| `id`, `name`, `issuer`, `client_id`, `client_secret`, `scope`, `map_*`, `logout_enabled`, `sync_on_login`, `sync_profiles`, `sync_groups`, `rule_claims`, `is_active`, `date_creation`, `date_mod` | kept | `client_secret` encrypted, declared in `secured_fields`; unique (`issuer`, `client_id`) kept |
| `signing_algs` | varchar(255) default `'RS256'` | space separated |
| `clock_skew` | smallint default 60 | 0..300 |
| `provision_users` | tinyint default 1 (ADR 005) | migrated rows: 1 |
| `link_by_email`, `link_privileged` | tinyint default 0 | |
| `link_by_username` | tinyint default 1 (ADR 004 addendum, 2026-11-30) | migrated rows: 0 (column added with default 0, then default set to 1) |
| `legacy_username_link` | tinyint default 0 | migrated rows: 1 |
| `mfa_policy` | varchar(32) default `'glpi_totp'` | |
| `is_auto_redirect` | tinyint default 0 | at most one active row with 1 (checked in `prepareInputFor*`) |
| `backchannel_logout_enabled` | tinyint default 0 | |
| `reauth_enabled` | tinyint default 1 | |
| `verify_signature` | dropped | signatures always verified |
| legacy columns `map_roles`, `role_rules`, `map_groups`, `group_rules`, `map_entities`, `entity_rules`, `rights_mode`, `sync_entity` | dropped if present | unused since the move to rules |

### `glpi_plugin_oidcsso_identities` (new)

| Column | Type | Note |
|---|---|---|
| `id` | int unsigned PK | |
| `identity_hash` | char(64) | hex sha256(`iss` . "\n" . `sub`), UNIQUE; avoids case-insensitive collations and index size |
| `issuer` | varchar(255) | display and audit |
| `sub` | varchar(255) | display and audit (Core §2: at most 255 ASCII characters) |
| `providers_id` | int unsigned | provider of the first link (informative) |
| `users_id` | int unsigned | KEY; UNIQUE (`users_id`, `issuer_hash`) |
| `issuer_hash` | char(64) | sha256(`iss`) |
| `link_method` | varchar(32) | `LinkMethod` value |
| `date_creation`, `last_login` | timestamp | |

### `glpi_plugin_oidcsso_sessions` (new)

`id`; `session_ref` char(64) UNIQUE (sha256 of the random reference kept in `$_SESSION`);
`providers_id`; `users_id`; `identity_hash` KEY; `sid_hash` char(64) nullable KEY;
`core_session_uid` varchar(64) nullable (GLPI 12); `date_creation`; `date_closed` nullable;
`date_revoked` nullable.

### `glpi_plugin_oidcsso_logout_tokens` (new)

`id`; `providers_id`; `jti_hash` char(64); UNIQUE (`providers_id`, `jti_hash`); `date_expiration` KEY.

Uninstall drops the four tables and keeps users. Authorization rules that use a plugin
criterion (`oidc_provider`, `oidc_claim_*`) are deactivated, not edited: deleting only their
plugin criteria could make a rule broader and grant its rights to other users.

## 9. Routes and firewall

Prefix `/plugins/oidcsso` (core also serves `/marketplace/oidcsso`, 11.0.13
`src/Glpi/Routing/PluginRoutesLoader.php:78`). Browser links use `$CFG_GLPI['root_doc']`; URLs
given to the OP use `$CFG_GLPI['url_base']`.

| Method | Path | Controller | Strategy | Stateless | CSRF |
|---|---|---|---|---|---|
| GET | `/login/{id}` | `LoginController::start` | `NO_CHECK` | no | GET |
| GET | `/front/callback.php` (redirect URI) | `CallbackController::bounce` | `NO_CHECK` | **yes** | GET |
| GET | `/callback/continue` | `CallbackController::continue` | `NO_CHECK` | no | GET |
| GET | `/mfa` | `MfaController::prompt` | `NO_CHECK` | no | GET |
| POST | `/mfa` | `MfaController::verify` | `NO_CHECK` | no | core check (11 token, 12 headers) |
| POST | `/mfa/cancel` | `MfaController::cancel` | `NO_CHECK` | no | core check |
| GET | `/logout/complete` | `LogoutController::signedOut` | `NO_CHECK` | no | GET |
| POST | `/backchannel-logout/{id}` | `BackchannelLogoutController` | `NO_CHECK` | **yes** | skipped (stateless) |
| GET | `/reauth/start` | `ReAuthController::start` | `AUTHENTICATED` | no | GET; 404 on GLPI 11 |
| POST | `/provider/{id}/discovery-test` | `ProviderTestController` | `ADMIN_ACCESS` | no | core check |
| GET/POST | `/front/provider.php`, `/front/provider.form.php` | legacy scripts | fallback `AUTHENTICATED` + `Session::checkRight('config', ...)` | no | core check |

`{id}` has requirement `\d+`. Stateless patterns are registered in `plugin_oidcsso_boot()`:
`#^/front/callback\.php$#` and `#^/backchannel-logout/\d+$#`. Every route has an explicit
`#[SecurityStrategy]`. A plugin route can use the path `/front/callback.php` only once
`plugin/front/callback.php` is deleted, because the core legacy router runs first
(11.0.13 `src/Glpi/Kernel/ListenersPriority.php`, `LegacyRouterListener` 400 before
`PluginsRouterListener` 375).

Exception mapping in controllers: `OidcException` and `Identity\Exception\AccountRefusedException`
-> plugin error page with the reason code (status per §4.5 and §5.4); `MfaFailedException`
per §5.4; unexpected `Throwable` (including a stray `\UnexpectedValueException`) -> logged,
generic error page (500). Catch `UnknownKeyIdException` nowhere specifically: it is an
`InvalidTokenException`.

Back-channel controller, in this order: `ProviderResolver::get($id)` (unknown or inactive ->
400); `PolicyResolver::get($id)->backchannelLogout` false -> 400, without reading the body
further, fetching the JWKS or writing a `jti`; `logout_token` form parameter present and a
string; `OidcClient::validateLogoutToken()`; `LogoutService::handleBackchannel()`; 200. Every
failure: 400 with `{"error":"invalid_request"}` and `Cache-Control: no-store`
(Back-Channel Logout 1.0 §2.8); the reason is logged, not returned.

## 10. Hooks and bootstrap

`plugin_oidcsso_boot()`: stateless paths only.

`plugin_init_oidcsso()`: `csrf_compliant` (string key, ignored by 12); then only when
`Plugin::isPluginActive('oidcsso')`: `secured_fields` (`glpi_plugin_oidcsso_providers.client_secret`),
`use_rules` (`RuleRight`), `display_login`, `add_css_anonymous_page`,
`add_javascript_anonymous_page`, `menu_toadd` and `config_page` for users with `config` READ,
then `Bootstrap::onInit()`: `LogoutService::enforceRevocation()`, `prepareCoreLogout()` when the
path is `/front/logout.php`, `Compat::registerReAuthStrategy()`. `onInit()` catches every
`Throwable` (exceptions thrown during `PostBootEvent` are outside the HTTP kernel error handling:
12.0.2 `src/Glpi/Kernel/Kernel.php:193`, Symfony `HttpKernel\Kernel::handle()` boots before its
`try`), logs it and returns.

`hook.php`: install/upgrade/uninstall delegate to `Install\Schema`; rule hooks delegate to
`Identity\OidcRuleCriteria` (moved from `Rights`, renamed by ADR 014).

`Provider` (GLPI 12): `itemTypeRequiresReauthentication()` returns `true`, like core `Config`
(12.0.2 `src/Config.php:2082`). The method is ignored by GLPI 11.

## 11. Migration from the current plugin

1. Keep class `GlpiPlugin\Oidcsso\Provider` and table `glpi_plugin_oidcsso_providers`: rule
   criteria, logs and display preferences reference them.
2. Add the new columns; for rows existing before the upgrade set `legacy_username_link = 1`,
   `provision_users = 1` (current behaviour), `link_by_username = 0`, keep `logout_enabled`.
3. Drop `verify_signature` and the unused legacy columns once the new protocol code is active
   (same lot, see plan).
4. Create `identities`, `sessions`, `logout_tokens`.
5. Users created or matched by the former code have no link. At their next login, the
   transitional username link (ADR 004) links them on (`iss`, `sub`); from then on the
   username claim is no longer used to find them.
6. The redirect URI does not change (ADR 011). If the post-logout URI changes (ADR 009), the
   README and the provider screen tell administrators to register it.
7. Issuers saved by the former code had their trailing `/` removed. The discovery test reports
   an issuer mismatch so the administrator can restore the exact value.

## 12. Template contracts (owner: glpi-ui-dev; variables passed by core controllers)

All values are auto-escaped; none is HTML. `csrf_token` is `Compat::csrfToken()` and is
rendered as `_glpi_csrf_token` only when non-empty.

| Template | Variables |
|---|---|
| `@oidcsso/login_buttons.html.twig` (in `display_login`) | `providers`: list of `{name, url, auto}`; links only, no form, no submit button |
| `@oidcsso/callback_bounce.html.twig` (stateless page) | `continue_url` |
| `@oidcsso/error.html.twig` | `reason` (code), `retry_url` (nullable), `local_login_url` |
| `@oidcsso/mfa_prompt.html.twig` | `provider_name`, `verify_url`, `cancel_url`, `csrf_token`, `failed` (bool), `rate_limited` (bool) |
| `@oidcsso/signed_out.html.twig` | `login_url` |
| `@oidcsso/reauth_prompt.html.twig` (included by core `pages/reauth/prompt.html.twig`) | core context only; explanatory text, the core renders the button |
| `@oidcsso/provider.html.twig` | current variables plus `redirect_uri`, `post_logout_redirect_uri`, `backchannel_logout_uri`, `supported_algorithms`, `selected_algorithms`, `unlinked_users_count`, `discovery_test_url`, `csrf_token` |
| `@oidcsso/discovery_result.html.twig` (fragment returned by `ProviderTestController`, HTTP 200 for success and protocol failure) | `success` (bool), `reason` (?string, `OidcException::reason()`), `metadata` (?`Oidc\ProviderMetadata`), `usable_algorithms` (list of strings: configured ∩ `supportedAlgorithms()`) |

Static files: `public/js/auto-redirect.js` (follows the link marked `data-oidcsso-auto`),
`public/css/oidcsso.css` (replaces the inline `<style>` of the current hook).

## 13. Verified facts and assumptions

### Verified in the sources (tags 11.0.13 and 12.0.2 unless stated)

| Fact | Reference |
|---|---|
| `firebase/php-jwt` is only a transitive dependency (via `thenetworg/oauth2-azure`, constraint `~3.0..~7.0`): v6.11.1 in 11.0.0, v7.1.0 in 11.0.12/11.0.13, v7.2.1 in 12.0.2 | `composer.lock` of each tag |
| `guzzlehttp/guzzle` 7.15.6 is required directly by 11.0.13, only transitively by 12.0.2; `league/oauth2-client` 2.9.1 in both; `lcobucci/jwt` 5.5.0 / 5.6.0 (via `league/oauth2-server`); `psr/clock` 1.0.0 and `psr/simple-cache` 3.0.0 in both | `composer.json`, `composer.lock` |
| GLPI 12 has no `Toolbox::getGuzzleClient()`; `Glpi\Toolbox\HttpClient` wraps Symfony HttpClient, blocks private networks unless the context is in `GLPI_SERVERSIDE_URL_ALLOWED_PRIVATE_NETWORKS_CONTEXTS` (default includes `Auth::class`) | 12.0.2 `src/Glpi/Toolbox/HttpClient.php:64-73`, `src/Glpi/Application/SystemConfigurator.php:128-139`; 11.0.13 `src/Toolbox.php:1386` |
| `Session::init` stores `glpiauthtype` from the user `authtype` in 11, from `Auth::getAuthType()` in 12, and 12 records the session in `glpi_users_sessions` | 11.0.13 `src/Session.php:123,175`; 12.0.2 `src/Session.php:129,194,263` |
| `Auth::setAuthType()` exists only in 12; `Auth` properties are typed in 12 (`int $extauth`, `bool $user_present`) | 12.0.2 `src/Auth.php:1914`, `55-100` |
| `Auth::login()` triggers the core MFA redirect (`/MFA/Prompt`, `/MFA/Setup`); calling `Session::init()` directly skips it | 11.0.13 `src/Auth.php:1165-1170`; 12.0.2 `src/Auth.php:1166-1171` |
| `TOTPManager` public API identical in 11.0.13 and 12.0.2; `checkMFARateLimit()` absent in 11.0.0 and 11.0.5, present in 11.0.9 | `src/Glpi/Security/TOTPManager.php` |
| Remember-me: `Auth::setRememberMeCookie()` public in 11, private in 12; `Auth::getRememberMeCookieName()` absent up to 11.0.12 included (cookie `session_name() . '_rememberme'`), present in 11.0.13 and 12.0.2; Compat 11 clears the cookie with `Auth::setRememberMeCookie('')`, Compat 12 by name | 11.0.13 `src/Auth.php:1840,1854`; 12.0.2 `src/Auth.php:1855,1871`; 11.0.0 `src/Auth.php:1745`; 11.0.12: reported by glpi-plugin-core from the test container, not read by the architect |
| `Session::cleanOnLogout()` removes the remember-me cookie (and token, and the tracked session in 12) | 11.0.13 `src/Session.php:2384`; 12.0.2 `src/Session.php:2415` |
| 12: `SessionTracker::revokeSession()` deletes the record and the PHP session (files or redis); `checkValidSessionId()` rejects sessions without record | 12.0.2 `src/Glpi/Security/SessionTracker.php:243`, `src/Session.php:1157` |
| Re-authentication (12): plugins call `ReAuthManager::registerStrategy()`; highest priority wins; TOTP 100, password/LDAP/mail/CAS 50, fallback 0 (simple confirmation); CAS strategy is out of band with `verify()` returning false | 12.0.2 `src/Glpi/Security/ReAuth/*` |
| Core `front/logout.php`: if `ssovariables_id > 0` and `ssologout_url` non-empty, `Session::cleanOnLogout()` then redirect to that URL (same code in 11.0.0, 11.0.13, 12.0.2 apart from `URL::sanitizeURL`) | `front/logout.php:44-49` |
| The core logout link adds `noAUTO=1` when `glpiextauth` is set | 11.0.13 `templates/layout/parts/user_header.html.twig:112`; 12.0.2 `:116` |
| Plugin boot runs before session start, plugin init after it | `src/Glpi/Kernel/ListenersPriority.php` (BootPlugins 140, SessionStart 130, InitializePlugins 110 / 90) |
| Stateless plugin paths skip the firewall and CSRF checks | `src/Glpi/Kernel/Listener/ControllerListener/FirewallStrategyListener.php`, `CheckCsrfListener.php` |
| Plugin controllers are loaded from `src/Controller/`, routes prefixed with `/plugins/<key>/` and `/marketplace/<key>/`; default strategy for modern controllers is `CENTRAL_ACCESS`, for legacy scripts `AUTHENTICATED` | `src/Glpi/DependencyInjection/PluginContainer.php:182-185`, `src/Glpi/Routing/PluginRoutesLoader.php:53,78`, `src/Glpi/Http/Firewall.php:86-91` |
| 12 CSRF: no check for bodyless methods; requests without `Sec-Fetch-Site` and `Origin` pass | 12.0.2 `src/Glpi/Http/CsrfChecker.php` |
| `display_login` is rendered inside the login `<form>` | `templates/pages/login.html.twig:110-111` |
| `glpi_users` unique key is (`name`, `authtype`, `auths_id`): the same name can exist under several auth types | 12.0.2 `install/mysql/glpi-empty.sql` |
| `Session::init()` failures: user not reloadable, deactivated, no interface (session keeps `glpiID`), and on 12 `SessionTracker::recordNewSession()` false (no client IP; replica without existing record), which destroys the session | 11.0.13 `src/Session.php:123-242`; 12.0.2 `src/Session.php:256-276`, `src/Glpi/Security/SessionTracker.php:141-171` |
| `Auth::getErrors()` in both; `Auth::getErr()` only in 11 | 11.0.13 `src/Auth.php:732,745`; 12.0.2 `src/Auth.php:747` |
| `TOTPManager` is `final`; `ENFORCEMENT_OPTIONAL` 0, `_MANDATORY_GRACE_PERIOD` 1, `_MANDATORY` 2; `checkMFARateLimit()` throws `AuthenticationFailedException` | `src/Glpi/Security/TOTPManager.php:62,103-113`; 11.0.13 `:427` |
| Plugin container autowires only `src/Controller/` | 11.0.13 `src/Glpi/DependencyInjection/PluginContainer.php:182-185`; 12.0.2 `:191-194` |
| 12 `Glpi\Toolbox\HttpClient::request()` throws on 3xx, 4xx, 5xx | 12.0.2 `src/Glpi/Toolbox/HttpClient.php`, `request()` |
| `psr/log` 3.0.2 in both | `composer.lock` |
| `CommonGLPI::$rightname` untyped in 11, `string` in 12: a subclass cannot redeclare it for both; `Compat\ProviderBase` aliases a typed or untyped parent by reflection | 11.0.13 `src/CommonGLPI.php:111`; 12.0.2 `src/CommonGLPI.php:109` |
| Normative points | OIDC Core 1.0 §2, §3.1.2.1, §3.1.3.7, §5.3.2, §5.7; Discovery 1.0 §3, §4, §4.3; RFC 9207 §2.4, §3; RFC 9700 §2.1, §2.1.1, §4.4.2, §4.5.3; RP-Initiated Logout 1.0 §2, §3; Back-Channel Logout 1.0 §2.4 (`jti`, `exp` REQUIRED), §2.6, §2.8; RFC 6749 §4.1.2.1 (`error` charset), §4.2.2 and §5.1 (`token_type` case insensitive) |

### Assumptions (to be confirmed by tests)

- A meta-refresh navigation started by a page of the GLPI origin is same-site and carries a
  `SameSite=Strict` session cookie (relied on by the current plugin; to be covered by an e2e
  test on both versions).
- The PHP session file lock serialises concurrent callbacks of one browser; with a non-locking
  session handler, a replayed `state` is still stopped by the single-use code at the OP.
- `$GLPI_CACHE` is shared between PHP workers (file or redis cache).
- The in-memory override of `ssovariables_id` and `ssologout_url` for one request has no other
  effect in `front/logout.php` (checked by reading; to be covered by tests on each GLPI release).
- `firebase/php-jwt`: `JWT::$timestamp = null` means `time()`, and a non-null value is used for
  `exp`, `nbf` and `iat` (upstream behaviour, not read in the installed sources).
- Whether a TLS failure can be told apart from other transport errors depends on the adapter
  (curl error codes); when it cannot, `connect_failed` is used.
- Existing installations store providers in `glpi_plugin_oidcsso_providers` (CommonDBTM naming).
