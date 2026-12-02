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

namespace GlpiPlugin\Oidcsso\Tests\Integration\Templates;

use Glpi\Application\View\TemplateRenderer;
use GlpiPlugin\Oidcsso\Oidc\ProviderMetadata;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The templates of the plugin rendered by the Twig environment of GLPI with strict variables: a
 * variable that the contract of architecture §12 does not provide is an error, not an empty string.
 */
final class TemplateRenderTest extends TestCase
{
    private const HOSTILE = '"><script>alert(1)</script>&\'';

    /** @var array<mixed> */
    private array $session;

    protected function setUp(): void
    {
        $this->session = $_SESSION ?? [];
        $_SESSION['glpilanguage']       = 'en_GB';
        $_SESSION['glpi_currenttime']   = date('Y-m-d H:i:s');
        TemplateRenderer::getInstance()->getEnvironment()->enableStrictVariables();
    }

    protected function tearDown(): void
    {
        TemplateRenderer::getInstance()->getEnvironment()->disableStrictVariables();
        $_SESSION = $this->session;
    }

    /** @param array<string,mixed> $variables */
    private function render(string $template, array $variables = []): string
    {
        return TemplateRenderer::getInstance()->render('@oidcsso/' . $template, $variables);
    }

    private function assertEscaped(string $html): void
    {
        $this->assertStringNotContainsString('<script>alert(1)</script>', $html);
        $this->assertStringNotContainsString('"><script', $html);
    }

    private function metadata(array $replace = []): ProviderMetadata
    {
        $values = $replace + [
            'issuer' => 'https://op.example.org', 'authorizationEndpoint' => 'https://op.example.org/authorize', 'tokenEndpoint' => 'https://op.example.org/token',
            'jwksUri' => 'https://op.example.org/jwks', 'userinfoEndpoint' => null, 'endSessionEndpoint' => 'https://op.example.org/logout',
            'tokenEndpointAuthMethods' => ['client_secret_basic'], 'codeChallengeMethods' => null, 'idTokenSigningAlgorithms' => ['RS256'],
            'issParameterSupported' => true, 'backchannelLogoutSupported' => false, 'backchannelLogoutSessionSupported' => false,
        ];

        return new ProviderMetadata(...$values);
    }

    // --- login buttons -------------------------------------------------------------------------

    public function testTheLoginButtonsAreLinksOnlyAndEscapeTheProviderNames(): void
    {
        $html = $this->render('login_buttons.html.twig', ['providers' => [
            ['name' => 'Corporate', 'url' => '/plugins/oidcsso/front/login.php?id=1&redirect=%2Ffront%2Fticket.php', 'auto' => true],
            ['name' => self::HOSTILE, 'url' => '/plugins/oidcsso/front/login.php?id=2', 'auto' => false],
        ]]);

        $this->assertStringContainsString('Sign in with Corporate', $html);
        $this->assertStringContainsString('href="/plugins/oidcsso/front/login.php?id=1&amp;redirect=%2Ffront%2Fticket.php"', $html);
        $this->assertSame(1, substr_count($html, 'data-oidcsso-auto'), 'Only the provider marked auto is followed');
        $this->assertEscaped($html);
        $this->assertStringNotContainsString('<form', $html, 'The block lives inside the login form: no nested form');
        $this->assertStringNotContainsString('<button', $html);
        $this->assertStringNotContainsString('type="submit"', $html);
    }

    public function testNothingIsRenderedWithoutProviders(): void
    {
        $this->assertSame('', trim($this->render('login_buttons.html.twig', ['providers' => []])));
    }

    // --- pages ---------------------------------------------------------------------------------

    /** @return iterable<string,array{string}> */
    public static function reasons(): iterable
    {
        foreach (['not_linked', 'mfa_setup_required', 'no_pending_login', 'state_expired', 'ambiguous_match', 'unspecified'] as $reason) {
            yield $reason => [$reason];
        }
    }

    #[DataProvider('reasons')]
    public function testTheErrorPageShowsOnlyTheReasonCode(string $reason): void
    {
        $html = $this->render('error.html.twig', ['reason' => $reason, 'retry_url' => '/plugins/oidcsso/front/login.php?id=1', 'local_login_url' => '/index.php?noAUTO=1']);

        $this->assertStringContainsString('<code>' . $reason . '</code>', $html);
        $this->assertStringContainsString('href="/plugins/oidcsso/front/login.php?id=1"', $html);
        $this->assertStringContainsString('href="/index.php?noAUTO=1"', $html, 'The local fallback is always offered');
        $this->assertStringContainsString('Single sign-on failed.', $html);
    }

    public function testTheErrorPageHasAnExplanationForTheTwoActionableReasons(): void
    {
        $setup   = $this->render('error.html.twig', ['reason' => 'mfa_setup_required', 'retry_url' => null, 'local_login_url' => '/index.php']);
        $pending = $this->render('error.html.twig', ['reason' => 'no_pending_login', 'retry_url' => null, 'local_login_url' => '/index.php']);

        $this->assertStringContainsString('Two-factor authentication is mandatory', $setup);
        $this->assertStringContainsString('second factor has expired', $pending);
    }

    public function testTheErrorPageWithoutRetryUrlOffersNoRetry(): void
    {
        $html = $this->render('error.html.twig', ['reason' => 'not_linked', 'retry_url' => null, 'local_login_url' => '/index.php?noAUTO=1']);

        $this->assertStringNotContainsString('ti-refresh', $html, 'No retry button');
        $this->assertStringContainsString('href="/index.php?noAUTO=1"', $html);
    }

    public function testTheErrorPageEscapesWhateverItIsGiven(): void
    {
        $html = $this->render('error.html.twig', ['reason' => self::HOSTILE, 'retry_url' => '/x?a=1&b=2', 'local_login_url' => '/index.php?x="><script>']);

        $this->assertEscaped($html);
    }

    public function testTheSignedOutPageLinksToTheLoginPageAndNeverRedirects(): void
    {
        $html = $this->render('signed_out.html.twig', ['login_url' => '/index.php']);

        $this->assertStringContainsString('You are signed out', $html);
        $this->assertStringContainsString('href="/index.php"', $html);
        $this->assertStringNotContainsString('http-equiv="refresh"', $html);
        $this->assertStringNotContainsString('Refresh', $html);
    }

    /** @return array<string,string> */
    private function bounce(array $replace = []): array
    {
        return $replace + [
            'continue_url'   => '/plugins/oidcsso/callback/continue?code=abc&state=def&iss=https%3A%2F%2Fop.example.org',
            'stylesheet_url' => '/plugins/oidcsso/css/callback.css?v=1.0.0',
            'logo_url'       => '/pics/logos/logo-GLPI-250-black.png',
        ];
    }

    public function testTheBouncePageIsAStandaloneDocumentWithoutScriptOrThirdPartyResource(): void
    {
        $variables = $this->bounce();
        $html      = $this->render('callback_bounce.html.twig', $variables);
        $url       = htmlspecialchars($variables['continue_url'], ENT_QUOTES);

        $this->assertStringContainsString('<meta http-equiv="refresh" content="0;url=' . $url . '">', $html);
        $this->assertStringContainsString('<a href="' . $url . '"', $html);
        $this->assertStringContainsString('name="referrer" content="no-referrer"', $html);
        $this->assertStringNotContainsString('<script', $html);
        $this->assertStringNotContainsString('<style', $html);
        $this->assertStringNotContainsString('style=', $html);
        // Only first-party static files: the stylesheet of the plugin and the GLPI logo (ADR 010).
        $this->assertSame(1, preg_match_all('/<link\b/', $html));
        $this->assertStringContainsString('<link rel="stylesheet" href="' . htmlspecialchars($variables['stylesheet_url'], ENT_QUOTES) . '">', $html);
        $this->assertSame(1, preg_match_all('/\bsrc=/', $html));
        $this->assertStringContainsString('src="' . $variables['logo_url'] . '"', $html);
        preg_match_all('/\b(?:href|src)="([^"]*)"/', $html, $matches);
        foreach ($matches[1] as $resource) {
            $this->assertMatchesRegularExpression('#^/(?!/)#', $resource, 'Only URLs under the GLPI root');
        }
    }

    public function testTheBouncePageShowsTheFallbackLinkWithItsExplanation(): void
    {
        $html = $this->render('callback_bounce.html.twig', $this->bounce());

        $this->assertStringContainsString('Signing in', $html);
        $this->assertStringContainsString('Not redirected automatically?', $html);
        $this->assertStringContainsString('role="status"', $html);
    }

    public function testTheBouncePageEscapesTheUrls(): void
    {
        $hostile = '/x?a="><script>alert(1)</script>';
        $html    = $this->render('callback_bounce.html.twig', $this->bounce([
            'continue_url' => $hostile, 'stylesheet_url' => $hostile, 'logo_url' => $hostile,
        ]));

        $this->assertEscaped($html);
    }

    public function testTheStylesheetOfTheBouncePageIsShippedWithThePlugin(): void
    {
        $this->assertFileExists(dirname(__DIR__, 3) . '/public/css/callback.css');
    }

    // --- syntax of every template ---------------------------------------------------------------

    /** @return iterable<string,array{string}> */
    public static function templates(): iterable
    {
        foreach (glob(dirname(__DIR__, 3) . '/templates/*.twig') ?: [] as $file) {
            yield basename($file) => [basename($file)];
        }
    }

    /**
     * Same check as tools/bin/check-twig-templates-syntax of GLPI: every template compiles with the
     * GLPI environment (its filters, functions and tests), even those not rendered elsewhere.
     */
    #[DataProvider('templates')]
    public function testTheTemplateCompilesWithTheGlpiEnvironment(string $template): void
    {
        $environment = TemplateRenderer::getInstance()->getEnvironment();
        $source      = $environment->getLoader()->getSourceContext('@oidcsso/' . $template);

        $environment->parse($environment->tokenize($source));

        $this->addToAssertionCount(1);
    }

    // --- second factor -------------------------------------------------------------------------

    /** @return array<string,mixed> */
    private function mfa(array $replace = []): array
    {
        return $replace + [
            'provider_name' => 'Corporate', 'verify_url' => '/plugins/oidcsso/mfa/verify', 'cancel_url' => '/plugins/oidcsso/mfa/cancel',
            'csrf_token' => 'token-1', 'failed' => false, 'rate_limited' => false,
        ];
    }

    public function testTheSecondFactorPromptHasTwoSiblingFormsAndNoRedirectField(): void
    {
        $html = $this->render('mfa_prompt.html.twig', $this->mfa());

        $this->assertSame(2, substr_count($html, '<form'));
        $this->assertStringContainsString('action="/plugins/oidcsso/mfa/verify"', $html);
        $this->assertStringContainsString('action="/plugins/oidcsso/mfa/cancel"', $html);
        $this->assertSame(2, substr_count($html, 'name="_glpi_csrf_token" value="token-1"'));
        $this->assertStringContainsString('name="totp_code"', $html);
        $this->assertStringContainsString('name="backup_code"', $html);
        $this->assertStringNotContainsString('name="redirect"', $html, 'ADR 014: the target is kept in the session, never in the form');
        $this->assertStringContainsString('You signed in with Corporate', $html);
        $this->assertStringNotContainsString('This code is not valid.', $html);
        $this->assertStringNotContainsString('Too many attempts', $html);
    }

    public function testTheCsrfFieldIsLeftOutWhenGlpiUsesNoToken(): void
    {
        $html = $this->render('mfa_prompt.html.twig', $this->mfa(['csrf_token' => '']));

        $this->assertStringNotContainsString('_glpi_csrf_token', $html);
        $this->assertSame(2, substr_count($html, '<form'));
    }

    public function testTheSecondFactorPromptTellsAWrongCodeFromARateLimit(): void
    {
        $failed  = $this->render('mfa_prompt.html.twig', $this->mfa(['failed' => true]));
        $limited = $this->render('mfa_prompt.html.twig', $this->mfa(['rate_limited' => true]));

        $this->assertStringContainsString('This code is not valid.', $failed);
        $this->assertStringContainsString('aria-describedby="oidcsso-mfa-error"', $failed);
        $this->assertStringContainsString('Too many attempts', $limited);
        $this->assertStringNotContainsString('This code is not valid.', $limited);
    }

    public function testTheSecondFactorPromptEscapesTheProviderName(): void
    {
        $html = $this->render('mfa_prompt.html.twig', $this->mfa(['provider_name' => self::HOSTILE, 'csrf_token' => self::HOSTILE]));

        $this->assertEscaped($html);
    }

    // --- discovery result ----------------------------------------------------------------------

    public function testASuccessfulDiscoveryShowsTheMetadataAsTextNeverAsLinks(): void
    {
        $html = $this->render('discovery_result.html.twig', ['success' => true, 'reason' => null, 'metadata' => $this->metadata(), 'usable_algorithms' => ['RS256']]);

        $this->assertStringContainsString('The provider configuration was read successfully.', $html);
        $this->assertStringContainsString('https://op.example.org/authorize', $html);
        $this->assertStringContainsString('Not announced', $html, 'The missing UserInfo endpoint');
        $this->assertStringNotContainsString('<a ', $html);
        $this->assertStringNotContainsString('alert-danger', $html);
        $this->assertStringNotContainsString('alert-warning', $html);
    }

    public function testHostileMetadataIsEscaped(): void
    {
        $html = $this->render('discovery_result.html.twig', ['success' => true, 'reason' => null, 'usable_algorithms' => ['RS256'], 'metadata' => $this->metadata([
            'issuer' => self::HOSTILE, 'authorizationEndpoint' => self::HOSTILE, 'tokenEndpoint' => self::HOSTILE, 'jwksUri' => self::HOSTILE,
            'userinfoEndpoint' => self::HOSTILE, 'endSessionEndpoint' => self::HOSTILE, 'idTokenSigningAlgorithms' => [self::HOSTILE],
        ])]);

        $this->assertEscaped($html);
    }

    public function testTheAlgorithmWarningsOfTheDiscoveryResult(): void
    {
        $none = $this->render('discovery_result.html.twig', ['success' => true, 'reason' => null, 'metadata' => $this->metadata(), 'usable_algorithms' => []]);
        $this->assertStringContainsString('None of the allowed signing algorithms can be verified by this server.', $none);

        $mismatch = $this->render('discovery_result.html.twig', ['success' => true, 'reason' => null, 'metadata' => $this->metadata(['idTokenSigningAlgorithms' => ['ES256']]), 'usable_algorithms' => ['RS256']]);
        $this->assertStringContainsString('does not announce any of the allowed signing algorithms', $mismatch);

        $silent = $this->render('discovery_result.html.twig', ['success' => true, 'reason' => null, 'metadata' => $this->metadata(['idTokenSigningAlgorithms' => []]), 'usable_algorithms' => ['RS256']]);
        $this->assertStringNotContainsString('alert-warning', $silent, 'A provider that announces nothing is not warned about');
    }

    /** @return iterable<string,array{string}> */
    public static function failureReasons(): iterable
    {
        foreach ([
            'issuer_mismatch_discovery', 'insecure_url', 'discovery_http_error', 'discovery_invalid_json', 'discovery_invalid_metadata', 'jwks_http_error',
            'jwks_invalid', 'pkce_s256_unsupported', 'no_client_auth_method', 'alg_unsupported', 'jose_unavailable', 'timeout', 'tls', 'connect_failed',
            'too_large', 'http_redirect', 'unknown_provider',
        ] as $reason) {
            yield $reason => [$reason];
        }
    }

    #[DataProvider('failureReasons')]
    public function testAFailedDiscoveryExplainsTheReasonAndGivesItsCode(string $reason): void
    {
        $html = $this->render('discovery_result.html.twig', ['success' => false, 'reason' => $reason, 'metadata' => null, 'usable_algorithms' => []]);

        $this->assertStringContainsString('alert-danger', $html);
        $this->assertStringContainsString('<code>' . $reason . '</code>', $html);
        $this->assertStringNotContainsString('The test failed.', $html, 'Every reason of the closed list has its own explanation');
    }

    public function testAnUnknownReasonGetsTheGenericMessageAndIsEscaped(): void
    {
        $html = $this->render('discovery_result.html.twig', ['success' => false, 'reason' => self::HOSTILE, 'metadata' => null, 'usable_algorithms' => []]);

        $this->assertStringContainsString('The test failed.', $html);
        $this->assertEscaped($html);
    }
}
