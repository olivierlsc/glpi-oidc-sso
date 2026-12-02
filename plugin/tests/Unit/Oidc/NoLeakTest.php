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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Oidc;

use GlpiPlugin\Oidcsso\Oidc\AuthenticationResult;
use GlpiPlugin\Oidcsso\Oidc\Exception\OidcException;
use GlpiPlugin\Oidcsso\Oidc\Port\HttpResponse;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\FakeOp;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\Jwt;
use GlpiPlugin\Oidcsso\Tests\Fixtures\Oidc\TestKey;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * Nothing secret reaches a log line, an exception message or a debug dump, on success and on every
 * kind of failure: code, tokens, client secret, state, nonce and code verifier.
 */
final class NoLeakTest extends TestCase
{
    /** @return iterable<string,array{string}> */
    public static function scenarios(): iterable
    {
        foreach ([
            'success', 'provider error', 'issuer mismatch', 'token endpoint refusal', 'token endpoint junk', 'userinfo refusal',
            'userinfo other subject', 'bad signature', 'unknown key', 'wrong nonce', 'expired token', 'wrong audience', 'alg none',
            'hmac confusion', 'expired flow', 'replayed state', 'unsupported token type', 'logout token', 'logout token replay',
        ] as $name) {
            yield $name => [$name];
        }
    }

    #[DataProvider('scenarios')]
    public function testNoSecretLeaksWhateverHappens(string $scenario): void
    {
        $op       = new FakeOp();
        $started  = $op->start();
        $flow     = $op->flows->flows[hash('sha256', $started['state'])];
        $idToken  = Jwt::sign($op->claims($started), $op->key);
        $secrets  = [
            'code' => FakeOp::CODE, 'access token' => FakeOp::ACCESS_TOKEN, 'client secret' => FakeOp::CLIENT_SECRET,
            'url-encoded client secret' => urlencode(FakeOp::CLIENT_SECRET), 'state' => $started['state'], 'nonce' => $started['nonce'],
            'code verifier' => $flow->codeVerifier, 'ID token' => $idToken, 'ID token signature' => explode('.', $idToken)[2],
            'basic credentials' => base64_encode(urlencode(FakeOp::CLIENT_ID) . ':' . urlencode(FakeOp::CLIENT_SECRET)),
        ];
        $op->serveToken($started, $idToken);

        $outputs = [];
        try {
            $result = $this->play($scenario, $op, $started, $idToken);
            if ($result !== null) {
                $outputs[] = print_r($result, true);
                ob_start();
                var_dump($result);
                $outputs[] = (string) ob_get_clean();
                if ($result instanceof AuthenticationResult) {
                    $this->assertStringContainsString('[redacted]', $outputs[0]);
                }
            }
        } catch (OidcException $e) {
            do {
                $outputs[] = $e->getMessage();
                $outputs[] = (string) $e->reason();
            } while (($e = $e->getPrevious()) !== null);
        }
        $outputs[] = $op->logger->text();

        $haystack = implode("\n", $outputs);
        foreach ($secrets as $label => $secret) {
            $this->assertStringNotContainsString($secret, $haystack, "$label leaked in the '$scenario' scenario");
        }
    }

    private function play(string $scenario, FakeOp $op, array $started, string $idToken): mixed
    {
        switch ($scenario) {
            case 'success':
                return $op->complete($started);
            case 'provider error':
                return $op->complete($started, ['error' => 'access_denied', 'error_description' => 'The code is ' . FakeOp::CODE]);
            case 'issuer mismatch':
                return $op->complete($started, ['iss' => 'https://evil.example.org']);
            case 'token endpoint refusal':
                $op->http->json(FakeOp::TOKEN, ['error' => 'invalid_grant', 'error_description' => 'bad ' . FakeOp::CODE . ' ' . FakeOp::CLIENT_SECRET], 400);
                return $op->complete($started);
            case 'token endpoint junk':
                $op->http->json(FakeOp::TOKEN, 'junk ' . FakeOp::CODE . ' ' . FakeOp::ACCESS_TOKEN);
                return $op->complete($started);
            case 'userinfo refusal':
                $op->http->route(FakeOp::USERINFO, static fn(): HttpResponse => new HttpResponse(401, [], 'refused ' . FakeOp::ACCESS_TOKEN));
                return $op->complete($started);
            case 'userinfo other subject':
                $op->http->json(FakeOp::USERINFO, ['sub' => 'someone-else']);
                return $op->complete($started);
            case 'bad signature':
                $op->serveToken($started, Jwt::tamperSignature($idToken));
                return $op->complete($started);
            case 'unknown key':
                $op->serveToken($started, Jwt::sign($op->claims($started), TestKey::rsa('unknown')));
                return $op->complete($started);
            case 'wrong nonce':
                $op->serveToken($started, Jwt::sign($op->claims($started, ['nonce' => 'other']), $op->key));
                return $op->complete($started);
            case 'expired token':
                $op->serveToken($started, Jwt::sign($op->claims($started, ['exp' => FakeOp::NOW - 1000]), $op->key));
                return $op->complete($started);
            case 'wrong audience':
                $op->serveToken($started, Jwt::sign($op->claims($started, ['aud' => 'other']), $op->key));
                return $op->complete($started);
            case 'alg none':
                $op->serveToken($started, Jwt::raw(['alg' => 'none'], $op->claims($started)));
                return $op->complete($started);
            case 'hmac confusion':
                $op->serveToken($started, Jwt::hmac($op->claims($started), $op->key->publicPem(), ['kid' => $op->key->kid]));
                return $op->complete($started);
            case 'expired flow':
                $op->clock->time += 700;
                return $op->complete($started);
            case 'replayed state':
                $op->complete($started);
                return $op->complete($started);
            case 'unsupported token type':
                $op->serveToken($started, $idToken, ['token_type' => 'mac']);
                return $op->complete($started);
            case 'logout token':
            case 'logout token replay':
                $token = Jwt::sign([
                    'iss' => FakeOp::ISSUER, 'aud' => FakeOp::CLIENT_ID, 'iat' => FakeOp::NOW, 'exp' => FakeOp::NOW + 100, 'jti' => 'j',
                    'sub' => 'u', 'events' => ['http://schemas.openid.net/event/backchannel-logout' => new \stdClass()],
                ], $op->key, ['typ' => 'logout+jwt']);
                $result = $op->client->validateLogoutToken($op->config, $token);
                if ($scenario === 'logout token replay') {
                    $op->client->validateLogoutToken($op->config, $token);
                }

                return $result;
        }
        throw new \LogicException($scenario);
    }
}
