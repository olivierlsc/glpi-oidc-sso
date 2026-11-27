<?php

/**
 * OIDC SSO plugin for GLPI.
 *
 * @copyright 2026 Olivier LIN-SI-CHENG
 * @license   GPL-3.0-or-later
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

namespace GlpiPlugin\Oidcsso\Tests\Unit;

use Firebase\JWT\JWT;
use GlpiPlugin\Oidcsso\Oidc;

/** ID token content checks (OIDC Core §3.1.3.7), with "Validate Signatures" disabled. */
final class ValidateIdTokenTest extends ProviderTestCase
{
    private const NONCE = 'n-0S6_WzA2Mj';

    private function claims(array $override = []): array
    {
        $now = time();
        return array_replace([
            'iss' => self::ISSUER, 'aud' => self::CLIENT_ID, 'sub' => 'u1',
            'iat' => $now, 'exp' => $now + 300, 'nonce' => self::NONCE,
        ], $override);
    }

    /** Unsigned token (the signature is not read when the option is disabled). */
    private function token(array $claims): string
    {
        $b64 = static fn (array $a) => rtrim(strtr(base64_encode(json_encode($a)), '+/', '-_'), '=');
        return $b64(['alg' => 'none']) . '.' . $b64($claims) . '.';
    }

    private function validate(array $claims, array $provider = [], string $nonce = self::NONCE): array
    {
        $oidc = new Oidc($this->provider($provider));
        return $this->call($oidc, 'validateIdToken', $this->token($claims), [], $nonce);
    }

    private function assertRejected(array $claims, string $message, array $provider = []): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage($message);
        $this->validate($claims, $provider);
    }

    public function testValidTokenIsAccepted(): void
    {
        $this->assertSame('u1', $this->validate($this->claims())['sub']);
    }

    public function testWrongIssuer(): void
    {
        $this->assertRejected($this->claims(['iss' => 'https://evil.example.org']), 'iss');
    }

    public function testWrongAudience(): void
    {
        $this->assertRejected($this->claims(['aud' => 'other-client']), 'aud');
    }

    public function testMultipleAudiencesRequireMatchingAzp(): void
    {
        $this->assertRejected($this->claims(['aud' => [self::CLIENT_ID, 'other'], 'azp' => 'other']), 'aud');
        $this->assertSame('u1', $this->validate($this->claims(['aud' => [self::CLIENT_ID, 'other'], 'azp' => self::CLIENT_ID]))['sub']);
    }

    public function testExpiredToken(): void
    {
        $this->assertRejected($this->claims(['exp' => time() - 3600]), 'expired');
    }

    public function testTokenWithinLeewayIsAccepted(): void
    {
        $this->assertSame('u1', $this->validate($this->claims(['exp' => time() - 30]))['sub']);
    }

    public function testNotBeforeInTheFuture(): void
    {
        $this->assertRejected($this->claims(['nbf' => time() + 3600]), 'not yet valid');
    }

    public function testNonceMismatch(): void
    {
        $this->assertRejected($this->claims(['nonce' => 'other']), 'nonce');
    }

    public function testMissingNonce(): void
    {
        $c = $this->claims();
        unset($c['nonce']);
        $this->assertRejected($c, 'nonce');
    }

    public function testMissingSubject(): void
    {
        $c = $this->claims();
        unset($c['sub']);
        $this->assertRejected($c, 'missing');
    }

    public function testMalformedToken(): void
    {
        $this->expectException(\RuntimeException::class);
        $this->call(new Oidc($this->provider()), 'validateIdToken', 'not-a-jwt', [], self::NONCE);
    }

    public function testSignatureIsChecked(): void
    {
        $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $pem = '';
        openssl_pkey_export($key, $pem);
        $d   = openssl_pkey_get_details($key);
        $jwk = ['kty' => 'RSA', 'kid' => 'k1', 'alg' => 'RS256', 'use' => 'sig',
            'n' => rtrim(strtr(base64_encode($d['rsa']['n']), '+/', '-_'), '='),
            'e' => rtrim(strtr(base64_encode($d['rsa']['e']), '+/', '-_'), '=')];

        // Client whose getJson() is replaced by the test JWKS.
        $oidc = new class ($this->provider(['verify_signature' => 1]), ['keys' => [$jwk]]) extends Oidc {
            public function __construct(\GlpiPlugin\Oidcsso\Provider $p, private array $jwks)
            {
                parent::__construct($p);
            }
            protected function getJson(string $method, string $url, array $options = []): array
            {
                return $this->jwks;
            }
        };

        $good = JWT::encode($this->claims(), $pem, 'RS256', 'k1');
        $this->assertSame('u1', $this->call($oidc, 'validateIdToken', $good, ['jwks_uri' => 'x'], self::NONCE)['sub']);

        $other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        $opem  = '';
        openssl_pkey_export($other, $opem);
        $forged = JWT::encode($this->claims(), $opem, 'RS256', 'k1');
        $this->expectException(\Throwable::class);
        $this->call($oidc, 'validateIdToken', $forged, ['jwks_uri' => 'x'], self::NONCE);
    }
}
