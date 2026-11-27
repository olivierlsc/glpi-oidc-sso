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

use GlpiPlugin\Oidcsso\Oidc\Jose\JwtVerifier;
use PHPUnit\Framework\TestCase;

/**
 * Signature of JwtVerifier::verify() only (ADR 014). The behaviour (an expired token refused when
 * $now is current) has to be tested against the implementation, which does not exist yet.
 */
final class JwtVerifierContractTest extends TestCase
{
    public function testTheCurrentTimeIsARequiredFifthParameter(): void
    {
        $signature = [];
        foreach ((new \ReflectionMethod(JwtVerifier::class, 'verify'))->getParameters() as $parameter) {
            $signature[] = [$parameter->getName(), (string) $parameter->getType(), $parameter->isOptional()];
        }

        $this->assertSame([
            ['jwt', 'string', false],
            ['jwks', 'array', false],
            ['allowedAlgorithms', 'array', false],
            ['clockSkew', 'int', false],
            ['now', 'int', false],
            ['expectedTyp', '?string', true],
        ], $signature);
    }
}
