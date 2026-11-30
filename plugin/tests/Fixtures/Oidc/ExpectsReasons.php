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

use GlpiPlugin\Oidcsso\Oidc\Exception\OidcException;

/** Assertions on the class and the reason code of a protocol failure. */
trait ExpectsReasons
{
    /**
     * Runs $call and checks that it fails with exactly this exception class and reason: a rejection
     * for another reason is a failure of the test.
     *
     * @param class-string<OidcException> $class
     */
    protected function assertReason(string $class, string $reason, \Closure $call): OidcException
    {
        try {
            $call();
        } catch (OidcException $e) {
            $this->assertInstanceOf($class, $e, 'Wrong exception: ' . $e::class . ' (' . $e->reason() . ')');
            $this->assertSame($reason, $e->reason(), $e->getMessage());

            return $e;
        }
        $this->fail("Expected $class ($reason), nothing was thrown.");
    }
}
