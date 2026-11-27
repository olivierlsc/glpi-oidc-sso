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

use GlpiPlugin\Oidcsso\Provider;
use PHPUnit\Framework\TestCase;

/** Builds an in-memory provider (not saved) and calls private methods. */
abstract class ProviderTestCase extends TestCase
{
    protected const ISSUER    = 'https://op.example.org';
    protected const CLIENT_ID = 'glpi-client';

    protected function provider(array $fields = []): Provider
    {
        $p = new Provider();
        $p->fields = $fields + [
            'issuer'           => self::ISSUER,
            'client_id'        => self::CLIENT_ID,
            'verify_signature' => 0,
        ];
        return $p;
    }

    /** Calls a method (private or not) of $object. */
    protected function call(object|string $object, string $method, mixed ...$args): mixed
    {
        $m = new \ReflectionMethod($object, $method);
        return $m->invoke(is_object($object) ? $object : null, ...$args);
    }
}
