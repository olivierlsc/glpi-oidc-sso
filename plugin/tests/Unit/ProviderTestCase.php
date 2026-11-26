<?php

namespace GlpiPlugin\Oidcsso\Tests\Unit;

use GlpiPlugin\Oidcsso\Provider;
use PHPUnit\Framework\TestCase;

/** Fabrique un fournisseur en mémoire (non enregistré en base) et appelle les méthodes privées. */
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

    /** Appelle une méthode (privée ou non) de $object. */
    protected function call(object|string $object, string $method, mixed ...$args): mixed
    {
        $m = new \ReflectionMethod($object, $method);
        return $m->invoke(is_object($object) ? $object : null, ...$args);
    }
}
