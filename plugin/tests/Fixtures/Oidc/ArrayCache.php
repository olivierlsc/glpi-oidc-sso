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

use GlpiPlugin\Oidcsso\Tests\Fixtures\FrozenClock;
use Psr\SimpleCache\CacheInterface;

/** PSR-16 cache in memory, expiring with the test clock. */
final class ArrayCache implements CacheInterface
{
    /** @var array<string,array{mixed,int}> */
    public array $items = [];

    /** When true, every operation throws (cache backend down). */
    public bool $broken = false;

    public function __construct(private readonly FrozenClock $clock)
    {
    }

    public function get(string $key, mixed $default = null): mixed
    {
        $this->check();
        if (!isset($this->items[$key]) || $this->items[$key][1] <= $this->clock->time) {
            return $default;
        }

        return $this->items[$key][0];
    }

    public function set(string $key, mixed $value, \DateInterval|int|null $ttl = null): bool
    {
        $this->check();
        $this->items[$key] = [$value, $this->clock->time + (is_int($ttl) ? $ttl : PHP_INT_MAX - $this->clock->time)];

        return true;
    }

    public function delete(string $key): bool
    {
        unset($this->items[$key]);

        return true;
    }

    public function clear(): bool
    {
        $this->items = [];

        return true;
    }

    public function getMultiple(iterable $keys, mixed $default = null): iterable
    {
        throw new \LogicException('not used');
    }

    public function setMultiple(iterable $values, \DateInterval|int|null $ttl = null): bool
    {
        throw new \LogicException('not used');
    }

    public function deleteMultiple(iterable $keys): bool
    {
        throw new \LogicException('not used');
    }

    public function has(string $key): bool
    {
        return $this->get($key, $this) !== $this;
    }

    private function check(): void
    {
        if ($this->broken) {
            throw new \RuntimeException('cache backend is down');
        }
    }
}
