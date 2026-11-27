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

namespace GlpiPlugin\Oidcsso\Oidc\Internal;

/**
 * Strict typed reads for the fromArray() methods of the value objects.
 *
 * No type juggling: "12" is not an int. Every failure throws \UnexpectedValueException whose
 * message names the key only, never the value (values can be secrets).
 *
 * Internal to the plugin (Oidc and Identity), not a public API.
 */
final class ArrayReader
{
    /** @param array<mixed> $data */
    public function __construct(private readonly array $data, private readonly string $type)
    {
    }

    public function string(string $key): string
    {
        $value = $this->value($key);
        if (!is_string($value)) {
            throw $this->invalid($key);
        }

        return $value;
    }

    public function nullableString(string $key): ?string
    {
        $value = $this->value($key);
        if ($value !== null && !is_string($value)) {
            throw $this->invalid($key);
        }

        return $value;
    }

    public function int(string $key): int
    {
        $value = $this->value($key);
        if (!is_int($value)) {
            throw $this->invalid($key);
        }

        return $value;
    }

    public function nullableInt(string $key): ?int
    {
        $value = $this->value($key);
        if ($value !== null && !is_int($value)) {
            throw $this->invalid($key);
        }

        return $value;
    }

    public function bool(string $key): bool
    {
        $value = $this->value($key);
        if (!is_bool($value)) {
            throw $this->invalid($key);
        }

        return $value;
    }

    /**
     * Keys are not checked: PHP turns numeric string keys (a claim named "123") into ints.
     *
     * @return array<array-key,mixed>
     */
    public function array(string $key): array
    {
        $value = $this->value($key);
        if (!is_array($value)) {
            throw $this->invalid($key);
        }

        return $value;
    }

    /** @return list<string> */
    public function stringList(string $key): array
    {
        $value = $this->value($key);
        if (!is_array($value) || !array_is_list($value)) {
            throw $this->invalid($key);
        }
        foreach ($value as $item) {
            if (!is_string($item)) {
                throw $this->invalid($key);
            }
        }

        return $value;
    }

    private function value(string $key): mixed
    {
        if (!array_key_exists($key, $this->data)) {
            throw new \UnexpectedValueException(sprintf('%s: missing key "%s".', $this->type, $key));
        }

        return $this->data[$key];
    }

    private function invalid(string $key): \UnexpectedValueException
    {
        return new \UnexpectedValueException(sprintf('%s: invalid type for key "%s".', $this->type, $key));
    }
}
