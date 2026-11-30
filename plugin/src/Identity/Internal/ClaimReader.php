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

namespace GlpiPlugin\Oidcsso\Identity\Internal;

/**
 * Typed and bounded reads of untrusted claims (ADR 005): scalars or lists of scalars only,
 * strings of at most MAX_STRING_LENGTH characters, lists of at most MAX_LIST_ITEMS items.
 *
 * A claim that is absent or null reads as null. A claim that is present with a wrong type, a value
 * out of bounds, invalid UTF-8 or control characters throws \UnexpectedValueException: the message
 * names the claim, never its value. The caller decides whether that refuses the login or ignores
 * the claim.
 *
 * Internal to the identity layer.
 */
final class ClaimReader
{
    public const MAX_STRING_LENGTH = 255;
    public const MAX_LIST_ITEMS    = 100;

    /** @param array<string,mixed> $claims */
    public function __construct(private readonly array $claims)
    {
    }

    /**
     * Single value: a scalar, or the first item of a list (former behaviour of the attribute
     * mapping). Trimmed; an empty value reads as null.
     *
     * @throws \UnexpectedValueException
     */
    public function first(string $name): ?string
    {
        $value = $this->claims[$name] ?? null;
        if ($value === null) {
            return null;
        }
        if (is_array($value)) {
            $list = $this->list($name, $value);
            $value = $list[0] ?? null;
        } else {
            $value = $this->scalar($name, $value);
        }
        if ($value === null) {
            return null;
        }
        $value = trim($value);

        return $value === '' ? null : $value;
    }

    /**
     * Single scalar value, lists refused. Trimmed; an empty value reads as null.
     *
     * @throws \UnexpectedValueException
     */
    public function scalarOnly(string $name): ?string
    {
        $value = $this->claims[$name] ?? null;
        if ($value === null) {
            return null;
        }
        if (is_array($value)) {
            throw self::invalid($name);
        }
        $value = trim($this->scalar($name, $value));

        return $value === '' ? null : $value;
    }

    /**
     * Value for the authorization rules: a string, or a list of strings for a multi-valued claim.
     * Booleans become "1" or "" (former behaviour of the rule input).
     *
     * @return string|list<string>|null
     *
     * @throws \UnexpectedValueException
     */
    public function ruleValue(string $name): string|array|null
    {
        $value = $this->claims[$name] ?? null;
        if ($value === null) {
            return null;
        }

        return is_array($value) ? $this->list($name, $value) : $this->scalar($name, $value);
    }

    /**
     * @param array<mixed> $value
     *
     * @return list<string>
     */
    private function list(string $name, array $value): array
    {
        if (!array_is_list($value) || count($value) > self::MAX_LIST_ITEMS) {
            throw self::invalid($name);
        }
        $items = [];
        foreach ($value as $item) {
            if ($item === null || is_array($item)) {
                throw self::invalid($name);
            }
            $items[] = $this->scalar($name, $item);
        }

        return $items;
    }

    private function scalar(string $name, mixed $value): string
    {
        if (is_bool($value)) {
            return $value ? '1' : '';
        }
        if (is_int($value)) {
            return (string) $value;
        }
        if (is_float($value)) {
            if (!is_finite($value)) {
                throw self::invalid($name);
            }

            return (string) $value;
        }
        if (!is_string($value)) {
            throw self::invalid($name);
        }
        if (
            !mb_check_encoding($value, 'UTF-8')
            || mb_strlen($value, 'UTF-8') > self::MAX_STRING_LENGTH
            || preg_match('/[\x00-\x1F\x7F]/', $value) === 1
        ) {
            throw self::invalid($name);
        }

        return $value;
    }

    private static function invalid(string $name): \UnexpectedValueException
    {
        // The claim name comes from the provider settings, which only allow [A-Za-z0-9_.:/-].
        return new \UnexpectedValueException(sprintf('Claim "%s" has an invalid type or value.', $name));
    }
}
