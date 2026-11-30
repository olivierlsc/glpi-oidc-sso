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
 * Strict JSON decoding for untrusted provider responses and token parts.
 *
 * Internal to the Oidc layer, not a public API.
 */
final class Json
{
    /** Nesting limit: provider documents and claims are shallow. */
    private const DEPTH = 64;

    private const FLAGS = JSON_BIGINT_AS_STRING | JSON_THROW_ON_ERROR;

    /**
     * Decodes a JSON object (not an array, not a scalar) into an associative array.
     * Integers too large for PHP become strings, so that they fail numeric checks instead of
     * turning into floats silently.
     *
     * @return array<array-key,mixed>|null null when the text is not a JSON object
     */
    public static function decodeObject(string $text): ?array
    {
        try {
            // Decoded twice: an empty JSON object and an empty JSON array both become [] in
            // associative mode, only the object mode tells them apart.
            if (!json_decode($text, false, self::DEPTH, self::FLAGS) instanceof \stdClass) {
                return null;
            }
            $data = json_decode($text, true, self::DEPTH, self::FLAGS);
        } catch (\JsonException) {
            return null;
        }

        return is_array($data) ? $data : null;
    }
}
