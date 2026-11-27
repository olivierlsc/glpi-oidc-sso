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

namespace GlpiPlugin\Oidcsso\Storage;

use Psr\Log\AbstractLogger;
use Psr\Log\InvalidArgumentException;
use Psr\Log\LogLevel;
use Toolbox;

/**
 * Plugin log, files/_log/oidcsso.log (spec §8), through the core file logger.
 *
 * Callers must not put secrets in messages. As a safety net, context values stored under the name
 * of a secret are masked. Line breaks are removed, so that a value coming from a provider cannot
 * forge a log entry.
 */
final class FileLogger extends AbstractLogger
{
    public const FILE = 'oidcsso';

    private const MAX_LENGTH = 4000;
    private const MAX_DEPTH  = 3;

    private const LEVELS = [
        LogLevel::EMERGENCY, LogLevel::ALERT, LogLevel::CRITICAL, LogLevel::ERROR,
        LogLevel::WARNING, LogLevel::NOTICE, LogLevel::INFO, LogLevel::DEBUG,
    ];

    private const SECRET_KEYS = [
        'access_token', 'authorization', 'client_secret', 'code', 'code_verifier', 'cookie', 'id_token',
        'id_token_hint', 'logout_token', 'nonce', 'password', 'refresh_token', 'secret', 'state',
        'token', 'verifier',
    ];

    /**
     * @param mixed        $level one of the Psr\Log\LogLevel constants
     * @param array<mixed> $context
     */
    public function log($level, string|\Stringable $message, array $context = []): void
    {
        if (!in_array($level, self::LEVELS, true)) {
            throw new InvalidArgumentException('Unknown log level.');
        }

        $line = '[' . $level . '] ' . $message;
        if ($context !== []) {
            $json = json_encode(
                $this->sanitize($context, 0),
                JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PARTIAL_OUTPUT_ON_ERROR,
            );
            $line .= ' ' . ($json === false ? '' : $json);
        }
        $line = (string) preg_replace('/[\x00-\x1F\x7F]+/', ' ', $line);

        Toolbox::logInFile(self::FILE, mb_strcut($line, 0, self::MAX_LENGTH, 'UTF-8') . "\n");
    }

    /**
     * @param array<mixed> $values
     *
     * @return array<mixed>
     */
    private function sanitize(array $values, int $depth): array
    {
        $clean = [];
        foreach ($values as $key => $value) {
            if (is_string($key) && in_array(strtolower($key), self::SECRET_KEYS, true)) {
                $clean[$key] = '[redacted]';
            } elseif ($value instanceof \Throwable) {
                // No trace: its arguments may hold secrets.
                $clean[$key] = $value::class . ': ' . $value->getMessage();
            } elseif (is_array($value)) {
                $clean[$key] = $depth < self::MAX_DEPTH ? $this->sanitize($value, $depth + 1) : '[array]';
            } elseif (is_scalar($value) || $value === null) {
                $clean[$key] = $value;
            } else {
                $clean[$key] = '[' . get_debug_type($value) . ']';
            }
        }

        return $clean;
    }
}
