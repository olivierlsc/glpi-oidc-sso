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

use Psr\Log\AbstractLogger;

/** Keeps every log line, context included. */
final class CollectingLogger extends AbstractLogger
{
    /** @var list<string> */
    public array $lines = [];

    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->lines[] = $level . ' ' . $message . ($context === [] ? '' : ' ' . json_encode($context, JSON_PARTIAL_OUTPUT_ON_ERROR));
    }

    public function text(): string
    {
        return implode("\n", $this->lines);
    }
}
