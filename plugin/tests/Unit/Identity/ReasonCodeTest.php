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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Identity;

use GlpiPlugin\Oidcsso\Identity\Exception\AccountRefusedException;
use GlpiPlugin\Oidcsso\Identity\Exception\MfaFailedException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/** Closed lists of refusal codes of the identity layer. */
final class ReasonCodeTest extends TestCase
{
    /** Constant name => code (architecture 5.4). */
    private const ACCOUNT = [
        'REASON_NOT_LINKED'              => 'not_linked',
        'REASON_AMBIGUOUS_MATCH'         => 'ambiguous_match',
        'REASON_PRIVILEGED_LINK_REFUSED' => 'privileged_link_refused',
        'REASON_ALREADY_LINKED'          => 'already_linked',
        'REASON_USERNAME_TAKEN'          => 'username_taken',
        'REASON_INVALID_CLAIM'           => 'invalid_claim',
        'REASON_DELETED'                 => 'deleted',
        'REASON_INACTIVE'                => 'inactive',
        'REASON_OUT_OF_VALIDITY'         => 'out_of_validity',
        'REASON_DENIED_BY_RULE'          => 'denied_by_rule',
        'REASON_NO_PROFILE'              => 'no_profile',
        'REASON_MFA_SETUP_REQUIRED'      => 'mfa_setup_required',
        'REASON_PROVISIONING_DISABLED'   => 'provisioning_disabled',
        'REASON_SESSION_FAILED'          => 'session_failed',
    ];

    private const MFA = [
        'REASON_INVALID_CODE'     => 'invalid_code',
        'REASON_RATE_LIMITED'     => 'rate_limited',
        'REASON_NO_PENDING_LOGIN' => 'no_pending_login',
    ];

    /** @return iterable<string,array{class-string<\RuntimeException>,array<string,string>}> */
    public static function lists(): iterable
    {
        yield 'account refusal' => [AccountRefusedException::class, self::ACCOUNT];
        yield 'second factor' => [MfaFailedException::class, self::MFA];
    }

    /**
     * @param class-string<\RuntimeException> $class
     * @param array<string,string>            $expected constant name => code
     */
    #[DataProvider('lists')]
    public function testTheListHoldsExactlyTheDocumentedCodes(string $class, array $expected): void
    {
        $this->assertEqualsCanonicalizing(array_values($expected), $class::REASONS);

        $constants = [];
        foreach ((new \ReflectionClass($class))->getConstants() as $name => $value) {
            if (str_starts_with($name, 'REASON_')) {
                $constants[$name] = $value;
            }
        }
        $this->assertEquals($expected, $constants);

        foreach ($class::REASONS as $reason) {
            $this->assertMatchesRegularExpression('/^[a-z0-9_]{1,64}$/D', $reason);
        }
    }

    /** @return iterable<string,array{class-string<\RuntimeException>,string,string}> */
    public static function knownCodes(): iterable
    {
        foreach (self::ACCOUNT as $name => $reason) {
            yield "account $name" => [AccountRefusedException::class, $name, $reason];
        }
        foreach (self::MFA as $name => $reason) {
            yield "mfa $name" => [MfaFailedException::class, $name, $reason];
        }
    }

    /** @param class-string<\RuntimeException> $class */
    #[DataProvider('knownCodes')]
    public function testEveryReasonConstantBuildsTheException(string $class, string $name, string $reason): void
    {
        $this->assertSame($reason, constant("$class::$name"));

        $previous = new \LogicException('cause');
        $e        = new $class($reason, 'for the log', $previous);

        $this->assertSame($reason, $e->reason());
        $this->assertSame('for the log', $e->getMessage());
        $this->assertSame($previous, $e->getPrevious());
        $this->assertStringContainsString($reason, (new $class($reason))->getMessage());
    }

    /** @return iterable<string,array{class-string<\RuntimeException>,string,string}> */
    public static function unknownCodes(): iterable
    {
        $classes = [
            'account' => [AccountRefusedException::class, 'Unknown account refusal reason.', 'inactive', 'invalid_code'],
            'mfa'     => [MfaFailedException::class, 'Unknown MFA failure reason.', 'invalid_code', 'inactive'],
        ];
        foreach ($classes as $label => [$class, $message, $known, $foreign]) {
            $values = [
                'empty'                 => '',
                'unknown'               => 'canary_unknown_code',
                'unspecified'           => 'unspecified',
                'wrong case'            => strtoupper($known),
                'trailing space'        => $known . ' ',
                'trailing newline'      => $known . "\n",
                'code of the other list' => $foreign,
            ];
            foreach ($values as $name => $value) {
                yield "$label $name" => [$class, $value, $message];
            }
        }
    }

    /** @param class-string<\RuntimeException> $class */
    #[DataProvider('unknownCodes')]
    public function testAnUnknownCodeIsRefused(string $class, string $reason, string $message): void
    {
        try {
            new $class($reason, 'ignored');
        } catch (\InvalidArgumentException $e) {
            // Fixed message: the refused value is not echoed.
            $this->assertSame($message, $e->getMessage());
            return;
        }
        $this->fail('An unknown reason code was accepted.');
    }
}
