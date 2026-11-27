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

namespace GlpiPlugin\Oidcsso\Tests\Unit\Storage;

use GlpiPlugin\Oidcsso\Oidc\AuthorizationFlow;
use GlpiPlugin\Oidcsso\Oidc\FlowPurpose;
use GlpiPlugin\Oidcsso\Storage\SessionFlowStore;
use GlpiPlugin\Oidcsso\Tests\Fixtures\FrozenClock;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Psr\Log\AbstractLogger;

/** Pending authorization flows kept in the PHP session. */
final class SessionFlowStoreTest extends TestCase
{
    private const NOW = 1_800_000_000;

    /** @var array<mixed>|null */
    private ?array $session;

    private FrozenClock $clock;

    /** @var AbstractLogger&object{lines:list<string>} */
    private AbstractLogger $logger;

    private SessionFlowStore $store;

    protected function setUp(): void
    {
        $this->session = $_SESSION ?? null;
        $_SESSION      = ['unrelated' => 'kept'];
        $this->clock   = new FrozenClock(self::NOW);
        $this->logger  = new class () extends AbstractLogger {
            /** @var list<string> */
            public array $lines = [];

            public function log($level, string|\Stringable $message, array $context = []): void
            {
                $this->lines[] = $level . ' ' . $message . ' ' . print_r($context, true);
            }
        };
        $this->store = new SessionFlowStore($this->clock, $this->logger);
    }

    protected function tearDown(): void
    {
        $_SESSION = $this->session ?? [];
    }

    private function flow(int $expiresAt = self::NOW + 600, string $nonce = 'nonce'): AuthorizationFlow
    {
        return new AuthorizationFlow(7, $nonce, 'verifier', FlowPurpose::Login, '/target', null, null, null, $expiresAt - 600, $expiresAt);
    }

    /** @return list<string> */
    private function stored(): array
    {
        return array_keys($_SESSION[SessionFlowStore::SESSION_KEY] ?? []);
    }

    public function testAFlowIsGivenBackOnceOnly(): void
    {
        $this->store->save('hash', $this->flow());

        $this->assertEquals($this->flow(), $this->store->take('hash'));
        $this->assertNull($this->store->take('hash'));
        $this->assertSame([], $this->stored());
        $this->assertSame('kept', $_SESSION['unrelated']);
        $this->assertSame([], $this->logger->lines);
    }

    public function testTheFlowSurvivesANewStoreOnTheSameSession(): void
    {
        $this->store->save('hash', $this->flow());

        $this->assertNotNull((new SessionFlowStore($this->clock))->take('hash'));
    }

    public function testAnUnknownStateGivesNothingAndKeepsTheOthers(): void
    {
        $this->store->save('hash', $this->flow());

        foreach (['other', '', 'HASH', 'has'] as $state) {
            $this->assertNull($this->store->take($state));
        }
        $this->assertSame(['hash'], $this->stored());
    }

    /** @return iterable<string,array{int}> */
    public static function pastExpiries(): iterable
    {
        yield 'at the expiry' => [self::NOW];
        yield 'one second late' => [self::NOW - 1];
        yield 'long expired' => [self::NOW - 86400];
    }

    /** The caller, not the store, tells an expired flow from an unknown one (ADR 014). */
    #[DataProvider('pastExpiries')]
    public function testAnExpiredFlowIsReturnedOnceThenNoMore(int $expiresAt): void
    {
        $this->store->save('hash', $this->flow($expiresAt));

        $flow = $this->store->take('hash');

        $this->assertNotNull($flow);
        $this->assertSame($expiresAt, $flow->expiresAt);
        $this->assertNull($this->store->take('hash'));
        $this->assertSame([], $this->stored());
    }

    public function testAtMostFiveFlowsAreKeptAndTheOldestLeavesFirst(): void
    {
        $this->assertSame(5, SessionFlowStore::MAX_FLOWS);
        for ($i = 1; $i <= 7; ++$i) {
            $this->store->save("h$i", $this->flow());
        }

        $this->assertSame(['h3', 'h4', 'h5', 'h6', 'h7'], $this->stored());
        $this->assertNull($this->store->take('h1'));
        $this->assertNull($this->store->take('h2'));
        $this->assertNotNull($this->store->take('h3'));
    }

    public function testSavingTheSameStateAgainReplacesItAndMakesItTheNewest(): void
    {
        for ($i = 1; $i <= 5; ++$i) {
            $this->store->save("h$i", $this->flow());
        }

        $this->store->save('h1', $this->flow(nonce: 'second'));

        $this->assertSame(['h2', 'h3', 'h4', 'h5', 'h1'], $this->stored());
        $this->assertSame('second', $this->store->take('h1')?->nonce);
    }

    public function testExpiredFlowsAreDroppedBySaveBeforeAnyPendingOne(): void
    {
        $this->store->save('pending', $this->flow(self::NOW + 600));
        foreach (['a', 'b', 'c', 'd'] as $state) {
            $this->store->save($state, $this->flow(self::NOW + 10));
        }
        $this->clock->time = self::NOW + 10; // the four short flows expire exactly now

        $this->store->save('new', $this->flow());

        $this->assertSame(['pending', 'new'], $this->stored());
    }

    /** @return iterable<string,array{mixed}> */
    public static function unreadableEntries(): iterable
    {
        yield 'string' => ['secret-canary'];
        yield 'null' => [null];
        yield 'empty array' => [[]];
        yield 'wrong type' => [['provider_id' => 'secret-canary']];
        yield 'secret of a wrong type' => [[
            'provider_id' => 7, 'nonce' => ['secret-canary'], 'code_verifier' => 'secret-canary', 'purpose' => 'login',
            'return_to' => '', 'users_id' => null, 'expected_subject' => null, 'max_age' => null,
            'created_at' => 1, 'expires_at' => 2,
        ]];
    }

    #[DataProvider('unreadableEntries')]
    public function testAnUnreadableEntryIsRemovedAndLoggedWithoutItsValue(mixed $entry): void
    {
        $_SESSION[SessionFlowStore::SESSION_KEY] = ['bad' => $entry];

        $this->assertNull($this->store->take('bad'));

        $this->assertSame([], $this->stored());
        $this->assertCount(1, $this->logger->lines);
        $this->assertStringStartsWith('warning ', $this->logger->lines[0]);
        $this->assertStringNotContainsString('secret-canary', $this->logger->lines[0]);
    }

    public function testACorruptedSessionValueIsIgnoredThenReplaced(): void
    {
        $_SESSION[SessionFlowStore::SESSION_KEY] = 'junk';

        $this->assertNull($this->store->take('hash'));
        $this->store->save('hash', $this->flow());

        $this->assertSame(['hash'], $this->stored());
    }
}
