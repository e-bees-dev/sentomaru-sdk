<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\WebPresenceReceipt;

/**
 * Recibo de presença web (Plano 46 / W-B02): vetores do contrato, os mesmos que o .NET, o Node, o Java, o Go e o Python leem
 * (contracts/web/web-presence-receipt-vectors-v1.json: recibos assinados pelo servidor e cópias alteradas, com a chave publicada e outra).
 */
final class WebPresenceReceiptTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function vectors(): array
    {
        $file = file_get_contents(__DIR__ . '/../../../contracts/web/web-presence-receipt-vectors-v1.json');
        self::assertIsString($file);

        return json_decode($file, true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array<string, mixed> */
    private static function valid(): array
    {
        foreach (self::vectors()['cases'] as $case) {
            if ($case['name'] === 'valid') {
                return $case['receipt'];
            }
        }
        self::fail('no valid case');
    }

    public function testEverySharedVectorWithThePemAndWithAKeyIdLookup(): void
    {
        $v = self::vectors();
        self::assertCount(19, $v['cases']);
        foreach ($v['cases'] as $case) {
            self::assertSame($case['verifies'], WebPresenceReceipt::verify($case['receipt'], $v['keys'][$case['key']]), $case['name']);
            // The published key is trusted only under its own keyId; "other" stands for a key the receipt does not name.
            $lookup = $case['key'] === 'published'
                ? static fn (string $keyId): ?string => $keyId === $v['keyId'] ? $v['keys']['published'] : null
                : static fn (string $keyId): ?string => $v['keys']['other'];
            self::assertSame($case['verifies'], WebPresenceReceipt::verify($case['receipt'], $lookup), $case['name'] . ' (lookup)');
        }
    }

    public function testBadInputIsFalseNeverAnException(): void
    {
        $valid = self::valid();
        $boom = static function (string $keyId): string {
            throw new \RuntimeException('boom');
        };
        foreach ([null, '', 'not a pem', "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", $boom, static fn (string $k): ?string => null] as $key) {
            self::assertFalse(WebPresenceReceipt::verify($valid, $key));
        }
        self::assertFalse(WebPresenceReceipt::verify(null, self::vectors()['keys']['published']));
        self::assertFalse(openssl_error_string(), 'the OpenSSL error queue is left empty');
    }

    public function testMessageHasTwelveLinesAndRefusesOutOfFormat(): void
    {
        $valid = self::valid();
        self::assertCount(12, explode("\n", (string) WebPresenceReceipt::message($valid)));
        foreach ([['verifiedAt' => '4102444800'], ['verifiedAt' => -1], ['verifiedAt' => 9007199254740992], ['userVerified' => 1],
            ['operation' => $valid['operation'] . "\n"], ['scope' => $valid['scope'] . "\n"], ['keyId' => $valid['keyId'] . "\n"]] as $change) {
            self::assertNull(WebPresenceReceipt::message(array_merge($valid, $change)), json_encode($change));
        }
    }

    public function testMatchesComparesTheFiveMembersExactly(): void
    {
        $valid = self::valid();
        $want = ['scope' => $valid['scope'], 'subjectRef' => $valid['subjectRef'], 'operation' => $valid['operation'],
            'operationId' => $valid['operationId'], 'payloadDigest' => $valid['payloadDigest']];
        self::assertTrue(WebPresenceReceipt::matches($valid, $want));
        foreach (array_keys($want) as $member) {
            self::assertFalse(WebPresenceReceipt::matches($valid, array_merge($want, [$member => $want[$member] . 'x'])), $member);
        }
        self::assertTrue(WebPresenceReceipt::canonicalBase64Url($valid['nonce'], 16));
        self::assertFalse(WebPresenceReceipt::canonicalBase64Url(substr($valid['nonce'], 0, 21) . 'N', 16));
        self::assertFalse(WebPresenceReceipt::canonicalBase64Url($valid['nonce'] . "\n", 16));
    }
}
