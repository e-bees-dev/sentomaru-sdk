<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\Config;
use Sentomaru\Adapter\CurlTransport;
use Sentomaru\Adapter\HttpClient;
use Sentomaru\Adapter\Tests\Support\Fixtures;
use Sentomaru\Adapter\Tests\Support\PhpServer;
use Sentomaru\Adapter\Tests\Support\RecordingLogger;

/** O cliente real (ext-curl) contra um Sentomaru falso em HTTP real. */
final class HttpClientTest extends TestCase
{
    private ?PhpServer $mock = null;

    protected function tearDown(): void
    {
        $this->mock?->stop();
        $this->mock = null;
    }

    private static function uuid(int $n): string
    {
        return "6f1c2d3e-0000-4000-8000-00000000000{$n}";
    }

    /** @param array<string, mixed> $overrides @return array{0: HttpClient, 1: RecordingLogger, 2: PhpServer} */
    private function client(array $scenario, array $overrides = []): array
    {
        $this->mock?->stop();
        $this->mock = new PhpServer(__DIR__ . '/Support/mock_router.php');
        $this->mock->scenario($scenario);
        $logger = new RecordingLogger();
        $config = Config::fromArray(array_merge(Fixtures::serverVectors()['base'], [
            'environment' => 'development', 'baseAddress' => $this->mock->url(), 'publicBaseUrl' => null, 'logger' => $logger,
        ], $overrides));

        return [new HttpClient($config, new CurlTransport()), $logger, $this->mock];
    }

    private const EVALUATION = ['proofStatus' => 'valid', 'policyStatus' => 'evaluated', 'recommendedAction' => 'allow', 'completionReceipt' => ['opaque' => true]];

    public function testEvaluateSendsWorkloadBearerScopedPathJsonAndPassesReceiptThrough(): void
    {
        [$client, , $mock] = $this->client(['json' => self::EVALUATION]);
        $request = ['operation' => 'submit', 'request' => ['method' => 'POST', 'uri' => 'https://c.example/x', 'headers' => new \stdClass(), 'body' => ''], 'context' => ['subject' => 's', 'tenant' => 't']];
        $result = $client->evaluate($request);
        $this->assertTrue($result->ok);
        $this->assertSame(['opaque' => true], $result->value['completionReceipt']);
        $seen = $mock->seen()[0];
        $this->assertSame('POST', $seen['method']);
        $this->assertSame('/v1/org-a/app-a/hml/evaluations', $seen['url']);
        $this->assertSame('Bearer ' . Fixtures::serverVectors()['base']['workloadToken'], $seen['headers']['authorization']);
        $this->assertSame('application/json', $seen['headers']['content-type']);
        $this->assertSame(json_encode($request, JSON_UNESCAPED_SLASHES), $seen['body']);
    }

    public function testServerErrorKeepsStatusAndCodeAndNonJsonBodyUsesTheStatusCode(): void
    {
        $cases = [
            [['status' => 403, 'json' => ['code' => 'installation-suspended', 'attestationReason' => 'x_y']], 403, 'installation-suspended', 'x_y'],
            [['status' => 401, 'raw' => 'not json'], 401, 'workload-required', null],
            [['status' => 403, 'raw' => ''], 403, 'workload-scope', null],
            [['status' => 503, 'raw' => '<html>'], 503, 'store-unavailable', null],
            [['status' => 500, 'json' => new \stdClass()], 500, 'internal-error', null],
            [['status' => 429, 'json' => ['code' => 'rate-limited'], 'headers' => ['Retry-After' => '7']], 429, 'rate-limited', null],
        ];
        foreach ($cases as [$scenario, $status, $code, $reason]) {
            [$client] = $this->client($scenario);
            $result = $client->evaluate(['operation' => 'submit']);
            $this->assertFalse($result->ok);
            $this->assertSame($status, $result->status);
            $this->assertSame($code, $result->code);
            $this->assertSame($reason, $result->attestationReason);
            if ($status === 429) {
                $this->assertSame(7, $result->retryAfterSeconds);
            }
        }
    }

    public function testTwoHundredWithoutTheContractFieldsNeverBecomesAllow(): void
    {
        foreach (['', 'null', '[]', '{}', '{"recommendedAction":"allow"}', 'not json'] as $raw) {
            [$client] = $this->client(['raw' => $raw]);
            $result = $client->evaluate(['operation' => 'submit']);
            $this->assertFalse($result->ok, $raw);
            $this->assertSame(500, $result->status);
            $this->assertSame('internal-error', $result->code);
        }
    }

    public function testTimeoutAndNetworkFailureAre503StoreUnavailableWithoutFreeText(): void
    {
        [$client, $logger] = $this->client(['sleepMs' => 1500], ['timeoutMs' => 100, 'enrollmentTimeoutMs' => 100]);
        $started = microtime(true);
        $result = $client->evaluate(['operation' => 'submit']);
        $this->assertLessThan(1.4, microtime(true) - $started);
        $this->assertSame([false, 503, 'store-unavailable'], [$result->ok, $result->status, $result->code]);
        $this->assertStringNotContainsString(Fixtures::serverVectors()['base']['workloadToken'], $logger->text());

        $config = Config::fromArray(array_merge(Fixtures::serverVectors()['base'], ['environment' => 'development', 'baseAddress' => 'http://127.0.0.1:1', 'publicBaseUrl' => null, 'logger' => new RecordingLogger()]));
        $down = (new HttpClient($config))->evaluate(['operation' => 'submit']);
        $this->assertSame([false, 503, 'store-unavailable'], [$down->ok, $down->status, $down->code]);
    }

    public function testRedirectIsRefusedAndTheWorkloadTokenNeverFollowsTheLocation(): void
    {
        $other = new PhpServer(__DIR__ . '/Support/mock_router.php');
        $other->scenario(['json' => self::EVALUATION]);
        try {
            [$client] = $this->client(['status' => 307, 'headers' => ['Location' => $other->url() . '/steal'], 'json' => new \stdClass()]);
            $result = $client->evaluate(['operation' => 'submit']);
            $this->assertFalse($result->ok);
            $this->assertSame(503, $result->status);
            $this->assertSame([], $other->seen(), 'nada chegou ao destino do redirecionamento');
        } finally {
            $other->stop();
        }
    }

    public function testResponseAboveOneMiBIsNotAnAllow(): void
    {
        [$client] = $this->client(['raw' => str_repeat('a', 1024 * 1024 + 10)]);
        $result = $client->evaluate(['operation' => 'submit']);
        $this->assertFalse($result->ok);
        $this->assertSame(500, $result->status);
    }

    public function testEnrollmentWaitsTheLongTimeoutAndEvaluationTheShortOne(): void
    {
        $enrolled = ['installationId' => self::uuid(1), 'sessionId' => self::uuid(2), 'keyId' => self::uuid(3), 'hardwareStatus' => 'unknown', 'attestationStatus' => 'notEvaluated'];
        [$client] = $this->client(['status' => 201, 'sleepMs' => 400, 'json' => $enrolled], ['timeoutMs' => 100, 'enrollmentTimeoutMs' => 3000]);
        $this->assertSame(503, $client->evaluate([])->status);
        $this->assertTrue($client->completeEnrollment(['request' => []])->ok);
    }

    public function testEnrollmentAndRenewalDropUnknownFieldsAndIncompleteResponsesAre502(): void
    {
        $enrolled = ['installationId' => self::uuid(1), 'sessionId' => self::uuid(2), 'keyId' => self::uuid(3), 'subject' => 's', 'tenant' => 't', 'hardwareStatus' => 'unknown', 'attestationStatus' => 'notEvaluated', 'surprise' => 'x'];
        [$client, , $mock] = $this->client(['status' => 201, 'json' => $enrolled]);
        $r = $client->completeEnrollment(['request' => ['method' => 'POST']]);
        $this->assertTrue($r->ok);
        $this->assertSame(201, $r->status);
        $this->assertArrayNotHasKey('surprise', $r->value);
        $this->assertSame('/v1/org-a/app-a/hml/installations', $mock->seen()[0]['url']);

        $bad = [
            array_merge($enrolled, ['installationId' => '00000000-0000-0000-0000-000000000000']),
            array_diff_key($enrolled, ['keyId' => 1]),
            array_merge($enrolled, ['attestationStatus' => 'trusted']),
            array_merge($enrolled, ['hardwareStatus' => ' ']),
        ];
        foreach ($bad as $body) {
            [$client] = $this->client(['status' => 201, 'json' => $body]);
            $r = $client->completeEnrollment(['request' => []]);
            $this->assertSame([false, 502, 'invalid-response'], [$r->ok, $r->status, $r->code]);
        }
        $renewal = ['installationId' => self::uuid(1), 'keyId' => self::uuid(3), 'sessionId' => self::uuid(2), 'expiresAt' => '2100-01-01T00:00:00Z', 'ttlSeconds' => 600, 'chainExpiresAt' => '2100-01-02T00:00:00Z'];
        [$client, , $mock] = $this->client(['json' => $renewal]);
        $this->assertSame($renewal, $client->renewSession(['request' => []])->value);
        $this->assertSame('/v1/org-a/app-a/hml/sessions', $mock->seen()[0]['url']);
        foreach ([0, 86401, 1.5, '600'] as $ttl) {
            [$client] = $this->client(['json' => array_merge($renewal, ['ttlSeconds' => $ttl])]);
            $this->assertSame(502, $client->renewSession(['request' => []])->status);
        }
    }

    public function testChallengeAndOperationReleaseUseTheContractPaths(): void
    {
        [$client, , $mock] = $this->client(['status' => 201, 'json' => ['challengeId' => self::uuid(1), 'challenge' => 'c', 'attestationChallenge' => 'a', 'expiresAt' => '2100-01-01T00:00:00Z']]);
        $this->assertTrue($client->issueChallenge(['subject' => 's', 'tenant' => 't'])->ok);
        $this->assertSame('/v1/org-a/app-a/hml/challenges', $mock->seen()[0]['url']);

        [$client, , $mock] = $this->client(['status' => 204, 'raw' => '']);
        $this->assertTrue($client->releaseOperation(self::uuid(1), 'op/1 ?x')->ok);
        $this->assertSame('/v1/org-a/app-a/hml/installations/' . self::uuid(1) . '/operations/op%2F1%20%3Fx/release', $mock->seen()[0]['url']);
    }

    public function testRetryAfterDeltaHttpDateBoundsAndGarbage(): void
    {
        $now = (float) strtotime('2026-11-18T12:00:00Z');
        $this->assertSame(7, HttpClient::parseRetryAfter('7', $now));
        $this->assertSame(1, HttpClient::parseRetryAfter('0', $now));
        $this->assertSame(86400, HttpClient::parseRetryAfter('999999', $now));
        $this->assertSame(30, HttpClient::parseRetryAfter('Wed, 18 Nov 2026 12:00:30 GMT', $now));
        $this->assertNull(HttpClient::parseRetryAfter('Wed, 18 Nov 2026 11:00:00 GMT', $now));
        $this->assertNull(HttpClient::parseRetryAfter('soon', $now));
        $this->assertNull(HttpClient::parseRetryAfter(null, $now));
    }
}
