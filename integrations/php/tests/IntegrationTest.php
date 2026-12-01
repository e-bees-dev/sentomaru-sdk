<?php

declare(strict_types=1);

// Ponta a ponta com HTTP real: curl -> backend do "consumidor" (php -S + Nyholm + middlewares PSR-15 do adaptador) -> Sentomaru falso (php -S).
// Prova o corpo cru por php://input e o request-target cru por REQUEST_URI. NÃO fala com a API real do Sentomaru (ver o README).

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\Tests\Support\Fixtures;
use Sentomaru\Adapter\Tests\Support\PhpServer;

final class IntegrationTest extends TestCase
{
    private PhpServer $sentomaru;
    private PhpServer $consumer;

    protected function setUp(): void
    {
        $this->sentomaru = new PhpServer(__DIR__ . '/Support/mock_router.php');
        $this->consumer = new PhpServer(__DIR__ . '/Support/consumer_router.php', ['SENTOMARU_URL' => $this->sentomaru->url()]);
    }

    protected function tearDown(): void
    {
        $this->consumer->stop();
        $this->sentomaru->stop();
    }

    private static function uuid(int $n): string
    {
        return "6f1c2d3e-0000-4000-8000-00000000000{$n}";
    }

    /** @return array<string, mixed> */
    private static function evaluation(array $extra = []): array
    {
        return array_merge(['proofStatus' => 'valid', 'policyStatus' => 'evaluated', 'recommendedAction' => 'allow', 'installationId' => self::uuid(1)], $extra);
    }

    /**
     * @param list<string> $headers
     * @return array{status: int, json: mixed, headers: string}
     */
    private function call(string $path, string $body = '{"v":1}', array $headers = [], string $method = 'POST'): array
    {
        $curl = curl_init($this->consumer->url() . $path);
        curl_setopt_array($curl, [
            CURLOPT_CUSTOMREQUEST => $method, CURLOPT_POSTFIELDS => $body, CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true,
            CURLOPT_HTTPHEADER => array_merge(['Content-Type: application/json', 'Expect:'], $headers), CURLOPT_TIMEOUT => 10,
        ]);
        $raw = (string) curl_exec($curl);
        $size = curl_getinfo($curl, CURLINFO_HEADER_SIZE);
        $status = (int) curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
        curl_close($curl);

        return ['status' => $status, 'json' => json_decode(substr($raw, $size), true), 'headers' => substr($raw, 0, $size)];
    }

    private const PROOF = ['Signature-Input: sig1=("@method");created=1', 'Signature: sig1=:AAAA:'];

    public function testProtectedRouteBuildsFaithfulEnvelopeAndHandsTheSameBodyToTheHandler(): void
    {
        $this->sentomaru->scenario(['json' => self::evaluation()]);
        $without = $this->call('/orders/1', '{"v":1}', ['X-Test-User: user-1']);
        $this->assertSame([401, 'proof-required'], [$without['status'], $without['json']['code']]);
        $this->assertSame([], $this->sentomaru->seen());

        $body = "{\"nome\":\"São João 🐝\",\"valor\":6.0,\"bin\":\"\\u0000\"}";
        $ok = $this->call('/orders/caf%C3%A9?q=a%20b+c', $body, array_merge(self::PROOF, ['X-Test-User: user-1', 'Authorization: Bearer end-user-secret', 'Cookie: sid=1']));
        $this->assertSame(200, $ok['status']);
        $this->assertSame(hash('sha256', $body), $ok['json']['bodySha256'], 'o controlador lê o mesmo corpo depois do adaptador');
        $seen = $this->sentomaru->seen();
        $this->assertCount(1, $seen);
        $sent = json_decode($seen[0]['body'], true);
        $this->assertSame('/v1/org-a/app-a/hml/evaluations', $seen[0]['url']);
        $this->assertSame('submit', $sent['operation']);
        $this->assertSame('https://consumer.example/orders/caf%C3%A9?q=a%20b+c', $sent['request']['uri']);
        $this->assertSame(base64_encode($body), $sent['request']['body']);
        $this->assertSame(['subject' => 'user-1', 'tenant' => 'tenant-1'], $sent['context']);
        $this->assertSame('Bearer ' . Fixtures::serverVectors()['base']['workloadToken'], $seen[0]['headers']['authorization']);
        $this->assertStringNotContainsString('end-user-secret', $seen[0]['body']);
        $this->assertStringNotContainsString('sid=1', $seen[0]['body']);
        $log = (string) @file_get_contents($this->consumer->dir . '/consumer.log');
        $this->assertStringNotContainsString('end-user-secret', $log);
        $this->assertStringNotContainsString('user-1', $log);
    }

    public function testDecisionsAreAppliedDenyChallengeReplayAndOutage(): void
    {
        $headers = array_merge(self::PROOF, ['X-Test-User: user-1']);
        $cases = [
            [['json' => self::evaluation(['recommendedAction' => 'deny', 'reasonCodes' => ['device-untrusted']])], 403, 'device-untrusted'],
            [['json' => self::evaluation(['recommendedAction' => 'challenge', 'challengeKind' => 'reattest'])], 401, 'challenge-required'],
            [['json' => self::evaluation(['operationId' => 'op-1', 'firstAdmission' => false])], 409, 'operation-replayed'],
            [['status' => 503, 'raw' => ''], 503, 'store-unavailable'],
            [['status' => 401, 'json' => ['code' => 'workload-required']], 503, 'integrity-unavailable'],
        ];
        foreach ($cases as [$scenario, $status, $code]) {
            $this->sentomaru->scenario($scenario);
            $r = $this->call('/orders/1', '{"v":1}', $headers);
            $this->assertSame([$status, $code], [$r['status'], $r['json']['code']]);
        }
        $this->sentomaru->scenario(['json' => self::evaluation(['recommendedAction' => 'challenge', 'challengeKind' => 'reattest'])]);
        $this->assertSame('reattest', $this->call('/orders/1', '{"v":1}', $headers)['json']['challengeKind']);
        $this->sentomaru->scenario(['json' => self::evaluation()]);
        $noSession = $this->call('/orders/1', '{"v":1}', self::PROOF);
        $this->assertSame([403, 'caller-context-missing'], [$noSession['status'], $noSession['json']['code']]);
    }

    public function testBodyAbove64KiBIs413AndTheSentomaruIsNeverCalled(): void
    {
        $this->sentomaru->scenario(['json' => self::evaluation()]);
        $headers = array_merge(self::PROOF, ['X-Test-User: user-1']);
        $this->assertSame(413, $this->call('/orders/1', str_repeat('a', 65537), $headers)['status']);
        $this->assertSame([], $this->sentomaru->seen());
        $this->assertSame(200, $this->call('/orders/1', str_repeat('a', 65536), $headers)['status']);
    }

    public function testFirstAdmittedOperationIdIsReleasedWhenTheOperationEndsIn5xx(): void
    {
        $this->sentomaru->scenario(['json' => self::evaluation(['operationId' => 'op-9', 'firstAdmission' => true])]);
        $r = $this->call('/orders/1', '{"v":1}', array_merge(self::PROOF, ['X-Test-User: user-1', 'X-Force-Status: 500']));
        $this->assertSame(500, $r['status']);
        $urls = array_column($this->sentomaru->seen(), 'url');
        $this->assertContains('/v1/org-a/app-a/hml/installations/' . self::uuid(1) . '/operations/op-9/release', $urls);

        $this->sentomaru->scenario(['json' => self::evaluation(['operationId' => 'op-10', 'firstAdmission' => true])]);
        $this->assertSame(200, $this->call('/orders/1', '{"v":1}', array_merge(self::PROOF, ['X-Test-User: user-1']))['status']);
        $this->assertCount(1, $this->sentomaru->seen(), 'sucesso não libera o id');
    }

    public function testRelayEnrollmentRenewalAndChallenge(): void
    {
        $enrolled = ['installationId' => self::uuid(1), 'sessionId' => self::uuid(2), 'keyId' => self::uuid(3), 'hardwareStatus' => 'unknown', 'attestationStatus' => 'notEvaluated'];
        $this->sentomaru->scenario(['status' => 201, 'json' => $enrolled]);
        $r = $this->call('/integrity/v1/org-a/app-a/hml/installations', '{"x":1}', self::PROOF);
        $this->assertSame([201, self::uuid(1)], [$r['status'], $r['json']['installationId']]);
        $sent = json_decode($this->sentomaru->seen()[0]['body'], true);
        $this->assertSame('/v1/org-a/app-a/hml/installations', $this->sentomaru->seen()[0]['url']);
        $this->assertSame('https://consumer.example/integrity/v1/org-a/app-a/hml/installations', $sent['request']['uri']);
        $this->assertSame(base64_encode('{"x":1}'), $sent['request']['body']);

        $renewal = ['installationId' => self::uuid(1), 'keyId' => self::uuid(3), 'sessionId' => self::uuid(2), 'expiresAt' => '2100-01-01T00:00:00Z', 'ttlSeconds' => 600];
        $this->sentomaru->scenario(['json' => $renewal]);
        $this->assertSame(200, $this->call('/integrity/v1/org-a/app-a/hml/sessions', '{"x":1}', self::PROOF)['status']);

        $this->assertSame([404, 'sentomaru-env-unknown'], $this->pair($this->call('/integrity/v1/org-a/app-a/prod/sessions', '{}', self::PROOF)));

        $this->sentomaru->scenario(['status' => 201, 'json' => ['challengeId' => self::uuid(1), 'challenge' => 'c', 'expiresAt' => '2100-01-01T00:00:00Z']]);
        $this->assertSame([401, 'authentication-required'], $this->pair($this->call('/integrity/challenges', '{}')));
        $this->sentomaru->scenario(['status' => 201, 'json' => ['challengeId' => self::uuid(1), 'challenge' => 'c', 'expiresAt' => '2100-01-01T00:00:00Z']]);
        $r = $this->call('/integrity/challenges', '{"publicKeyPem":"PEM"}', ['X-Test-User: user-1']);
        $this->assertSame(201, $r['status']);
        $this->assertSame(['subject' => 'user-1', 'tenant' => 'tenant-1', 'publicKeyPem' => 'PEM'], json_decode($this->sentomaru->seen()[0]['body'], true));
    }

    public function testRelayErrorMapTheAppSeesItsOwnErrorsAndNeverTheBackendCredentialErrors(): void
    {
        $cases = [
            [['status' => 422, 'json' => ['code' => 'hardware-not-proven', 'attestationReason' => 'chain_invalid']], 422, 'hardware-not-proven'],
            [['status' => 429, 'json' => ['code' => 'rate-limited'], 'headers' => ['Retry-After' => '9']], 429, 'rate-limited'],
            [['status' => 401, 'json' => ['code' => 'workload-required']], 502, 'sentomaru-integration-error'],
            [['status' => 403, 'json' => ['code' => 'workload-scope']], 502, 'sentomaru-integration-error'],
            [['status' => 401, 'json' => ['code' => 'proof-invalid']], 401, 'proof-invalid'],
            [['status' => 500, 'raw' => 'boom'], 503, 'sentomaru-unavailable'],
        ];
        foreach ($cases as [$scenario, $status, $code]) {
            $this->sentomaru->scenario($scenario);
            $r = $this->call('/integrity/v1/org-a/app-a/hml/installations', '{"x":1}', self::PROOF);
            $this->assertSame([$status, $code], $this->pair($r));
            if ($status === 429) {
                $this->assertMatchesRegularExpression('/^retry-after: 9\r?$/mi', $r['headers']);
            }
        }
    }

    /** @param array{status: int, json: mixed} $r @return array{0: int, 1: mixed} */
    private function pair(array $r): array
    {
        return [$r['status'], $r['json']['code'] ?? null];
    }
}
