<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\WebShieldClient;
use Sentomaru\Adapter\WebShieldSupport;

final class WebShieldClientTest extends TestCase
{
    public function testWebDeviceIdAndPseudonymMatchTheVectorsSharedByTheSixServerSdks(): void
    {
        $file = file_get_contents(__DIR__ . '/../../../contracts/sdk/server-adapter-vectors-v1.json');
        $vectors = json_decode((string) $file, true, 64, JSON_THROW_ON_ERROR);
        self::assertGreaterThanOrEqual(7, count($vectors['webDeviceId']));
        $refFile = file_get_contents(__DIR__ . '/../../../contracts/sdk/pseudonym-ref-vectors-v1.json');
        $refs = json_decode((string) $refFile, true, 64, JSON_THROW_ON_ERROR)['pseudonymizeRef'];
        self::assertGreaterThanOrEqual(5, count($refs));
        foreach ($vectors['webDeviceId'] as $case) {
            self::assertSame($case['expected'], WebShieldSupport::webDeviceId(...$case['input']), $case['name']);
        }
        foreach ($refs as $case) {
            self::assertSame($case['expected'], WebShieldSupport::pseudonymizeRef($case['key'], $case['domain'], ...$case['parts']), $case['name']);
        }
    }

    public function testRateLimiterIsCappedHashedAndPruned(): void
    {
        $now = 1000.0;
        $limiter = new WebShieldSupport(5, 10.0, 'enforce', static function () use (&$now): float {
            return $now;
        }, 3);
        for ($i = 0; $i < 3; $i++) {
            self::assertTrue($limiter->checkRateLimit('t', "user-$i@example.test", '', 'op')['allowed']);
        }
        self::assertStringNotContainsString('example.test', var_export($limiter, true));
        self::assertFalse($limiter->checkRateLimit('t', 'new', '', 'op')['allowed']);
        self::assertSame(3, $limiter->keyCount());
        $now += 11;
        self::assertTrue($limiter->checkRateLimit('t', 'new', '', 'op')['allowed']);
        self::assertSame(1, $limiter->keyCount());
    }

    public function testTheSevenRoutesAgainstALocalServer(): void
    {
        $dir = sys_get_temp_dir() . '/web-shield-' . bin2hex(random_bytes(6));
        mkdir($dir);
        file_put_contents($dir . '/router.php', <<<'PHP'
<?php
file_put_contents(__DIR__ . '/seen', $_SERVER['REQUEST_METHOD'] . ' ' . $_SERVER['REQUEST_URI'] . ' ' . ($_SERVER['HTTP_AUTHORIZATION'] ?? '') . "\n", FILE_APPEND);
if (str_ends_with($_SERVER['REQUEST_URI'], '/moved')) { header('Location: /elsewhere', true, 307); return true; }
header('Content-Type: application/json');
echo '{"advisory":false,"mode":"enforce","recommendation":"challenge","challengeKind":"step_up"}';
return true;
PHP);
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $address = (string) stream_socket_get_name($probe, false);
        fclose($probe);
        $server = proc_open([PHP_BINARY, '-S', $address, $dir . '/router.php'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        try {
            for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', (int) substr($address, strrpos($address, ':') + 1)); $i++) {
                usleep(50000);
            }
            $client = new WebShieldClient('http://' . $address, 'o', 'a', 'hml', 'tok', true);
            self::assertSame(200, $client->relayCspReport('{}')['status']);
            self::assertSame('enforced', $client->evaluateWebPolicy('pix', [])['outcome']);
            self::assertSame(200, $client->registerWebSessionKey(['sessionRef' => 'r'])['status']);
            self::assertSame(200, $client->deleteWebSessionKey('a/b')['status']);
            self::assertSame(200, $client->issueWebSessionNonce('r')['status']);
            self::assertSame(200, $client->checkWebSessionProof(['sessionRef' => 'r'])['status']);
            self::assertSame(200, $client->reportWebLoginFraud('u1', 'login')['status']);
            self::assertSame(307, $client->deleteWebSessionKey('moved')['status']);
            $expected = '';
            foreach (['POST /web/csp-reports', 'POST /web/evaluations', 'POST /web/session-keys', 'DELETE /web/session-keys/a%2Fb',
                'POST /web/session-nonces', 'POST /web/session-proofs', 'POST /fraud/evaluate', 'DELETE /web/session-keys/moved'] as $line) {
                [$method, $path] = explode(' ', $line);
                $expected .= "$method /v1/o/a/hml$path Bearer tok\n";
            }
            self::assertSame($expected, file_get_contents($dir . '/seen'));
        } finally {
            proc_terminate($server);
            proc_close($server);
            @unlink($dir . '/seen');
            unlink($dir . '/router.php');
            rmdir($dir);
        }
        $down = new WebShieldClient('http://127.0.0.1:1', 'o', 'a', 'hml', 'tok', false, ['pix' => 'fail-closed'], 500);
        self::assertTrue($down->evaluateWebPolicy('pix', [])['failClosedTriggered']);
        self::assertSame(0, $down->deleteWebSessionKey('r')['status']);
    }

    public function testEvaluationAnswerShapeFollowsTheDotnetRule(): void
    {
        $dir = sys_get_temp_dir() . '/web-answer-' . bin2hex(random_bytes(6));
        mkdir($dir);
        file_put_contents($dir . '/router.php', <<<'PHP'
<?php
header('Content-Type: application/json');
echo file_get_contents(__DIR__ . '/answer');
return true;
PHP);
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $address = (string) stream_socket_get_name($probe, false);
        fclose($probe);
        $server = proc_open([PHP_BINARY, '-S', $address, $dir . '/router.php'], [1 => ['file', '/dev/null', 'w'], 2 => ['file', '/dev/null', 'w']], $pipes);
        try {
            for ($i = 0; $i < 100 && !@fsockopen('127.0.0.1', (int) substr($address, strrpos($address, ':') + 1)); $i++) {
                usleep(50000);
            }
            $run = static function (string $body, bool $v2, array $resilience = []) use ($dir, $address): array {
                file_put_contents($dir . '/answer', $body);

                return (new WebShieldClient('http://' . $address, 'o', 'a', 'hml', 'tok', $v2, $resilience))->evaluateWebPolicy('pix_transfer', []);
            };
            $enforced = '{"advisory":false,"mode":"enforce","recommendation":"challenge","challengeKind":"step_up","evaluatedAction":"challenge"}';
            self::assertSame('200', $run('{"advisory":true,"mode":"shadow","recommendation":"challenge"}', false)['outcome']);
            $v2 = $run($enforced, true);
            self::assertSame(['enforced', true, false], [$v2['outcome'], $v2['requiresStepUp'], $v2['failClosedTriggered']]);
            // The enforced shape to a v1 call, a non-step_up kind, the old {enforced: true} field and incomplete bodies are not this contract.
            foreach ([[$enforced, false], [str_replace('step_up', 'presence_signature', $enforced), true], ['{"enforced":true}', true],
                ['{}', false], ['{"advisory":true,"mode":"shadow"}', false], ['{"advisory":true,"mode":"shadow","recommendation":""}', false]] as [$body, $flag]) {
                $out = $run($body, $flag);
                self::assertSame(['invalid_response', 502, false, null], [$out['outcome'], $out['status'], $out['requiresStepUp'], $out['response']], $body);
            }
            $closed = $run('{"enforced":true}', false, ['pix_transfer' => 'fail-closed']);
            self::assertSame(['invalid_response', true, true], [$closed['outcome'], $closed['requiresStepUp'], $closed['failClosedTriggered']]);
        } finally {
            proc_terminate($server);
            proc_close($server);
            @unlink($dir . '/answer');
            unlink($dir . '/router.php');
            rmdir($dir);
        }
    }
}
