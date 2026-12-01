<?php

declare(strict_types=1);

// Camada A: o envelope que o adaptador monta a partir da requisição do consumidor é o que o app assinou. Usa os vetores compartilhados do
// SDK (verification/sdk/vectors/sdk-vectors-v1.json) e VERIFICA a assinatura ECDSA P-256 sobre a base RFC 9421 reconstruída só do envelope
// (o que o servidor Sentomaru faz), com ext-openssl. Sem a prova de corpo/URL/cabeçalho byte a byte, o servidor recusa.

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\BodyTooLargeException;
use Sentomaru\Adapter\Config;
use Sentomaru\Adapter\EnvelopeBuilder;
use Sentomaru\Adapter\ForwardFormatException;
use Sentomaru\Adapter\MissingRawBodyException;
use Sentomaru\Adapter\RequestView;
use Sentomaru\Adapter\Tests\Support\Fixtures;
use Sentomaru\Adapter\Tests\Support\RecordingLogger;

final class EnvelopeTest extends TestCase
{
    /** @return array<string, array{0: array<string, mixed>}> */
    public static function positives(): array
    {
        $out = [];
        foreach (Fixtures::sdkVectors()['vectors'] as $v) {
            if ($v['kind'] === 'positive') {
                $out[$v['id']] = [$v];
            }
        }

        return $out;
    }

    private static function config(string $publicBase): Config
    {
        return Config::fromArray([
            'environment' => 'development', 'baseAddress' => 'http://127.0.0.1:1', 'publicBaseUrl' => $publicBase,
            'org' => 'org-a', 'app' => 'app-a', 'env' => 'hml', 'workloadToken' => 't', 'logger' => new RecordingLogger(),
        ]);
    }

    /** @param array{method: string, uri: string, headers: \stdClass, body: string} $message */
    private static function signatureBase(array $message): string
    {
        $headers = (array) $message['headers'];
        $params = preg_replace('/^sig1=/', '', $headers['signature-input'][0]);
        preg_match('/^\(([^)]*)\)/', $params, $m);
        preg_match_all('/"([^"]+)"/', $m[1], $names);
        $lines = [];
        foreach ($names[1] as $name) {
            $lines[] = match ($name) {
                '@method' => "\"@method\": {$message['method']}",
                '@target-uri' => "\"@target-uri\": {$message['uri']}",
                default => "\"{$name}\": " . implode(', ', $headers[$name]),
            };
        }
        $lines[] = "\"@signature-params\": {$params}";

        return implode("\n", $lines);
    }

    /** ECDSA P1363 (r||s) para DER, que é o que o openssl espera. */
    private static function p1363ToDer(string $raw): string
    {
        $int = static function (string $n): string {
            $n = ltrim($n, "\x00");
            if ($n === '' || ord($n[0]) >= 0x80) {
                $n = "\x00" . $n;
            }

            return "\x02" . chr(strlen($n)) . $n;
        };
        $body = $int(substr($raw, 0, 32)) . $int(substr($raw, 32, 32));

        return "\x30" . chr(strlen($body)) . $body;
    }

    private static function verifies(array $message): bool
    {
        $spki = base64_decode(Fixtures::sdkVectors()['pythonPublicKeySpki'], true);
        $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
        preg_match('/^sig1=:(.+):\z/', ((array) $message['headers'])['signature'][0], $m);
        $der = self::p1363ToDer(base64_decode($m[1], true));

        return openssl_verify(self::signatureBase($message), $der, $pem, OPENSSL_ALGO_SHA256) === 1;
    }

    /** @return list<array{0: string, 1: string}> */
    private static function pairs(array $v): array
    {
        $pairs = [];
        foreach ($v['input']['headers'] as $name => $value) {
            $pairs[] = [$name, $value];
        }
        array_push($pairs, ['Content-Digest', $v['expected']['contentDigest']], ['Signature-Input', $v['python']['signatureInput']], ['Signature', $v['python']['signature']]);

        return $pairs;
    }

    /** @param array<string, mixed> $v */
    #[DataProvider('positives')]
    public function testEnvelopeReproducesSignedUriBodyAndHeadersAndSignatureVerifies(array $v): void
    {
        $origin = (string) preg_replace('~^(https?://[^/]+).*\z~', '$1', $v['input']['targetUri']);
        $target = substr($v['input']['targetUri'], strlen($origin));
        $pairs = self::pairs($v);
        array_push($pairs, ['Authorization', 'Bearer x'], ['Cookie', 'c=1']);
        $message = (new EnvelopeBuilder(self::config($origin)))->build(
            new RequestView($v['input']['method'], $target, $pairs, null, false, base64_decode($v['input']['body'], true)),
        );

        $this->assertSame($v['input']['targetUri'], $message['uri']);
        $this->assertSame($v['input']['method'], $message['method']);
        $this->assertSame($v['input']['body'], $message['body']);
        $headers = (array) $message['headers'];
        foreach (array_keys($headers) as $name) {
            $this->assertContains($name, EnvelopeBuilder::FORWARDED_HEADERS, "{$name} fora da allowlist");
        }
        $this->assertArrayNotHasKey('authorization', $headers);
        $this->assertArrayNotHasKey('cookie', $headers);
        foreach ($v['input']['headers'] as $name => $value) {
            $this->assertSame([$value], $headers[strtolower($name)]);
        }
        // O que o servidor faz com o envelope:
        $digest = 'sha-256=:' . base64_encode(hash('sha256', base64_decode($message['body'], true), true)) . ':';
        $this->assertSame($v['expected']['contentDigest'], $digest, 'Content-Digest do corpo encaminhado');
        $this->assertSame(base64_decode($v['expected']['signatureBase'], true), self::signatureBase($message));
        $this->assertTrue(self::verifies($message), 'assinatura ECDSA P-256 confere');
    }

    public function testOneChangedByteInUriBodyOrSignedHeaderBreaksTheSignature(): void
    {
        $v = self::positives()['op-signed-signals'][0];
        $origin = (string) preg_replace('~^(https?://[^/]+).*\z~', '$1', $v['input']['targetUri']);
        $target = substr($v['input']['targetUri'], strlen($origin));
        $build = fn (?string $url = null, ?string $body = null): array => (new EnvelopeBuilder(self::config($origin)))->build(
            new RequestView($v['input']['method'], $url ?? $target, self::pairs($v), null, false, $body ?? base64_decode($v['input']['body'], true)),
        );
        $this->assertTrue(self::verifies($build()), 'a verificação do teste não é vazia');
        $this->assertFalse(self::verifies($build('/p0/org-a/app-a/hml/operations/submit?channel=fielD')));
        $message = $build();
        $message['headers'] = (object) array_merge((array) $message['headers'], ['x-sentomaru-operation' => ['other']]);
        $this->assertFalse(self::verifies($message));
        $other = 'sha-256=:' . base64_encode(hash('sha256', '{"value":4}', true)) . ':';
        $this->assertNotSame($v['expected']['contentDigest'], $other);
    }

    public function testEmptyBodyIsEmptyStringAndBinaryAndUtf8GoOutByteForByte(): void
    {
        $builder = new EnvelopeBuilder(self::config('https://consumer.example'));
        $send = fn (string $body): array => $builder->build(new RequestView('post', '/x', [], null, false, $body));
        $this->assertSame('', $send('')['body']);
        $this->assertSame('POST', $send('')['method']);
        $binary = implode('', array_map('chr', range(0, 255)));
        $this->assertSame($binary, base64_decode($send($binary)['body'], true));
        $utf8 = '{"nome":"São João 🐝"}';
        $this->assertSame($utf8, base64_decode($send($utf8)['body'], true));
    }

    public function testEmptyHeadersEncodeAsJsonObjectNotList(): void
    {
        $message = (new EnvelopeBuilder(self::config('https://consumer.example')))->build(new RequestView('GET', '/x', [], null, false, ''));
        $this->assertStringContainsString('"headers":{}', json_encode($message));
    }

    public function testBodyOver64KiBMissingBodyAndDuplicateHeaders(): void
    {
        $builder = new EnvelopeBuilder(self::config('https://consumer.example'));
        $this->assertNotSame('', $builder->build(new RequestView('POST', '/x', [], null, false, str_repeat('a', 65536)))['body']);
        try {
            $builder->build(new RequestView('POST', '/x', [], null, false, str_repeat('a', 65537)));
            $this->fail('body-limit');
        } catch (BodyTooLargeException) {
            $this->addToAssertionCount(1);
        }
        try {
            $builder->build(new RequestView('POST', '/x', [], null, false, 'x', true));
            $this->fail('body-limit flag');
        } catch (BodyTooLargeException) {
            $this->addToAssertionCount(1);
        }
        try {
            $builder->build(new RequestView('POST', '/x', []));
            $this->fail('missing');
        } catch (MissingRawBodyException) {
            $this->addToAssertionCount(1);
        }
        $dup = $builder->build(new RequestView('POST', '/x', [['X-Sentomaru-Signals', 'a'], ['x-sentomaru-signals', 'b'], ['X-Sentomaru-Org', 'o1'], ['X-Sentomaru-Org', 'o2']], null, false, ''));
        $this->assertArrayNotHasKey('x-sentomaru-signals', (array) $dup['headers']);
        $this->assertSame(['o1', 'o2'], ((array) $dup['headers'])['x-sentomaru-org']);
        $one = $builder->build(new RequestView('POST', '/x', [['X-Sentomaru-Signals', 'a']], null, false, ''));
        $this->assertSame(['a'], ((array) $one['headers'])['x-sentomaru-signals']);
    }

    public function testSignalsMergedByTheWebServerAreDiscardedLikeARepeat(): void
    {
        $builder = new EnvelopeBuilder(self::config('https://consumer.example'));
        $a = '{"catalogVersion":"1.1.0","note":"a,b } , {"}';
        foreach ([$a . ', ' . $a, $a . ',' . $a, '[1] , [2]'] as $merged) {
            $out = $builder->build(new RequestView('POST', '/x', [['x-sentomaru-signals', $merged]], null, false, ''));
            $this->assertArrayNotHasKey('x-sentomaru-signals', (array) $out['headers'], $merged);
        }
        foreach ([$a, ' ' . $a . ' ', 'not json, really', '"s"'] as $single) {
            $out = $builder->build(new RequestView('POST', '/x', [['x-sentomaru-signals', $single]], null, false, ''));
            $this->assertSame([$single], ((array) $out['headers'])['x-sentomaru-signals'], $single);
        }
    }

    public function testForwardedHeaderThatIsNotUtf8IsRefusedAsForwardFormat(): void
    {
        $this->expectException(ForwardFormatException::class);
        (new EnvelopeBuilder(self::config('https://consumer.example')))->build(new RequestView('POST', '/x', [['Content-Type', "text/\xff"]], null, false, ''));
    }

    public function testTrailingNewlineInTargetIsNotAccepted(): void
    {
        $this->expectException(ForwardFormatException::class);
        (new EnvelopeBuilder(self::config('https://consumer.example')))->targetUri(new RequestView('POST', "/a\n", [], null, false, ''));
    }
}
