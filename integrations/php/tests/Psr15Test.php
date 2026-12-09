<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests;

use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\ServerRequest;
use PHPUnit\Framework\TestCase;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sentomaru\Adapter\Config;
use Sentomaru\Adapter\Psr15\SentomaruMiddleware;
use Sentomaru\Adapter\Route;
use Sentomaru\Adapter\Sentomaru;
use Sentomaru\Adapter\Tests\Support\FakeClient;
use Sentomaru\Adapter\Tests\Support\Fixtures;
use Sentomaru\Adapter\Tests\Support\ForwardOnlyStream;
use Sentomaru\Adapter\Tests\Support\RecordingLogger;

final class Psr15Test extends TestCase
{
    private Psr17Factory $factory;
    private RecordingLogger $logger;

    protected function setUp(): void
    {
        $this->factory = new Psr17Factory();
        $this->logger = new RecordingLogger();
    }

    /** @param array<string, mixed> $evaluation */
    private function sentomaru(FakeClient $client): Sentomaru
    {
        return Sentomaru::create(array_merge(Fixtures::serverVectors()['base'], ['environment' => 'development', 'logger' => $this->logger, 'client' => $client]));
    }

    private static function allow(array $extra = []): array
    {
        return ['ok' => true, 'value' => array_merge(['proofStatus' => 'valid', 'policyStatus' => 'evaluated', 'recommendedAction' => 'allow', 'installationId' => '6f1c2d3e-0000-4000-8000-000000000001'], $extra)];
    }

    /** @param array<string, string> $headers */
    private function request(string $body = '{"a":1}', array $headers = [], ?string $uri = null, array $server = [], mixed $stream = null): ServerRequestInterface
    {
        return (new ServerRequest(
            'POST',
            $uri ?? 'https://consumer.example/orders/1?x=1',
            array_merge(['Signature-Input' => 'sig1=("@method");created=1', 'Signature' => 'sig1=:AAAA:', 'Content-Type' => 'application/json', 'Authorization' => 'Bearer end-user'], $headers),
            $stream ?? $body,
            '1.1',
            $server,
        ))->withAttribute(SentomaruMiddleware::PRINCIPAL_ATTRIBUTE, ['sub' => 'user-1', 'tenant' => 'tenant-1']);
    }

    private function handler(int $status = 200, ?\Closure $inspect = null): RequestHandlerInterface
    {
        $factory = $this->factory;

        return new class($factory, $status, $inspect) implements RequestHandlerInterface {
            public ?ServerRequestInterface $seen = null;

            public function __construct(private Psr17Factory $f, private int $status, private ?\Closure $inspect)
            {
            }

            public function handle(ServerRequestInterface $request): ResponseInterface
            {
                $this->seen = $request;
                if ($this->inspect !== null) {
                    ($this->inspect)($request);
                }

                return $this->f->createResponse($this->status);
            }
        };
    }

    public function testProceedsSetsTheDecisionAttributeAndHandsTheSameBodyDownstream(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        $handler = $this->handler();
        $response = $mw->process($this->request(), $handler);
        $this->assertSame(200, $response->getStatusCode());
        $decision = SentomaruMiddleware::decisionOf($handler->seen);
        $this->assertSame('verified', $decision?->reason);
        $this->assertSame('{"a":1}', (string) $handler->seen->getBody());
        $sent = $client->evaluations[0]['request'];
        $this->assertSame('https://consumer.example/orders/1?x=1', $sent['uri']);
        $this->assertSame(base64_encode('{"a":1}'), $sent['body']);
        $names = array_keys((array) $sent['headers']);
        sort($names);
        $this->assertSame(['content-type', 'signature', 'signature-input'], $names);
        $this->assertArrayNotHasKey('authorization', (array) $sent['headers']);
    }

    /** #507: x-sentomaru-location chega à avaliação byte a byte (presente, ausente, malformado) e nunca ao log. */
    public function testLocationHeaderIsForwardedUnchangedAndNeverLogged(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        $declared = '{"latitude": -23.5505,"longitude":-46.6333 , "accuracy":12.0}';
        $malformed = 'nao-e-json;;';
        $mw->process($this->request('{"a":1}', ['X-Sentomaru-Location' => $declared]), $this->handler());
        $mw->process($this->request(), $this->handler());
        $mw->process($this->request('{"a":1}', ['X-Sentomaru-Location' => $malformed]), $this->handler());
        $this->assertCount(3, $client->evaluations);
        $headers = array_map(static fn (array $e): array => (array) $e['request']['headers'], $client->evaluations);
        $this->assertSame([$declared], $headers[0]['x-sentomaru-location']);
        $this->assertArrayNotHasKey('x-sentomaru-location', $headers[1], 'ausente: o adaptador não inventa');
        $this->assertSame([$malformed], $headers[2]['x-sentomaru-location']);
        $this->assertStringNotContainsString('-23.5505', $this->logger->text());
        $this->assertStringNotContainsString('nao-e-json', $this->logger->text());
    }

    public function testRefusalIsAJsonResponseWithTheDecisionStatus(): void
    {
        $client = new FakeClient(self::allow(['recommendedAction' => 'deny', 'reasonCodes' => ['device-untrusted']]));
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        $handler = $this->handler();
        $response = $mw->process($this->request(), $handler);
        $this->assertSame(403, $response->getStatusCode());
        $this->assertSame('application/json', $response->getHeaderLine('Content-Type'));
        $this->assertSame(['code' => 'device-untrusted'], json_decode((string) $response->getBody(), true));
        $this->assertNull($handler->seen, 'o manipulador não roda numa recusa');
    }

    public function testNoPrincipalIs403CallerContextMissing(): void
    {
        $mw = new SentomaruMiddleware($this->sentomaru(new FakeClient(self::allow())), new Route('submit'), $this->factory);
        $response = $mw->process($this->request()->withAttribute(SentomaruMiddleware::PRINCIPAL_ATTRIBUTE, null), $this->handler());
        $this->assertSame(403, $response->getStatusCode());
    }

    public function testCustomPrincipalResolverIsUsed(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory, null, static fn (ServerRequestInterface $r): array => ['sub' => 'other', 'tenant' => 'acme']);
        $mw->process($this->request()->withAttribute(SentomaruMiddleware::PRINCIPAL_ATTRIBUTE, null), $this->handler());
        $this->assertSame(['subject' => 'other', 'tenant' => 'acme'], $client->evaluations[0]['context']);
    }

    public function testTargetComesFromTheRawRequestUriNotFromTheNormalizedPsrUri(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        $mw->process($this->request('{}', [], 'https://consumer.example/orders/caf%C3%A9?q=a%20b+c', ['REQUEST_URI' => '/orders/caf%C3%A9?q=a%20b+c']), $this->handler());
        $this->assertSame('https://consumer.example/orders/caf%C3%A9?q=a%20b+c', $client->evaluations[0]['request']['uri']);
    }

    public function testHostileRequestUriIs400ForwardFormatAndTheServerIsNotCalled(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        foreach (['//evil.example/x', '/a/../b', 'http://evil.example/x', '/a b'] as $uri) {
            $response = $mw->process($this->request('{}', [], null, ['REQUEST_URI' => $uri]), $this->handler());
            $this->assertSame(400, $response->getStatusCode(), $uri);
            $this->assertSame('forward-format', json_decode((string) $response->getBody(), true)['code']);
        }
        $this->assertCount(0, $client->evaluations);
    }

    public function testForwardOnlyChunkedBodyAbove64KiBIs413WithoutReadingEverything(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory, $this->factory);
        $stream = new ForwardOnlyStream(str_repeat('a', 65537));
        $response = $mw->process($this->request('', [], null, [], $stream), $this->handler());
        $this->assertSame(413, $response->getStatusCode());
        $this->assertLessThanOrEqual(65537, $stream->tell());
        $this->assertCount(0, $client->evaluations);
    }

    public function testForwardOnlyBodyIsReplacedSoTheControllerStillReadsIt(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory, $this->factory);
        $handler = $this->handler();
        $mw->process($this->request('', [], null, [], new ForwardOnlyStream("{\"b\":2}")), $handler);
        $this->assertSame('{"b":2}', (string) $handler->seen->getBody());
        $this->assertSame(base64_encode('{"b":2}'), $client->evaluations[0]['request']['body']);
    }

    public function testForwardOnlyBodyWithoutStreamFactoryFailsClosedWith503(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        $response = $mw->process($this->request('', [], null, [], new ForwardOnlyStream('{}')), $this->handler());
        $this->assertSame(503, $response->getStatusCode());
        $this->assertCount(0, $client->evaluations);
        $this->assertStringContainsString('StreamFactory', $this->logger->text());
    }

    public function testKnownLengthAbove64KiBIsRefusedWithoutReading(): void
    {
        $client = new FakeClient(self::allow());
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        $this->assertSame(413, $mw->process($this->request(str_repeat('a', 65537)), $this->handler())->getStatusCode());
    }

    public function testOperationIdIsReleasedAfterA5xxOrAnExceptionButNotAfterSuccess(): void
    {
        $evaluation = self::allow(['operationId' => 'op-9', 'firstAdmission' => true]);
        $client = new FakeClient($evaluation);
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        $mw->process($this->request(), $this->handler(200));
        $this->assertSame([], $client->released);
        $mw->process($this->request(), $this->handler(502));
        $this->assertSame([['6f1c2d3e-0000-4000-8000-000000000001', 'op-9']], $client->released);

        $client = new FakeClient($evaluation);
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit'), $this->factory);
        try {
            $mw->process($this->request(), $this->handler(200, static function (): never {
                throw new \DomainException('handler blew up');
            }));
            $this->fail('should rethrow');
        } catch (\DomainException) {
            $this->assertCount(1, $client->released);
        }
    }

    public function testReplayedAdmissionIsNotReleased(): void
    {
        $client = new FakeClient(self::allow(['operationId' => 'op-9', 'firstAdmission' => false]));
        $mw = new SentomaruMiddleware($this->sentomaru($client), new Route('submit', allowOperationReplay: true), $this->factory);
        $mw->process($this->request(), $this->handler(500));
        $this->assertSame([], $client->released);
    }

    public function testHostFallsBackToTheUriWhenThePsrImplementationOmitsTheHostHeader(): void
    {
        $sentomaru = Sentomaru::create(array_merge(Fixtures::serverVectors()['base'], ['environment' => 'development', 'publicBaseUrl' => null, 'knownProxies' => ['10.0.0.5'], 'logger' => $this->logger, 'client' => $client = new FakeClient(self::allow())]));
        $request = (new ServerRequest('POST', 'http://api.example.com/a', ['Signature-Input' => 'sig1=("@method");created=1', 'Signature' => 'sig1=:A:'], '{}', '1.1', ['REQUEST_URI' => '/a']))
            ->withAttribute(SentomaruMiddleware::PRINCIPAL_ATTRIBUTE, ['sub' => 'u', 'tenant' => 't']);
        (new SentomaruMiddleware($sentomaru, new Route('submit'), $this->factory))->process($request, $this->handler());
        $this->assertSame('http://api.example.com/a', $client->evaluations[0]['request']['uri']);
    }

    public function testStartupRefusesAnInsecureConfigurationEvenThroughCreate(): void
    {
        $this->expectException(\Sentomaru\Adapter\ConfigException::class);
        Sentomaru::create(array_merge(Fixtures::serverVectors()['base'], ['failOpen' => true]));
    }

    public function testConfigIsFrozenAndHooksMustBeCallable(): void
    {
        $config = Config::fromArray(array_merge(Fixtures::serverVectors()['base'], ['logger' => $this->logger]));
        $this->expectException(\Error::class);
        $config->failOpen = true; // @phpstan-ignore-line
    }
}
