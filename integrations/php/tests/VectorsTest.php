<?php

declare(strict_types=1);

// Camadas B (decisão), C (configuração), E (@target-uri e negativos) e a ligação de token: dados neutros em
// contracts/sdk/server-adapter-vectors-v1.json, os mesmos que os demais portes leem.

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\Config;
use Sentomaru\Adapter\ConfigException;
use Sentomaru\Adapter\EnvelopeBuilder;
use Sentomaru\Adapter\ForwardFormatException;
use Sentomaru\Adapter\Notices;
use Sentomaru\Adapter\Pipeline;
use Sentomaru\Adapter\Route;
use Sentomaru\Adapter\TokenBinding;
use Sentomaru\Adapter\Tests\Support\FakeClient;
use Sentomaru\Adapter\Tests\Support\Fixtures;
use Sentomaru\Adapter\Tests\Support\RecordingLogger;

final class VectorsTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function vectors(): array
    {
        static $v = null;

        return $v ??= Fixtures::serverVectors();
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function decisions(): array
    {
        $out = [];
        foreach (self::vectors()['decisions'] as $v) {
            $out[$v['id']] = [$v];
        }

        return $out;
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function configs(): array
    {
        $out = [];
        foreach (self::vectors()['config'] as $v) {
            $out[$v['id']] = [$v];
        }

        return $out;
    }

    /** @return array<string, array{0: array<string, mixed>}> */
    public static function targets(): array
    {
        $out = [];
        foreach (self::vectors()['targets'] as $v) {
            $out[$v['id']] = [$v];
        }

        return $out;
    }

    /** @param array<string, mixed> $overrides */
    private static function config(array $overrides, RecordingLogger $logger): Config
    {
        $bypass = $overrides['bypassValidation'] ?? null;
        $handler = $overrides['challengeHandler'] ?? null;
        unset($overrides['bypassValidation'], $overrides['challengeHandler']);
        $handlers = [
            'proceed' => static fn (): string => 'proceed',
            'refuse' => static fn (): string => 'refuse',
            'throw' => static function (): never {
                throw new \RuntimeException('hook boom');
            },
        ];
        $input = array_merge(self::vectors()['base'], $overrides, ['logger' => $logger]);
        if ($handler !== null) {
            $input['challengeHandler'] = $handlers[$handler];
        }
        $config = Config::fromArray($input);

        return $bypass !== null ? $config->withOverridesUnvalidated($bypass) : $config;
    }

    /** @param array<string, mixed> $v */
    #[DataProvider('decisions')]
    public function testDecisionTable(array $v): void
    {
        $logger = new RecordingLogger();
        $config = self::config($v['config'] ?? [], $logger);
        $client = array_key_exists('evaluate', $v) ? new FakeClient($v['evaluate']) : new FakeClient();
        $pipeline = new Pipeline($config, $client, new Notices());
        $decision = $pipeline->decide(Fixtures::request($v['request'] ?? []), Route::fromArray($v['route']), $v['principal'] ?? null);

        $this->assertSame($v['expect']['kind'], $decision->kind);
        if ($v['expect']['kind'] === 'proceed') {
            $this->assertSame($v['expect']['reason'], $decision->reason);
        } else {
            $this->assertSame($v['expect']['status'], $decision->statusCode);
            $this->assertSame(Fixtures::canon($v['expect']['error']), Fixtures::canon($decision->error));
        }
        if (isset($v['expect']['evaluationHas'])) {
            $this->assertNotEmpty($decision->evaluation[$v['expect']['evaluationHas']] ?? null, 'o recibo segue como campo opaco');
        }
        // Nunca vazam: Authorization, Cookie, token de workload, sujeito.
        $everything = $logger->text() . json_encode($client->evaluations);
        foreach (['user-secret-token', 'session=secret', self::vectors()['base']['workloadToken']] as $secret) {
            $this->assertStringNotContainsString($secret, $everything, "vazou {$secret}");
        }
        $this->assertStringNotContainsString('user-1', $logger->text(), 'o sujeito não vai a log');
        // Sentomaru só é chamado quando há o que avaliar, e no máximo uma vez.
        $this->assertLessThanOrEqual(1, count($client->evaluations));
        foreach ($client->evaluations as $call) {
            $this->assertSame($v['route']['operation'], $call['operation'], 'a operação é a da rota');
            $this->assertSame(['body', 'headers', 'method', 'uri'], $this->sortedKeys($call['request']));
            $headers = (array) $call['request']['headers'];
            $this->assertArrayNotHasKey('authorization', $headers);
            $this->assertArrayNotHasKey('cookie', $headers);
        }
    }

    /** @param array<string, mixed> $array @return list<string> */
    private function sortedKeys(array $array): array
    {
        $keys = array_keys($array);
        sort($keys);

        return $keys;
    }

    public function testNoProofNoCallerNoBodyNeverCallTheServer(): void
    {
        foreach (['proof-absent', 'proof-only-signature', 'proof-blank', 'no-principal', 'principal-reserved-anonymous', 'evaluation-forward-format', 'evaluation-body-limit'] as $id) {
            $v = self::decisions()[$id][0];
            $client = new FakeClient(['ok' => true, 'value' => []]);
            (new Pipeline(self::config($v['config'] ?? [], new RecordingLogger()), $client))
                ->decide(Fixtures::request($v['request'] ?? []), Route::fromArray($v['route']), $v['principal'] ?? null);
            $this->assertCount(0, $client->evaluations, $id);
        }
    }

    public function testWithoutClientTheProtectedOperationIs503(): void
    {
        $decision = (new Pipeline(self::config([], new RecordingLogger()), null))
            ->decide(Fixtures::request(), new Route('submit'), ['sub' => 'u', 'tenant' => 't']);
        $this->assertSame(503, $decision->statusCode);
        $this->assertSame('integrity-unavailable', $decision->error['code']);
    }

    public function testSignalsTokenBindingAndScopeFollowTheEvaluationCall(): void
    {
        $ok = ['ok' => true, 'value' => ['proofStatus' => 'valid', 'policyStatus' => 'e', 'recommendedAction' => 'allow']];
        $client = new FakeClient($ok);
        $config = self::config(['tokenBindingIdpIssuer' => 'https://idp.example'], new RecordingLogger());
        (new Pipeline($config, $client))->decide(
            Fixtures::request(['headers' => [['X-Sentomaru-Signals', '{"a":1}'], ['X-Sentomaru-Signals', '{"a":2}'], ['X-Sentomaru-Operation', 'ignored-header']]]),
            new Route('submit'),
            ['sub' => 'user-1', 'tenant' => 'tenant-1', 'sid' => 'sid-1'],
        );
        $sent = $client->evaluations[0];
        $this->assertSame(TokenBinding::compute('org-a', 'app-a', 'https://idp.example', 'user-1', 'sid-1'), $sent['externalTokenBindingHash']);
        $this->assertSame(['subject' => 'user-1', 'tenant' => 'tenant-1'], $sent['context']);
        $this->assertArrayNotHasKey('x-sentomaru-signals', (array) $sent['request']['headers'], 'dois valores de sinais são descartados');
        $this->assertSame('submit', $sent['operation'], 'a operação vem da rota, não do cabeçalho');
    }

    public function testTokenBindingAbsentWhenIdpMissingOrClaimsMissing(): void
    {
        $ok = ['ok' => true, 'value' => ['proofStatus' => 'valid', 'policyStatus' => 'e', 'recommendedAction' => 'allow']];
        foreach ([[null, ['sub' => 'u', 'tenant' => 't', 'sid' => 's']], ['https://idp.example', ['sub' => 'u', 'tenant' => 't']]] as [$issuer, $principal]) {
            $client = new FakeClient($ok);
            (new Pipeline(self::config(['tokenBindingIdpIssuer' => $issuer], new RecordingLogger()), $client))
                ->decide(Fixtures::request(), new Route('submit'), $principal);
            $this->assertArrayNotHasKey('externalTokenBindingHash', $client->evaluations[0]);
        }
    }

    public function testStepUpHandlerIsCalledOnceWithContext(): void
    {
        $calls = 0;
        $client = new FakeClient(['ok' => true, 'value' => ['proofStatus' => 'valid', 'policyStatus' => 'e', 'recommendedAction' => 'challenge', 'challengeKind' => 'step_up', 'reasonCodes' => ['r1']]]);
        $config = self::config([], new RecordingLogger())->withOverridesUnvalidated(['challengeHandler' => function (array $ctx) use (&$calls): string {
            ++$calls;
            $this->assertSame('submit', $ctx['operation']);
            $this->assertSame(['r1'], $ctx['reasonCodes']);

            return 'proceed';
        }]);
        $decision = (new Pipeline($config, $client))->decide(Fixtures::request(), new Route('submit'), ['sub' => 'u', 'tenant' => 't']);
        $this->assertSame('step_up_proceeded', $decision->reason);
        $this->assertSame(1, $calls);
    }

    public function testDecisionMetricCarriesOnlyOperationOutcomeStatusAndCode(): void
    {
        $seen = [];
        $config = self::config([], new RecordingLogger())->withOverridesUnvalidated(['onDecision' => function (array $e) use (&$seen): void {
            $seen[] = $e;
        }]);
        (new Pipeline($config, null))->decide(Fixtures::request(['proof' => 'none']), new Route('submit'), null);
        $this->assertSame([['operation' => 'submit', 'outcome' => 'refused', 'status' => 503, 'code' => 'integrity-unavailable']], $seen);
    }

    public function testLocalRefusalMetricCountsByClosedCode(): void
    {
        $seen = [];
        $config = self::config([], new RecordingLogger())->withOverridesUnvalidated(['onDecision' => function (array $e) use (&$seen): void {
            $seen[] = $e;
        }]);
        $principal = ['sub' => 'u-secreto', 'tenant' => 't-secreto'];
        $never = new FakeClient();
        (new Pipeline($config, $never))->decide(Fixtures::request(['proof' => 'none']), new Route('submit'), $principal);
        $this->assertSame([], $never->evaluations);
        $allow = new FakeClient(['ok' => true, 'value' => ['proofStatus' => 'valid', 'policyStatus' => 'e', 'recommendedAction' => 'allow']]);
        (new Pipeline($config, $allow))->decide(Fixtures::request(), new Route('submit'), $principal);
        $unknown = new FakeClient(['ok' => false, 'status' => 403, 'code' => 'codigo-novo-do-servidor']);
        (new Pipeline($config, $unknown))->decide(Fixtures::request(), new Route('submit'), $principal);
        $deny = new FakeClient(['ok' => true, 'value' => ['proofStatus' => 'valid', 'policyStatus' => 'e', 'recommendedAction' => 'deny', 'reasonCodes' => ['u-secreto']]]);
        (new Pipeline($config, $deny))->decide(Fixtures::request(), new Route('submit'), $principal);

        $this->assertSame([
            ['operation' => 'submit', 'outcome' => 'refused', 'status' => 401, 'code' => 'proof-required'],
            ['operation' => 'submit', 'outcome' => 'verified', 'status' => 200, 'code' => null],
            ['operation' => 'submit', 'outcome' => 'refused', 'status' => 403, 'code' => 'other'],
            ['operation' => 'submit', 'outcome' => 'refused', 'status' => 403, 'code' => 'other'],
        ], $seen);
        $this->assertStringNotContainsString('secreto', (string) json_encode($seen));

        $broken = self::config([], new RecordingLogger())->withOverridesUnvalidated(['onDecision' => function (array $e): void {
            throw new \RuntimeException('metric');
        }]);
        $decision = (new Pipeline($broken, $never))->decide(Fixtures::request(['proof' => 'none']), new Route('submit'), $principal);
        $this->assertSame([401, 'proof-required'], [$decision->statusCode, $decision->error['code'] ?? null]);
    }

    /** @param array<string, mixed> $v */
    #[DataProvider('configs')]
    public function testConfiguration(array $v): void
    {
        $input = array_merge(self::vectors()['base'], $v['input'], ['logger' => new RecordingLogger()]);
        if ($v['ok'] ?? false) {
            $this->assertInstanceOf(Config::class, Config::fromArray($input));

            return;
        }
        try {
            Config::fromArray($input);
            $this->fail('a configuração deveria ser recusada');
        } catch (ConfigException $e) {
            $joined = implode(' | ', $e->errors);
            $this->assertStringContainsString($v['error'], $joined);
        }
    }

    public function testEnvironmentIsNeverInferredFromTheProcess(): void
    {
        putenv('APP_ENV=development');
        putenv('NODE_ENV=development');
        try {
            $this->expectException(ConfigException::class);
            Config::fromArray(array_merge(self::vectors()['base'], ['failOpen' => true, 'logger' => new RecordingLogger()]));
        } finally {
            putenv('APP_ENV');
            putenv('NODE_ENV');
        }
    }

    public function testDefaultEnvironmentIsProduction(): void
    {
        $this->assertSame('production', Config::fromArray(array_merge(self::vectors()['base'], ['logger' => new RecordingLogger()]))->environment);
    }

    public function testAcknowledgedKillSwitchInProductionIsLoggedAsError(): void
    {
        $logger = new RecordingLogger();
        Config::fromArray(array_merge(self::vectors()['base'], ['enabled' => false, 'disabledAcknowledged' => true, 'logger' => $logger]));
        $this->assertMatchesRegularExpression('/^error: .*DESABILITADO/m', $logger->text());
    }

    public function testAllConfigurationErrorsAreReportedAtOnce(): void
    {
        try {
            Config::fromArray(['environment' => 'production', 'failOpen' => true, 'allowAnonymousContext' => true]);
            $this->fail('should throw');
        } catch (ConfigException $e) {
            $this->assertGreaterThanOrEqual(5, count($e->errors));
        }
    }

    public function testNonBooleanFlagsAreRefusedNotCoerced(): void
    {
        foreach (['failOpen' => 'false', 'enabled' => 0, 'allowAnonymousContext' => 'no'] as $key => $value) {
            try {
                Config::fromArray(array_merge(self::vectors()['base'], [$key => $value, 'logger' => new RecordingLogger()]));
                $this->fail("{$key} should be refused");
            } catch (ConfigException $e) {
                $this->assertStringContainsString($key, implode('|', $e->errors));
            }
        }
    }

    /** @param array<string, mixed> $v */
    #[DataProvider('targets')]
    public function testTargetUri(array $v): void
    {
        $config = Config::fromArray(array_merge(self::vectors()['base'], $v['config'] ?? [], ['logger' => new RecordingLogger()]));
        $pairs = [];
        if (isset($v['request']['host'])) {
            $pairs[] = ['Host', $v['request']['host']];
        }
        foreach ($v['request']['headers'] ?? [] as $name => $value) {
            foreach ((array) $value as $item) {
                $pairs[] = [$name, $item];
            }
        }
        $request = new \Sentomaru\Adapter\RequestView('POST', $v['request']['url'], $pairs, $v['request']['remoteAddress'] ?? null, (bool) ($v['request']['encrypted'] ?? false), '');
        $builder = new EnvelopeBuilder($config);
        if (isset($v['expect']['error'])) {
            $this->expectException(ForwardFormatException::class);
            $builder->targetUri($request, $v['routeOverride'] ?? null);

            return;
        }
        $this->assertSame($v['expect']['uri'], $builder->targetUri($request, $v['routeOverride'] ?? null));
    }

    public function testTokenBindingVectors(): void
    {
        foreach (self::vectors()['tokenBinding'] as $v) {
            $this->assertSame($v['expect'], TokenBinding::compute($v['org'], $v['app'], $v['idpIssuer'], $v['sub'], $v['tokenIdentifier']));
        }
    }
}
