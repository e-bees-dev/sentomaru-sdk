<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Chamadas HTTP do Shield Web (`web/*`) e a avaliação de Fraud do login web. Mesmas rotas dos clientes .NET e Node. Usa o `Transport` do
 * pacote (sem redirecionamentos, TLS verificado, prazo por chamada). Falha de rede nunca lança: o resultado vem com `status` 0.
 * As respostas são entregues como vieram; o Shield Web é consultivo.
 */
final class WebShieldClient
{
    private const MAX_RESPONSE_BYTES = 1048576;

    private readonly string $base;

    /** @param array<string, string> $operationResilience operação => "fail-closed" (o padrão é aberto) */
    public function __construct(
        string $baseAddress,
        string $org,
        string $app,
        string $env,
        private readonly string $workloadToken,
        private readonly bool $acceptEnforce = false,
        private readonly array $operationResilience = [],
        private readonly int $timeoutMs = 3000,
        private readonly Transport $transport = new CurlTransport(),
    ) {
        if ($baseAddress === '' || $org === '' || $app === '' || $env === '' || $workloadToken === '') {
            throw new \InvalidArgumentException('baseAddress, org, app, env e workloadToken são obrigatórios.');
        }
        $this->base = rtrim($baseAddress, '/') . '/v1/' . rawurlencode($org) . '/' . rawurlencode($app) . '/' . rawurlencode($env);
    }

    /** @return array{status: int, data: ?array<mixed>} */
    public function relayCspReport(string $rawReport, string $contentType = 'application/csp-report'): array
    {
        return $this->send('POST', '/web/csp-reports', $rawReport, ['Content-Type' => $contentType]);
    }

    /**
     * @param list<array<string, mixed>> $signals
     * @return array{outcome: string, status: int, requiresStepUp: bool, failClosedTriggered: bool, response: ?array<mixed>}
     */
    public function evaluateWebPolicy(string $operation, array $signals): array
    {
        $failClosed = WebShieldSupport::isFailClosed($this->operationResilience, $operation);
        $r = $this->postJson('/web/evaluations', ['operation' => $operation, 'signals' => $signals],
            $this->acceptEnforce ? ['Sentomaru-Web-Contract' => '2'] : []);
        if ($r['status'] < 200 || $r['status'] >= 300 || $r['data'] === null) {
            return ['outcome' => $r['status'] > 0 ? 'http_error' : 'error', 'status' => $r['status'], 'requiresStepUp' => $failClosed,
                'failClosedTriggered' => $failClosed, 'response' => null];
        }
        $enforced = WebShieldSupport::isEnforcedAnswer($r['data']);
        if (!WebShieldSupport::isAdvisoryAnswer($r['data']) && !($this->acceptEnforce && $enforced)) {
            return ['outcome' => 'invalid_response', 'status' => 502, 'requiresStepUp' => $failClosed,
                'failClosedTriggered' => $failClosed, 'response' => null];
        }

        return ['outcome' => $enforced ? 'enforced' : '200', 'status' => $r['status'], 'requiresStepUp' => $enforced,
            'failClosedTriggered' => false, 'response' => $r['data']];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status: int, data: ?array<mixed>}
     */
    public function registerWebSessionKey(array $payload): array
    {
        return $this->postJson('/web/session-keys', $payload);
    }

    /** @return array{status: int, data: ?array<mixed>} */
    public function deleteWebSessionKey(string $sessionRef): array
    {
        if ($sessionRef === '' || $sessionRef === '.' || $sessionRef === '..') {
            throw new \InvalidArgumentException('sessionRef é obrigatório.');
        }

        return $this->send('DELETE', '/web/session-keys/' . rawurlencode($sessionRef), null, []);
    }

    /** @return array{status: int, data: ?array<mixed>} */
    public function issueWebSessionNonce(string $sessionRef): array
    {
        return $this->postJson('/web/session-nonces', ['sessionRef' => $sessionRef]);
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status: int, data: ?array<mixed>}
     */
    public function checkWebSessionProof(array $payload): array
    {
        return $this->postJson('/web/session-proofs', $payload);
    }

    /**
     * `$challengeResult` and `$antiAtoSignals` (#608, porte #635) go in `webSignals`; the Anti-ATO members pass through
     * {@see WebAntiAto::webSignals()}, so a null or non-boolean member is never sent.
     *
     * @param array<string, mixed>|null $antiAtoSignals
     * @return array{status: int, data: ?array<mixed>}
     */
    public function reportWebLoginFraud(string $subjectId, string $operation, string $subjectLabel = '', string $tenantId = '', string $browserClass = 'web',
        string $challengeResult = '', ?array $antiAtoSignals = null): array
    {
        $body = [
            'deviceId' => WebShieldSupport::webDeviceId($tenantId, $subjectId, $browserClass),
            'subjectId' => $subjectId,
            'context' => ['platform' => 'web', 'operation' => $operation],
        ];
        if (trim($subjectLabel) !== '') {
            $body['subjectLabel'] = trim($subjectLabel);
        }
        $webSignals = $challengeResult !== '' ? ['challengeResult' => $challengeResult] : [];
        $webSignals += WebAntiAto::webSignals($antiAtoSignals) ?? [];
        if ($webSignals !== []) {
            $body['webSignals'] = $webSignals;
        }

        return $this->postJson('/fraud/evaluate', $body);
    }

    /**
     * @param array<string, mixed> $payload
     * @param array<string, string> $extra
     * @return array{status: int, data: ?array<mixed>}
     */
    private function postJson(string $path, array $payload, array $extra = []): array
    {
        return $this->send('POST', $path, json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES),
            ['Content-Type' => 'application/json'] + $extra);
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, data: ?array<mixed>}
     */
    private function send(string $method, string $path, ?string $body, array $headers): array
    {
        $headers = ['Authorization' => 'Bearer ' . $this->workloadToken, 'Accept' => 'application/json'] + $headers;
        try {
            $response = $this->transport->send($method, $this->base . $path, $headers, $body, $this->timeoutMs, self::MAX_RESPONSE_BYTES);
        } catch (TransportException) {
            return ['status' => 0, 'data' => null];
        }
        $data = $response->truncated ? null : json_decode($response->body, true);

        return ['status' => $response->status, 'data' => is_array($data) ? $data : null];
    }
}
