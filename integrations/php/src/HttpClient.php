<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Cliente HTTP do serviço privado do Sentomaru. Nunca fabrica um allow: uma indisponibilidade volta como falha (503) e só o pipeline pode
 * aplicar failOpen (development). Redirecionamentos viram falha 503: o token de workload nunca segue um Location.
 */
final class HttpClient implements SentomaruClient
{
    private const MAX_RESPONSE_BYTES = 1024 * 1024;
    private const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z/i';
    private const NIL_UUID = '00000000-0000-0000-0000-000000000000';
    private const STATUS_CODES = [
        400 => 'request-format', 401 => 'workload-required', 403 => 'workload-scope', 404 => 'route-format', 409 => 'replay',
        422 => 'hardware-not-proven', 429 => 'rate-limited', 503 => 'store-unavailable',
    ];

    public function __construct(private readonly Config $config, private readonly Transport $transport = new CurlTransport())
    {
        if ($config->baseAddress === null) {
            throw new \InvalidArgumentException('baseAddress é obrigatório para o cliente HTTP.');
        }
    }

    /** Retry-After como segundos (delta ou data HTTP), 1..86400; null quando ausente, passado ou ilegível. */
    public static function parseRetryAfter(?string $value, ?float $now = null): ?int
    {
        if ($value === null) {
            return null;
        }
        $text = trim($value);
        if ($text === '') {
            return null;
        }
        if (preg_match('/^\d+\z/', $text) === 1) {
            $seconds = (float) $text;
        } else {
            $at = strtotime($text);
            if ($at === false) {
                return null;
            }
            $seconds = $at - ($now ?? microtime(true));
        }
        if (!($seconds >= 0)) {
            return null;
        }

        return (int) min(86400, max(1, ceil($seconds)));
    }

    public function evaluate(array $request): ClientResult
    {
        return $this->call('evaluations', 'evaluations', 'POST', $request, $this->config->timeoutMs, function (TransportResponse $r): ClientResult {
            $parsed = $this->parse($r->body);
            if ($parsed === null || !Text::isText($parsed['proofStatus'] ?? null) || !Text::isText($parsed['policyStatus'] ?? null)
                || !Text::isText($parsed['recommendedAction'] ?? null)) {
                return ClientResult::fail(500, 'internal-error');
            }

            return ClientResult::ok($parsed, $r->status);
        });
    }

    public function issueChallenge(array $request): ClientResult
    {
        return $this->call('challenges', 'challenges', 'POST', $request, $this->config->timeoutMs, $this->shaped('challenge', 'challenges'));
    }

    public function completeEnrollment(array $envelope): ClientResult
    {
        return $this->call('installations', 'installations', 'POST', $envelope, $this->config->enrollmentTimeoutMs, $this->shaped('enrollment', 'installations'));
    }

    public function renewSession(array $envelope): ClientResult
    {
        return $this->call('sessions', 'sessions', 'POST', $envelope, $this->config->timeoutMs, $this->shaped('renewal', 'sessions'));
    }

    public function releaseOperation(string $installationId, string $operationId): ClientResult
    {
        return $this->call(
            'operations/release',
            'installations/' . rawurlencode($installationId) . '/operations/' . rawurlencode($operationId) . '/release',
            'POST',
            null,
            $this->config->timeoutMs,
            static fn (TransportResponse $r): ClientResult => ClientResult::ok(true, $r->status),
        );
    }

    /** Executa uma chamada; qualquer exceção vira falha tipada (503 transitória, 500 inesperada), nunca um allow. */
    private function call(string $what, string $endpoint, string $method, mixed $payload, int $timeoutMs, \Closure $onSuccess): ClientResult
    {
        $log = $this->config->logger;
        try {
            $headers = ['Authorization' => 'Bearer ' . $this->config->workloadToken, 'Accept' => 'application/json'];
            $body = null;
            if ($payload !== null) {
                $headers['Content-Type'] = 'application/json';
                $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR | JSON_PRESERVE_ZERO_FRACTION);
            } else {
                $body = '';
            }
            $url = $this->config->baseAddress . $this->config->scopedPath($endpoint);
            try {
                $response = $this->transport->send($method, $url, $headers, $body, $timeoutMs, self::MAX_RESPONSE_BYTES);
            } catch (TransportException $e) {
                $log->warn("Sentomaru indisponível em {$what}: " . $e->getMessage());

                return ClientResult::fail(503, 'store-unavailable');
            }
            if ($response->status >= 300 && $response->status < 400) {
                $log->warn("Sentomaru indisponível em {$what}: redirecionamento recusado.");

                return ClientResult::fail(503, 'store-unavailable');
            }
            if ($response->status >= 200 && $response->status < 300) {
                if ($response->truncated) {
                    $log->error("Erro inesperado em {$what}: response too large");

                    return ClientResult::fail(500, 'internal-error');
                }

                return $onSuccess($response);
            }

            return $this->errorOf($response);
        } catch (\Throwable $e) {
            $log->error("Erro inesperado em {$what}: " . $e::class);

            return ClientResult::fail(500, 'internal-error');
        }
    }

    private function errorOf(TransportResponse $response): ClientResult
    {
        $code = null;
        $reason = null;
        if (!$response->truncated) {
            $parsed = $this->parse($response->body);
            if ($parsed !== null && Text::isText($parsed['code'] ?? null)) {
                $code = $parsed['code'];
                $reason = is_string($parsed['attestationReason'] ?? null) ? $parsed['attestationReason'] : null;
            }
        }

        return ClientResult::fail(
            $response->status,
            $code ?? self::STATUS_CODES[$response->status] ?? 'internal-error',
            $reason,
            self::parseRetryAfter($response->headers['retry-after'] ?? null),
        );
    }

    /** @return array<string, mixed>|null objeto JSON como array associativo; null para qualquer outra coisa */
    private function parse(string $text): ?array
    {
        try {
            $value = json_decode($text, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        return is_array($value) && $value !== [] && !array_is_list($value) ? $value : null;
    }

    private function shaped(string $shape, string $what): \Closure
    {
        return function (TransportResponse $response) use ($shape, $what): ClientResult {
            $parsed = $this->parse($response->body);
            if ($parsed === null || !$this->validShape($shape, $parsed)) {
                $this->config->logger->error("Resposta inválida do Sentomaru em {$what} (campos ausentes ou fora do contrato).");

                return ClientResult::fail(502, 'invalid-response');
            }
            $fields = match ($shape) {
                'challenge' => ['challengeId', 'challenge', 'attestationChallenge', 'expiresAt'],
                'enrollment' => ['installationId', 'sessionId', 'keyId', 'subject', 'tenant', 'hardwareStatus', 'attestationStatus', 'attestationReason', 'hardwareLevel'],
                default => ['installationId', 'keyId', 'sessionId', 'expiresAt', 'ttlSeconds', 'chainExpiresAt'],
            };

            return ClientResult::ok(array_intersect_key($parsed, array_flip($fields)), $response->status);
        };
    }

    /** @param array<string, mixed> $v */
    private function validShape(string $shape, array $v): bool
    {
        return match ($shape) {
            'challenge' => Text::isText($v['challenge'] ?? null) || Text::isText($v['attestationChallenge'] ?? null) || $this->isUuid($v['challengeId'] ?? null),
            'enrollment' => $this->isUuid($v['installationId'] ?? null) && $this->isUuid($v['sessionId'] ?? null) && $this->isUuid($v['keyId'] ?? null)
                && Text::isText($v['hardwareStatus'] ?? null) && in_array($v['attestationStatus'] ?? null, ['notEvaluated', 'verified', 'untrusted'], true),
            default => $this->isUuid($v['installationId'] ?? null) && $this->isUuid($v['keyId'] ?? null) && $this->isUuid($v['sessionId'] ?? null)
                && is_int($v['ttlSeconds'] ?? null) && $v['ttlSeconds'] >= 1 && $v['ttlSeconds'] <= 86400,
        };
    }

    private function isUuid(mixed $value): bool
    {
        return is_string($value) && preg_match(self::UUID, $value) === 1 && $value !== self::NIL_UUID;
    }
}
