<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Rotas que o app chama no backend do consumidor, que repassa ao Sentomaru (inscrição só por envelope). Neutro de framework: cada função
 * recebe a requisição neutra e devolve um RelayResponse. Kill switch (503 `sentomaru-disabled`) e escopo (404 `sentomaru-env-unknown`)
 * valem sem chamar o Sentomaru.
 */
final class Relay
{
    private const CODE_SHAPE = '/^[a-z0-9][a-z0-9_-]{0,63}\z/';
    // 403 que a requisição do app causou (e o app precisa ver); qualquer outro 401/403 é a credencial deste backend.
    private const SESSION_REFUSALS = ['session-unavailable', 'session-expired', 'operation-context', 'enrollment-context', 'installation-suspended'];

    public function __construct(private readonly Config $config, private readonly SentomaruClient $client)
    {
    }

    /**
     * Mapa de erros do repasse: 2xx devolve o valor tipado; 400/409/413/422/429 com o código (o problema é a requisição do app); 401 só
     * `proof-invalid`/`challenge-invalid`; 403 só as recusas de sessão; qualquer outro 4xx é credencial, escopo ou direito DESTE backend
     * (502 `sentomaru-integration-error`: nunca chega ao app, que pode ler um 401 como "deslogar"); 5xx ou Sentomaru fora é 503
     * `sentomaru-unavailable`. O 429 leva o Retry-After do Sentomaru.
     */
    public static function answer(ClientResult $result, string $what, int $successStatus, Logger $logger): RelayResponse
    {
        if ($result->ok) {
            return new RelayResponse($result->status >= 200 && $result->status < 300 ? $result->status : $successStatus, (array) $result->value);
        }
        $status = $result->status;
        $code = is_string($result->code) && preg_match(self::CODE_SHAPE, $result->code) === 1 ? $result->code : 'integrity-error'; // nunca ecoa texto livre
        $forApp = in_array($status, [400, 409, 413, 422, 429], true)
            || ($status === 401 && in_array($code, ['proof-invalid', 'challenge-invalid'], true))
            || ($status === 403 && in_array($code, self::SESSION_REFUSALS, true));
        if ($forApp) {
            $reason = is_string($result->attestationReason) && preg_match(self::CODE_SHAPE, $result->attestationReason) === 1 ? $result->attestationReason : '-';
            $logger->warn("Sentomaru recusou {$what}: Status={$status}, Code={$code}, AttestationReason={$reason}");
            $headers = $result->retryAfterSeconds ? ['retry-after' => (string) $result->retryAfterSeconds] : [];
            $body = ['code' => $code];
            if ($reason !== '-') {
                $body['attestationReason'] = $reason;
            }

            return new RelayResponse($status, $body, $headers);
        }
        if ($status >= 400 && $status < 500) {
            $logger->error("Sentomaru recusou este backend em {$what} (credencial, escopo ou direito): Status={$status}, Code={$code}");

            return new RelayResponse(502, ['code' => 'sentomaru-integration-error']);
        }
        $logger->warn("Sentomaru indisponível em {$what}: Status={$status}, Code={$code}");

        return new RelayResponse(503, ['code' => 'sentomaru-unavailable']);
    }

    private function gate(?string $env): ?RelayResponse
    {
        if (!$this->config->enabled) {
            return new RelayResponse(503, ['code' => 'sentomaru-disabled']);
        }
        if ($env !== null && $env !== $this->config->env) {
            return new RelayResponse(404, ['code' => 'sentomaru-env-unknown']);
        }

        return null;
    }

    /** Desafio de inscrição para o chamador da sessão do consumidor. 401 sem sessão; 403 `caller-context-missing` sem chamador usável. */
    public function issueChallenge(RequestView $request, mixed $principal, ?string $env = null): RelayResponse
    {
        $logger = $this->config->logger;
        if (($refused = $this->gate($env)) !== null) {
            return $refused;
        }
        if ($principal === null) {
            return new RelayResponse(401, ['code' => 'authentication-required']);
        }
        $caller = Pipeline::resolveCallerContext($this->config, $principal, $request);
        if (!Pipeline::isUsableCaller($caller['subject'], $caller['tenant'])) {
            $logger->error('Sentomaru: sem sujeito/tenant da sessão autenticada para o desafio (caller-context-missing).');

            return new RelayResponse(403, ['code' => 'caller-context-missing']);
        }
        if ($this->config->authorizeCaller === null) {
            $logger->error('Sentomaru: authorizeCaller não está configurado; o desafio é recusado.');

            return new RelayResponse(503, ['code' => 'integrity-unavailable']);
        }
        // authorizeCaller devolve null para autorizar, ou ['status' => int, 'body' => array] para negar.
        $denied = ($this->config->authorizeCaller)($caller, $request);
        if ($denied !== null && $denied !== false) {
            $denied = (array) $denied;
            $status = is_int($denied['status'] ?? null) && $denied['status'] >= 400 && $denied['status'] < 600 ? $denied['status'] : 403;
            $body = is_array($denied['body'] ?? null) ? $denied['body'] : ['code' => 'caller-not-authorized'];

            return new RelayResponse($status, $body);
        }
        $payload = ['subject' => $caller['subject'], 'tenant' => $caller['tenant']];
        $raw = $request->body;
        if ($raw !== null && $raw !== '' && strlen($raw) <= EnvelopeBuilder::MAX_BODY_BYTES) {
            $parsed = json_decode($raw, true);
            if (is_array($parsed) && is_string($parsed['publicKeyPem'] ?? null) && $parsed['publicKeyPem'] !== '') {
                $payload['publicKeyPem'] = $parsed['publicKeyPem']; // corpo sem JSON: desafio sem chave pública
            }
        }

        return self::answer($this->client->issueChallenge($payload), 'o desafio', 201, $logger);
    }

    public function completeEnrollment(RequestView $request, ?string $env = null): RelayResponse
    {
        return $this->forward($request, $env, 'a inscrição', 201, fn (array $e): ClientResult => $this->client->completeEnrollment($e));
    }

    public function renewSession(RequestView $request, ?string $env = null): RelayResponse
    {
        return $this->forward($request, $env, 'a renovação de sessão', 200, fn (array $e): ClientResult => $this->client->renewSession($e));
    }

    private function forward(RequestView $request, ?string $env, string $what, int $successStatus, \Closure $call): RelayResponse
    {
        if (($refused = $this->gate($env)) !== null) {
            return $refused;
        }
        $logger = $this->config->logger;
        try {
            $message = (new EnvelopeBuilder($this->config))->build($request);
        } catch (BodyTooLargeException) {
            return new RelayResponse(413, ['code' => 'body-limit']);
        } catch (ForwardFormatException) {
            $logger->warn('Sentomaru: a requisição do app não pôde ser repassada (malformada).');

            return new RelayResponse(400, ['code' => 'forward-format']);
        } catch (MissingRawBodyException) {
            $logger->error('Sentomaru: o corpo cru não foi capturado; veja RequestView e o README.');

            return new RelayResponse(503, ['code' => 'sentomaru-unavailable']);
        }

        return self::answer($call(['request' => $message]), $what, $successStatus, $logger);
    }
}
