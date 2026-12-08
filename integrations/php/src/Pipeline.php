<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * A decisão de uma requisição, sem framework: o que o atributo/middleware responde para a mesma requisição. Uma chamada avalia no máximo
 * uma vez (um nonce). O que acontece depois da operação (liberar o id de operação após 5xx) fica com o chamador.
 */
final class Pipeline
{
    public const CHALLENGE_STEP_UP = 'step_up';
    private const OPERATION = '/^[a-z0-9_-]{2,32}\z/';
    private const KIND_TOKEN = '/^[a-z][a-z0-9_]{0,31}\z/';
    private const RESERVED = ['anonymous', 'default'];
    private const CREDENTIAL_CODES = ['workload-required', 'workload-kind', 'workload-scope'];
    /**
     * Códigos de recusa que a métrica de decisão aceita como rótulo: os que este pacote emite e os que o servidor Sentomaru documenta para
     * a avaliação. Qualquer outro (um reasonCode de política, um código novo do servidor) vira `other`, para o rótulo continuar fechado.
     */
    public const DECISION_CODES = [
        'proof-required', 'proof-invalid', 'caller-context-missing', 'body-limit', 'forward-format', 'integrity-unavailable', 'integrity-error',
        'invalid-response', 'operation-replayed', 'challenge-required', 'policy-denied', 'message-format', 'evaluation-format', 'signals-format',
        'request-format', 'route-format', 'session-unavailable', 'session-expired', 'installation-suspended', 'operation-context',
        'authentication-required', 'replay', 'hardware-not-proven', 'rate-limited', 'internal-error', 'store-unavailable',
    ];

    public function __construct(
        private readonly Config $config,
        private readonly ?SentomaruClient $client,
        private readonly Notices $notices = new Notices(),
    ) {
    }

    /** O tipo de desafio como o servidor mandou, se for um token de tipo (minúsculas, dígitos e '_'); senão null. */
    public static function rawChallengeKind(mixed $value): ?string
    {
        return is_string($value) && preg_match(self::KIND_TOKEN, $value) === 1 ? $value : null;
    }

    /** Mesma comparação da API: aparar e dobra de compatibilidade Unicode (NFKC), sem distinguir caixa. Texto inválido conta como reservado. */
    private static function reserved(string $value): bool
    {
        $trimmed = preg_replace('/^[\p{Z}\s\x{FEFF}]+|[\p{Z}\s\x{FEFF}]+\z/u', '', $value);
        $normalized = $trimmed === null ? false : \Normalizer::normalize($trimmed, \Normalizer::FORM_KC);
        if ($normalized === false) {
            return true;
        }

        return in_array(mb_strtolower($normalized, 'UTF-8'), self::RESERVED, true);
    }

    public static function isUsableCaller(string $subject, string $tenant): bool
    {
        return !Text::blank($subject) && !Text::blank($tenant) && !self::reserved($subject) && !self::reserved($tenant);
    }

    /** @return array{subject: string, tenant: string} */
    public static function resolveCallerContext(Config $config, mixed $principal, RequestView $request): array
    {
        if ($config->contextResolver !== null) {
            $resolved = ($config->contextResolver)($principal, $request);
            $resolved = is_array($resolved) ? $resolved : [];

            return [
                'subject' => is_string($resolved['subject'] ?? null) ? $resolved['subject'] : '',
                'tenant' => is_string($resolved['tenant'] ?? null) ? $resolved['tenant'] : '',
            ];
        }

        return [
            'subject' => Claims::first($principal, $config->subjectClaims),
            'tenant' => Claims::first($principal, $config->tenantClaims),
        ];
    }

    /** O código da recusa como rótulo fechado: conhecido, ou `other`. */
    public static function decisionCode(mixed $code): string
    {
        return is_string($code) && in_array($code, self::DECISION_CODES, true) ? $code : 'other';
    }

    private function record(string $operation, Decision $decision): Decision
    {
        if ($this->config->onDecision !== null) {
            try {
                $proceeds = $decision->kind === 'proceed';
                // Só rótulos fechados: nunca sujeito, tenant, token, caminho ou corpo.
                ($this->config->onDecision)([
                    'operation' => $operation,
                    'outcome' => $proceeds ? $decision->reason : 'refused',
                    'status' => $decision->statusCode,
                    'code' => $proceeds ? null : self::decisionCode($decision->error['code'] ?? null),
                ]);
            } catch (\Throwable) {
                // métrica nunca muda a decisão
            }
        }

        return $decision;
    }

    private static function refusal(int $status, string $code): Decision
    {
        return Decision::refuse($status, ['code' => $code]);
    }

    public function decide(RequestView $request, Route $route, mixed $principal = null): Decision
    {
        $config = $this->config;
        $logger = $config->logger;
        $operation = $route->operation;
        if (preg_match(self::OPERATION, $operation) !== 1) {
            $logger->error('Sentomaru: nome de operação inválido na rota (use ^[a-z0-9_-]{2,32}$); recusando.');

            return $this->record('invalid', self::refusal(503, 'integrity-unavailable'));
        }

        if (!$config->enabled) {
            if ($config->development) {
                $logger->warn("Sentomaru desabilitado (development); {$operation} está sem proteção.");

                return $this->record($operation, Decision::proceed('disabled'));
            }
            if (!$config->disabledAcknowledged) {
                $logger->error("Sentomaru enabled=false sem disabledAcknowledged fora de development; recusando {$operation}.");

                return $this->record($operation, self::refusal(503, 'integrity-unavailable'));
            }
            $logger->error("Sentomaru DESABILITADO (chave de emergência reconhecida): {$operation} roda sem verificação.");

            return $this->record($operation, Decision::proceed('disabled'));
        }

        $hasProof = $request->hasProofHeaders();
        if ($route->assuranceLevel === Route::OBSERVE) {
            $observed = $this->observeOnly($request, $route, $principal, $hasProof);
            $decision = Decision::proceed('observe', $observed)->with(null, null, $observed !== null ? self::observationOf($observed) : null);

            return $this->record($operation, $decision);
        }
        if ($this->client === null) {
            $logger->error("Cliente Sentomaru não configurado; recusando a operação protegida {$operation}.");

            return $this->record($operation, self::refusal(503, 'integrity-unavailable'));
        }
        // Prova ausente é sempre 401: failOpen cobre queda do Sentomaru, nunca prova ausente.
        if (!$hasProof) {
            return $this->record($operation, self::refusal(401, 'proof-required'));
        }

        $caller = $this->callerFor($request, $principal, $operation);
        if ($caller === null) {
            return $this->record($operation, self::refusal(403, 'caller-context-missing'));
        }

        $result = $this->evaluateGuarded($request, $route, $principal, $caller);
        if ($result === 'body-limit') {
            return $this->record($operation, self::refusal(413, 'body-limit'));
        }

        if (!$result->ok) {
            if ($result->status === 503 && $config->failOpen) {
                if ($config->development) {
                    $logger->warn("Sentomaru indisponível; failOpen (development) deixa {$operation} rodar sem verificação.");

                    return $this->record($operation, Decision::proceed('fail_open'));
                }
                $logger->error("failOpen é ignorado fora de development; recusando {$operation}.");
            }
            if (in_array($result->code, self::CREDENTIAL_CODES, true)) {
                // Divergência deliberada do adaptador .NET (que repassa o 401/403): a credencial é DESTE backend, e um 401 que chega ao app
                // pode ser lido como "deslogar o usuário". Vira 503 integrity-unavailable com log de erro.
                $logger->error("Sentomaru recusou a credencial de workload deste backend ({$result->code}); {$operation} responde 503.");

                return $this->record($operation, self::refusal(503, 'integrity-unavailable'));
            }
            $error = ['code' => $result->code ?? 'integrity-error'];
            if ($result->attestationReason !== null && $result->attestationReason !== '') {
                $error['attestationReason'] = $result->attestationReason;
            }

            return $this->record($operation, Decision::refuse($result->status > 0 ? $result->status : 403, $error));
        }

        /** @var array<string, mixed> $evaluation */
        $evaluation = $result->value;
        if (($evaluation['policySource'] ?? null) === 'default' && $this->notices->firstDefaultPolicy()) {
            $logger->warn('Sentomaru: nenhuma política publicada para este escopo; vale a política padrão embutida (aviso uma vez por processo).');
        }
        $operationId = is_string($evaluation['operationId'] ?? null) ? $evaluation['operationId'] : null;
        $firstAdmission = is_bool($evaluation['firstAdmission'] ?? null) ? $evaluation['firstAdmission'] : null;
        $observation = self::observationOf($evaluation);
        $action = $evaluation['recommendedAction'] ?? null;

        switch ($action) {
            case 'allow':
            case 'shadow':
                if ($firstAdmission === false && !$route->allowOperationReplay) {
                    $logger->info("Sentomaru: {$operation} repetiu um id de operação já admitido; não roda de novo.");

                    return $this->record($operation, Decision::refuse(409, ['code' => 'operation-replayed'], $evaluation)
                        ->with($operationId, $firstAdmission, $observation));
                }
                if ($action === 'shadow') {
                    $logger->info("Sentomaru shadow para {$operation}: " . (string) ($evaluation['policyStatus'] ?? ''));
                }

                return $this->record($operation, Decision::proceed('verified', $evaluation)->with($operationId, $firstAdmission, $observation));
            case 'challenge':
                $kind = self::rawChallengeKind($evaluation['challengeKind'] ?? null);
                if ($route->useChallengeHandler && $kind === self::CHALLENGE_STEP_UP && $this->stepUpProceeds($request, $principal, $operation, $evaluation)) {
                    $logger->info("Sentomaru step_up para {$operation}: o gancho do consumidor deixou seguir.");

                    return $this->record($operation, Decision::proceed('step_up_proceeded', $evaluation)
                        ->with($operationId, $firstAdmission, $observation, true));
                }
                $logger->warn("Sentomaru exige desafio em {$operation} (tipo " . ($kind ?? 'nenhum') . ').');
                $error = ['code' => 'challenge-required'];
                if ($kind !== null) {
                    $error['challengeKind'] = $kind;
                }

                return $this->record($operation, Decision::refuse(401, $error, $evaluation)->with($operationId, $firstAdmission, $observation));
            default:
                $reasons = self::reasonCodes($evaluation);
                $logger->warn("Sentomaru negou {$operation}. Motivo: " . implode(',', $reasons));

                return $this->record($operation, Decision::refuse(403, ['code' => $reasons[0] ?? 'policy-denied'], $evaluation)
                    ->with($operationId, $firstAdmission, $observation));
        }
    }

    /** @param array<string, mixed> $evaluation @return list<string> */
    private static function reasonCodes(array $evaluation): array
    {
        $codes = $evaluation['reasonCodes'] ?? [];

        return is_array($codes) ? array_values(array_filter($codes, 'is_string')) : [];
    }

    /** @param array<string, mixed> $evaluation @return array<string, mixed> */
    private static function observationOf(array $evaluation): array
    {
        $action = $evaluation['recommendedAction'] ?? null;

        return [
            'status' => 200,
            'action' => $action,
            'installationId' => $evaluation['installationId'] ?? null,
            'proofStatus' => $evaluation['proofStatus'] ?? null,
            'challengeKind' => $action === 'challenge' ? self::rawChallengeKind($evaluation['challengeKind'] ?? null) : null,
        ];
    }

    /** @return array{subject: string, tenant: string}|null */
    private function callerFor(RequestView $request, mixed $principal, string $operation): ?array
    {
        $config = $this->config;
        $caller = self::resolveCallerContext($config, $principal, $request);
        if (self::isUsableCaller($caller['subject'], $caller['tenant'])) {
            return $caller;
        }
        if ($config->development && $config->allowAnonymousContext) {
            $config->logger->warn("Sentomaru: sem contexto de chamador em {$operation}; allowAnonymousContext (development) usa placeholders.");

            return [
                'subject' => Text::blank($caller['subject']) ? 'development-anonymous' : $caller['subject'],
                'tenant' => Text::blank($caller['tenant']) ? 'development-default' : $caller['tenant'],
            ];
        }
        if ($this->notices->missingCallerLogDue()) {
            $config->logger->error("Sentomaru: sem sujeito/tenant da sessão autenticada em {$operation} (caller-context-missing; no máximo uma vez por minuto). "
                . 'Autentique a rota ou configure contextResolver para ler suas claims.');
        }

        return null;
    }

    /** @param array{subject: string, tenant: string} $caller @return ClientResult|'body-limit' */
    private function evaluateGuarded(RequestView $request, Route $route, mixed $principal, array $caller): ClientResult|string
    {
        $config = $this->config;
        try {
            $message = (new EnvelopeBuilder($config))->build($request, $route->publicBaseUrl);
        } catch (BodyTooLargeException) {
            return 'body-limit';
        } catch (ForwardFormatException) {
            return ClientResult::fail(400, 'forward-format');
        } catch (\Throwable $error) {
            $config->logger->warn("Sentomaru: falha ao montar o envelope em {$route->operation}: " . $error::class . '.');

            return ClientResult::fail(503, 'integrity-unavailable');
        }
        try {
            $hash = TokenBinding::forPrincipal($config, $principal);
            $payload = [
                'operation' => $route->operation,
                'request' => $message,
                'context' => ['subject' => $caller['subject'], 'tenant' => $caller['tenant']],
            ];
            if ($hash !== null) {
                $payload['externalTokenBindingHash'] = $hash;
            }

            return $this->client->evaluate($payload);
        } catch (\Throwable $error) {
            $config->logger->warn("Sentomaru: a avaliação de {$route->operation} falhou: " . $error::class . '.');

            return ClientResult::fail(503, 'integrity-unavailable');
        }
    }

    /** Observe nunca bloqueia: avalia se há prova, só registra o veredito. @return array<string, mixed>|null */
    private function observeOnly(RequestView $request, Route $route, mixed $principal, bool $hasProof): ?array
    {
        $logger = $this->config->logger;
        if (!$hasProof || $this->client === null) {
            $logger->warn("Sentomaru Observe (sem proteção): {$route->operation} rodou sem prova verificável.");

            return null;
        }
        $caller = $this->callerFor($request, $principal, $route->operation);
        if ($caller === null) {
            return null;
        }
        $result = $this->evaluateGuarded($request, $route, $principal, $caller);
        if ($result === 'body-limit' || !$result->ok) {
            $logger->info("Sentomaru Observe (sem proteção): {$route->operation} sem veredito (" . ($result === 'body-limit' ? 'body-limit' : (string) $result->code) . ').');

            return null;
        }
        $logger->info("Sentomaru Observe (sem proteção): {$route->operation} veredito " . (string) ($result->value['recommendedAction'] ?? '') . '.');

        return $result->value;
    }

    /**
     * Só `true` quando há um `challengeHandler` e ele responde 'proceed'. Uma requisição com id de operação assinado nunca consulta o gancho:
     * o Sentomaru não admite um desafio, e nada manteria a operação com efeito único. Gancho que lança recusa.
     *
     * @param array<string, mixed> $evaluation
     */
    private function stepUpProceeds(RequestView $request, mixed $principal, string $operation, array $evaluation): bool
    {
        $config = $this->config;
        if ($config->challengeHandler === null) {
            return false;
        }
        if (is_string($evaluation['operationId'] ?? null)) {
            $config->logger->warn("Sentomaru step_up para {$operation} traz id de operação assinado; o gancho não é chamado.");

            return false;
        }
        try {
            $answer = ($config->challengeHandler)([
                'operation' => $operation,
                'kind' => self::CHALLENGE_STEP_UP,
                'reasonCodes' => self::reasonCodes($evaluation),
                'request' => $request,
                'principal' => $principal,
            ]);

            return $answer === 'proceed';
        } catch (\Throwable $error) {
            $config->logger->warn("Sentomaru step_up: o gancho falhou em {$operation}: " . $error::class . '; recusando.');

            return false;
        }
    }
}
