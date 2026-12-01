<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Configuração validada e imutável. `environment` é sempre explícito (padrão `production`) e nunca é inferido de APP_ENV, getenv(),
 * do modo de depuração do framework etc.: esquecer de configurar resulta no modo seguro. `fromArray` lança ConfigException com todos os
 * erros de uma vez.
 */
final class Config
{
    public const MAX_TIMEOUT_MS = 5 * 60 * 1000;
    private const SCOPE = '/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/';

    /** @param list<string> $knownProxies @param list<string> $subjectClaims @param list<string> $tenantClaims */
    private function __construct(
        public readonly string $environment,
        public readonly bool $development,
        public readonly bool $enabled,
        public readonly bool $disabledAcknowledged,
        public readonly ?string $baseAddress,
        public readonly ?string $publicBaseUrl,
        public readonly array $knownProxies,
        public readonly string $org,
        public readonly string $app,
        public readonly string $env,
        public readonly string $workloadToken,
        public readonly int $timeoutMs,
        public readonly int $enrollmentTimeoutMs,
        public readonly bool $failOpen,
        public readonly bool $allowAnonymousContext,
        public readonly ?string $tokenBindingIdpIssuer,
        public readonly array $subjectClaims,
        public readonly array $tenantClaims,
        public readonly ?\Closure $contextResolver,
        public readonly ?\Closure $authorizeCaller,
        public readonly ?\Closure $challengeHandler,
        public readonly ?\Closure $onDecision,
        public readonly Logger $logger,
    ) {
    }

    /**
     * Chaves (camelCase, iguais às do Node e aos vetores): environment, enabled, disabledAcknowledged, baseAddress, publicBaseUrl,
     * knownProxies, org, app, env, workloadToken, timeoutMs, enrollmentTimeoutMs, failOpen, allowAnonymousContext,
     * tokenBindingIdpIssuer, subjectClaims, tenantClaims, contextResolver, authorizeCaller, challengeHandler, onDecision, logger.
     *
     * @param array<string, mixed> $input
     */
    public static function fromArray(array $input): self
    {
        $errors = [];
        $environment = $input['environment'] ?? 'production';
        if ($environment !== 'development' && $environment !== 'production') {
            $errors[] = "environment deve ser 'development' ou 'production'.";
        }
        $dev = $environment === 'development';
        $enabled = self::bool($input['enabled'] ?? true, 'enabled', $errors);
        $disabledAcknowledged = self::bool($input['disabledAcknowledged'] ?? false, 'disabledAcknowledged', $errors);
        $failOpen = self::bool($input['failOpen'] ?? false, 'failOpen', $errors);
        $allowAnonymous = self::bool($input['allowAnonymousContext'] ?? false, 'allowAnonymousContext', $errors);
        $proxies = [];
        foreach ((array) ($input['knownProxies'] ?? []) as $proxy) {
            $proxies[] = (string) $proxy;
            if (filter_var((string) $proxy, FILTER_VALIDATE_IP) === false) {
                $errors[] = "knownProxies: '" . (string) $proxy . "' não é um endereço IP.";
            }
        }
        $timeoutMs = $input['timeoutMs'] ?? 2000;
        $enrollmentTimeoutMs = $input['enrollmentTimeoutMs'] ?? 10000;
        foreach (['timeoutMs' => $timeoutMs, 'enrollmentTimeoutMs' => $enrollmentTimeoutMs] as $key => $value) {
            if (!(is_int($value) || is_float($value)) || !is_finite((float) $value) || $value <= 0) {
                $errors[] = "{$key} deve ser um número positivo (milissegundos).";
            } elseif ($value > self::MAX_TIMEOUT_MS) {
                $errors[] = "{$key} deve ser de no máximo 5 minutos.";
            }
        }
        foreach (['org', 'app', 'env'] as $key) {
            if (!is_string($input[$key] ?? null) || preg_match(self::SCOPE, $input[$key]) !== 1) {
                $errors[] = "{$key} é obrigatório (letras, dígitos, '.', '_' e '-', até 64 caracteres).";
            }
        }

        $baseOrigin = self::origin($input['baseAddress'] ?? null, 'baseAddress', $errors);
        $publicOrigin = self::origin($input['publicBaseUrl'] ?? null, 'publicBaseUrl', $errors);
        $workloadToken = $input['workloadToken'] ?? null;

        if (!$enabled) {
            if (!$dev && !$disabledAcknowledged) {
                $errors[] = 'enabled=false fora de development exige disabledAcknowledged=true.';
            }
        } else {
            if ($allowAnonymous && !$dev) {
                $errors[] = 'allowAnonymousContext=true só é permitido em development.';
            }
            if ($failOpen && !$dev) {
                $errors[] = 'failOpen=true só é permitido em development.';
            }
            if ($baseOrigin === null) {
                $errors[] = 'baseAddress é obrigatório.';
            } elseif (!$dev && !str_starts_with($baseOrigin, 'https://')) {
                $errors[] = 'baseAddress deve usar https fora de development.';
            }
            if (!is_string($workloadToken) || Text::blank($workloadToken)) {
                $errors[] = 'workloadToken é obrigatório (leia do secret store, nunca de arquivo versionado).';
            }
            if (!$dev && $publicOrigin === null && $proxies === []) {
                $errors[] = 'publicBaseUrl ou knownProxies é obrigatório fora de development.';
            }
            if ($publicOrigin !== null && !$dev && !str_starts_with($publicOrigin, 'https://')) {
                $errors[] = 'publicBaseUrl deve usar https fora de development.';
            }
        }
        foreach (['contextResolver', 'authorizeCaller', 'challengeHandler', 'onDecision'] as $hook) {
            if (isset($input[$hook]) && !is_callable($input[$hook])) {
                $errors[] = "{$hook} deve ser um callable.";
            }
        }
        $logger = $input['logger'] ?? new ErrorLogLogger();
        if (!$logger instanceof Logger) {
            $errors[] = 'logger deve implementar Sentomaru\\Adapter\\Logger.';
        }
        if ($errors !== []) {
            throw new ConfigException($errors);
        }
        /** @var Logger $logger */
        if (!$enabled && !$dev) {
            $logger->error('Sentomaru DESABILITADO fora de development (disabledAcknowledged=true): toda operação protegida roda sem verificação.');
        }
        $issuer = $input['tokenBindingIdpIssuer'] ?? null;
        $closure = static fn (mixed $f): ?\Closure => $f === null ? null : \Closure::fromCallable($f);

        return new self(
            environment: $environment,
            development: $dev,
            enabled: $enabled,
            disabledAcknowledged: $disabledAcknowledged,
            baseAddress: $baseOrigin,
            publicBaseUrl: $publicOrigin,
            knownProxies: $proxies,
            org: $input['org'],
            app: $input['app'],
            env: $input['env'],
            workloadToken: is_string($workloadToken) ? $workloadToken : '',
            timeoutMs: (int) ceil((float) $timeoutMs),
            enrollmentTimeoutMs: max((int) ceil((float) $timeoutMs), (int) ceil((float) $enrollmentTimeoutMs)),
            failOpen: $failOpen,
            allowAnonymousContext: $allowAnonymous,
            tokenBindingIdpIssuer: is_string($issuer) && $issuer !== '' ? $issuer : null,
            subjectClaims: array_values($input['subjectClaims'] ?? ['sub']),
            tenantClaims: array_values($input['tenantClaims'] ?? ['tenant', 'tenant_id']),
            contextResolver: $closure($input['contextResolver'] ?? null),
            authorizeCaller: $closure($input['authorizeCaller'] ?? null),
            challengeHandler: $closure($input['challengeHandler'] ?? null),
            onDecision: $closure($input['onDecision'] ?? null),
            logger: $logger,
        );
    }

    /**
     * Cópia com campos trocados SEM revalidar. Só para os testes provarem que o pipeline também falha fechado quando alguém contorna a
     * validação de partida; código de produção não deve chamar isto.
     *
     * @internal
     * @param array<string, mixed> $overrides
     */
    public function withOverridesUnvalidated(array $overrides): self
    {
        $values = get_object_vars($this);
        foreach ($overrides as $key => $value) {
            if (!array_key_exists($key, $values)) {
                throw new \InvalidArgumentException("campo desconhecido: {$key}");
            }
            $values[$key] = $value;
        }

        return new self(...$values);
    }

    /** Caminho com escopo `/v1/{org}/{app}/{env}/{endpoint}`. */
    public function scopedPath(string $endpoint): string
    {
        return '/v1/' . rawurlencode($this->org) . '/' . rawurlencode($this->app) . '/' . rawurlencode($this->env) . '/' . ltrim($endpoint, '/');
    }

    /** Origem canônica de uma URL http(s) absoluta sem usuário/senha, ou null. */
    public static function originFromUrl(string $url): ?string
    {
        $errors = [];

        return self::origin($url, 'url', $errors);
    }

    /** @param list<string> $errors */
    private static function bool(mixed $value, string $key, array &$errors): bool
    {
        if (!is_bool($value)) {
            $errors[] = "{$key} deve ser booleano.";

            return false;
        }

        return $value;
    }

    /**
     * Origem canônica (`esquema://host[:porta]`, host em minúsculas, porta padrão omitida) de uma URL http(s) absoluta, ou null. Sem
     * `parse_url`: ele aceita muito mais do que uma URL de configuração deveria.
     *
     * @param list<string> $errors
     */
    private static function origin(mixed $value, string $label, array &$errors): ?string
    {
        if ($value === null || $value === '') {
            return null;
        }
        if (!is_string($value)) {
            $errors[] = "{$label} não é uma URL absoluta válida.";

            return null;
        }
        if (preg_match('~^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([/?#].*)?\z~s', $value, $m) !== 1) {
            $errors[] = "{$label} não é uma URL absoluta válida.";

            return null;
        }
        $scheme = strtolower($m[1]);
        if ($scheme !== 'https' && $scheme !== 'http') {
            $errors[] = "{$label} deve ser uma URL http(s).";

            return null;
        }
        $authority = $m[2];
        if (str_contains($authority, '@')) {
            $errors[] = "{$label} não pode carregar usuário ou senha.";

            return null;
        }
        $origin = EnvelopeBuilder::originOf($scheme, $authority);
        if ($origin === null) {
            $errors[] = "{$label} não é uma URL absoluta válida.";
        }

        return $origin;
    }
}
