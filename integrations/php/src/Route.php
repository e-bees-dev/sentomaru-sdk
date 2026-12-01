<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Declaração de uma operação protegida pelo consumidor. A operação vem da rota, nunca do cabeçalho assinado. */
final class Route
{
    public const ZERO_TRUST = 'zero-trust';
    public const OBSERVE = 'observe';

    public function __construct(
        public readonly string $operation,
        public readonly string $assuranceLevel = self::ZERO_TRUST,
        public readonly bool $allowOperationReplay = false,
        public readonly ?string $publicBaseUrl = null,
        public readonly bool $useChallengeHandler = true,
    ) {
    }

    /** @param array<string, mixed> $route chaves camelCase como nos vetores: operation, assuranceLevel, allowOperationReplay, publicBaseUrl, useChallengeHandler */
    public static function fromArray(array $route): self
    {
        return new self(
            operation: (string) ($route['operation'] ?? ''),
            assuranceLevel: (string) ($route['assuranceLevel'] ?? self::ZERO_TRUST),
            allowOperationReplay: (bool) ($route['allowOperationReplay'] ?? false),
            publicBaseUrl: isset($route['publicBaseUrl']) ? (string) $route['publicBaseUrl'] : null,
            useChallengeHandler: (bool) ($route['useChallengeHandler'] ?? true),
        );
    }
}
