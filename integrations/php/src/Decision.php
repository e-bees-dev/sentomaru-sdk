<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Resultado da decisão de uma requisição. `kind` é `proceed` (a operação roda; `reason` diz por quê) ou `refuse` (responda `statusCode`
 * com o JSON de `error`). `evaluation` é a resposta do Sentomaru como veio, inclusive um `completionReceipt` opaco (repassado, nunca
 * validado nem tratado como prova).
 */
final class Decision
{
    /**
     * @param array<string, mixed>|null $error
     * @param array<string, mixed>|null $evaluation
     * @param array<string, mixed>|null $observation
     */
    public function __construct(
        public readonly string $kind,
        public readonly ?string $reason,
        public readonly int $statusCode,
        public readonly ?array $error,
        public readonly ?array $evaluation = null,
        public readonly ?string $operationId = null,
        public readonly ?bool $firstAdmission = null,
        public readonly ?array $observation = null,
        public readonly bool $stepUpProceeded = false,
    ) {
    }

    public function proceeds(): bool
    {
        return $this->kind === 'proceed';
    }

    public function refuses(): bool
    {
        return $this->kind === 'refuse';
    }

    /** @param array<string, mixed>|null $evaluation */
    public static function proceed(string $reason, ?array $evaluation = null): self
    {
        return new self('proceed', $reason, 200, null, $evaluation);
    }

    /** @param array<string, mixed> $error @param array<string, mixed>|null $evaluation */
    public static function refuse(int $statusCode, array $error, ?array $evaluation = null): self
    {
        return new self('refuse', null, $statusCode, $error, $evaluation);
    }

    /** @param array<string, mixed>|null $observation */
    public function with(?string $operationId, ?bool $firstAdmission, ?array $observation, bool $stepUpProceeded = false): self
    {
        return new self($this->kind, $this->reason, $this->statusCode, $this->error, $this->evaluation, $operationId, $firstAdmission, $observation, $stepUpProceeded);
    }
}
