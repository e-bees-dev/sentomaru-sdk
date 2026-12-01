<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Resposta do serviço privado do Sentomaru: `ok` com `value`, ou falha tipada. Nunca um allow fabricado. */
final class ClientResult
{
    /** @param array<string, mixed>|true|null $value */
    private function __construct(
        public readonly bool $ok,
        public readonly int $status,
        public readonly mixed $value = null,
        public readonly ?string $code = null,
        public readonly ?string $attestationReason = null,
        public readonly ?int $retryAfterSeconds = null,
    ) {
    }

    public static function ok(mixed $value, int $status = 200): self
    {
        return new self(true, $status, $value);
    }

    public static function fail(int $status, string $code, ?string $attestationReason = null, ?int $retryAfterSeconds = null): self
    {
        return new self(false, $status, null, $code, $attestationReason, $retryAfterSeconds);
    }
}
