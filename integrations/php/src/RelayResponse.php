<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Resposta do repasse, neutra de framework: status, corpo JSON (array) e cabeçalhos. */
final class RelayResponse
{
    /** @param array<string, mixed> $body @param array<string, string> $headers */
    public function __construct(
        public readonly int $status,
        public readonly array $body,
        public readonly array $headers = [],
    ) {
    }
}
