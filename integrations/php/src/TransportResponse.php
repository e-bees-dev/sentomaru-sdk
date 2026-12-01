<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

final class TransportResponse
{
    /** @param array<string, string> $headers nomes em minúsculas; ao repetir, vale o último */
    public function __construct(
        public readonly int $status,
        public readonly array $headers,
        public readonly string $body,
        public readonly bool $truncated = false,
    ) {
    }
}
