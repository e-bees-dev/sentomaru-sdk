<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Requisição neutra de framework que o núcleo consome. `target` é o request-target CRU de origem (caminho + query, com o ponto de montagem
 * do framework, sem decodificar). `body` são os bytes crus recebidos (null = o integrador não os capturou).
 */
final class RequestView
{
    /** @var list<array{0: string, 1: string}> */
    public readonly array $headerPairs;

    /**
     * @param iterable<array{0: string, 1: string}> $headerPairs pares [nome, valor] na ordem recebida; duplicatas preservadas
     */
    public function __construct(
        public readonly string $method,
        public readonly string $target,
        iterable $headerPairs = [],
        public readonly ?string $remoteAddress = null,
        public readonly bool $encrypted = false,
        public readonly ?string $body = null,
        public readonly bool $bodyTooLarge = false,
    ) {
        $pairs = [];
        foreach ($headerPairs as [$name, $value]) {
            $pairs[] = [strtolower((string) $name), (string) $value];
        }
        $this->headerPairs = $pairs;
    }

    /** @return list<string> */
    public function headerValues(string $name): array
    {
        $wanted = strtolower($name);
        $out = [];
        foreach ($this->headerPairs as [$n, $v]) {
            if ($n === $wanted) {
                $out[] = $v;
            }
        }

        return $out;
    }

    /** Ambos Signature e Signature-Input presentes e não vazios. A validade é decidida só pelo servidor. */
    public function hasProofHeaders(): bool
    {
        $present = fn (string $name): bool => array_filter($this->headerValues($name), static fn (string $v): bool => !Text::blank($v)) !== [];

        return $present('signature-input') && $present('signature');
    }
}
