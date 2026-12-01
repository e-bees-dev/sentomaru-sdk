<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests\Support;

use Sentomaru\Adapter\RequestView;

/** Caminhos dos vetores compartilhados e construtores de requisição neutra, como os helpers do porte Node. */
final class Fixtures
{
    public static function root(): string
    {
        return dirname(__DIR__, 4);
    }

    /** @return array<string, mixed> */
    public static function json(string $relative): array
    {
        $text = file_get_contents(self::root() . '/' . $relative);
        if ($text === false) {
            throw new \RuntimeException("missing {$relative}");
        }

        return json_decode($text, true, 512, JSON_THROW_ON_ERROR);
    }

    /** @return array<string, mixed> */
    public static function serverVectors(): array
    {
        return self::json('contracts/sdk/server-adapter-vectors-v1.json');
    }

    /** @return array<string, mixed> */
    public static function sdkVectors(): array
    {
        return self::json('verification/sdk/vectors/sdk-vectors-v1.json');
    }

    /**
     * @param array<string, mixed> $o method, url, proof (both|input|signature|blank|none), bodyBytes, headers (lista de [nome, valor]), host,
     *                                remoteAddress, encrypted
     */
    public static function request(array $o = []): RequestView
    {
        $proof = $o['proof'] ?? 'both';
        $pairs = [];
        if (isset($o['host'])) {
            $pairs[] = ['Host', $o['host']];
        }
        if ($proof === 'both' || $proof === 'input') {
            $pairs[] = ['Signature-Input', 'sig1=("@method");created=1'];
        }
        if ($proof === 'both' || $proof === 'signature') {
            $pairs[] = ['Signature', 'sig1=:AAAA:'];
        }
        if ($proof === 'blank') {
            $pairs[] = ['Signature-Input', ' '];
            $pairs[] = ['Signature', ''];
        }
        $pairs[] = ['Content-Type', 'application/json'];
        $pairs[] = ['Authorization', 'Bearer user-secret-token'];
        $pairs[] = ['Cookie', 'session=secret'];
        foreach ($o['headers'] ?? [] as [$name, $value]) {
            if (is_array($value)) {
                foreach ($value as $v) {
                    $pairs[] = [$name, $v];
                }
            } else {
                $pairs[] = [$name, $value];
            }
        }

        return new RequestView(
            method: $o['method'] ?? 'POST',
            target: $o['url'] ?? '/api/ops',
            headerPairs: $pairs,
            remoteAddress: $o['remoteAddress'] ?? null,
            encrypted: (bool) ($o['encrypted'] ?? false),
            body: str_repeat('x', (int) ($o['bodyBytes'] ?? 1)),
        );
    }

    /** JSON canônico (chaves ordenadas) para comparar estruturas sem depender da ordem nem de tipos soltos. */
    public static function canon(mixed $value): string
    {
        $sort = static function (mixed $v) use (&$sort): mixed {
            if (is_array($v)) {
                $v = array_map($sort, $v);
                if (!array_is_list($v)) {
                    ksort($v);
                }
            }

            return $v;
        };

        return json_encode($sort($value), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    }
}
