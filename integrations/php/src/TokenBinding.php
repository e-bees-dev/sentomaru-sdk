<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

final class TokenBinding
{
    /**
     * E-06: `hex(SHA-256("{org}:{app}:{idpIssuer}:{sub}:{tokenIdentifier}"))`; null se qualquer parte for vazia (um identificador vazio
     * tornaria o hash estável por usuário). O token, o `sub` e o identificador nunca vão ao Sentomaru.
     */
    public static function compute(?string $org, ?string $app, ?string $idpIssuer, ?string $sub, ?string $tokenIdentifier): ?string
    {
        foreach ([$org, $app, $idpIssuer, $sub, $tokenIdentifier] as $part) {
            if (Text::blank($part)) {
                return null;
            }
        }

        return hash('sha256', "{$org}:{$app}:{$idpIssuer}:{$sub}:{$tokenIdentifier}");
    }

    /** Hash da requisição a partir das claims do principal JÁ autenticado (`sub`; `sid`, senão `jti`), ou null. */
    public static function forPrincipal(Config $config, mixed $principal): ?string
    {
        if ($config->tokenBindingIdpIssuer === null || (!is_array($principal) && !is_object($principal))) {
            return null;
        }
        $sub = Claims::scalar($principal, 'sub') ?? Claims::scalar($principal, 'nameid');
        $tokenId = Claims::scalar($principal, 'sid') ?? Claims::scalar($principal, 'jti');

        return self::compute($config->org, $config->app, $config->tokenBindingIdpIssuer, $sub, $tokenId);
    }
}
