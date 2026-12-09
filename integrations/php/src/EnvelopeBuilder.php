<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Monta o ForwardedMessageDto `{method, uri, headers, body}` a partir da requisição do consumidor. O `@target-uri` sai do caminho e da
 * query CRUS (nunca de uma URL reparseada); o corpo, dos bytes crus.
 */
final class EnvelopeBuilder
{
    /** Corpo máximo encaminhado para verificação (limite do perfil, 64 KiB). */
    public const MAX_BODY_BYTES = 65536;
    public const SIGNALS_HEADER = 'x-sentomaru-signals';

    /**
     * Únicos cabeçalhos que saem para o Sentomaru: componentes cobertos pelo perfil RFC 9421, Signature/Signature-Input, Content-Type e
     * Content-Length e os sinais observados pelo cliente. Authorization, Cookie e qualquer outro nunca saem.
     */
    public const FORWARDED_HEADERS = [
        'content-type', 'content-length', 'content-digest',
        'x-sentomaru-profile', 'x-sentomaru-org', 'x-sentomaru-app', 'x-sentomaru-environment',
        'x-sentomaru-session', 'x-sentomaru-operation',
        'signature', 'signature-input', 'x-sentomaru-signals',
        'x-sentomaru-operation-id', 'x-sentomaru-tx-signature',
        // #507: a coordenada que o app declara, repassada como chegou (byte a byte, pode estar coberta pela assinatura) e nunca registrada.
        'x-sentomaru-location',
    ];

    // request-target: só caracteres que um cliente correto já envia codificados. Qualquer outro (espaço, não-ASCII, '\', '[', '|', '"', '{',
    // '#') é recusado em vez de normalizado: a prova foi assinada sobre uma forma só e a API não normaliza por nós.
    private const RAW_TARGET = '~^/[A-Za-z0-9\-._\~!$&\'()*+,;=:@/?]*(?:%[0-9A-Fa-f]{2}[A-Za-z0-9\-._\~!$&\'()*+,;=:@/?]*)*\z~';
    private const DOT_SEGMENT = '~(^|/)(?:\.|%2[eE])(?:\.|%2[eE])?(?=/|\z)~';
    private const HOST = '~^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?\z~';

    public function __construct(private readonly Config $config)
    {
    }

    /**
     * Origem canônica a partir do esquema e da autoridade (`host[:porta]`, sem usuário), ou null se inválida: host em minúsculas, porta de
     * 1 a 65535, porta padrão omitida.
     */
    public static function originOf(string $scheme, string $authority): ?string
    {
        if (preg_match(self::HOST, $authority) !== 1) {
            return null;
        }
        $port = null;
        $host = $authority;
        if (preg_match('~^(.*):(\d{1,5})\z~', $authority, $m) === 1 && !(str_starts_with($authority, '[') && !str_contains($m[1], ']'))) {
            $host = $m[1];
            $port = (int) $m[2];
            if ($port < 1 || $port > 65535) {
                return null;
            }
        }
        $default = $scheme === 'https' ? 443 : 80;
        $suffix = $port !== null && $port !== $default ? ':' . $port : '';

        return $scheme . '://' . strtolower($host) . $suffix;
    }

    /**
     * @target-uri, nesta precedência: sobrescrita da rota, publicBaseUrl da configuração, a própria requisição. X-Forwarded-Proto/Host só
     * valem quando o par direto está em knownProxies.
     *
     * @throws ForwardFormatException
     */
    public function targetUri(RequestView $request, ?string $publicBaseOverride = null): string
    {
        $override = $publicBaseOverride !== null && $publicBaseOverride !== '' ? $publicBaseOverride : null;
        if ($override !== null) {
            $base = Config::originFromUrl($override);
            if ($base === null) {
                throw new ForwardFormatException('the route publicBaseUrl is not a valid http(s) origin');
            }
        } else {
            $base = $this->config->publicBaseUrl;
        }
        if ($base !== null) {
            return $this->underPublicBase($base, $request->target);
        }

        return $this->fromRequest($request);
    }

    /** @throws ForwardFormatException */
    private function underPublicBase(string $base, string $rawTarget): string
    {
        // Regra 4.7.0 do adaptador .NET: caminho que começa com "//" ou "/\" é referência de rede e trocaria a autoridade.
        if (str_starts_with($rawTarget, '//') || str_starts_with($rawTarget, '/\\')) {
            throw new ForwardFormatException('the request path is a network-path reference');
        }
        if (preg_match(self::RAW_TARGET, $rawTarget) !== 1) {
            throw new ForwardFormatException('the request target has characters that must be percent-encoding');
        }
        $this->assertNoDotSegments($rawTarget);

        // A autoridade resolvida é exatamente a configurada: o destino começa com "/" e não com "//", então nada nele a muda.
        return $base . $rawTarget;
    }

    /** @throws ForwardFormatException */
    private function fromRequest(RequestView $request): string
    {
        $rawTarget = $request->target;
        if (preg_match(self::RAW_TARGET, $rawTarget) !== 1 || str_starts_with($rawTarget, '//')) {
            throw new ForwardFormatException('the request target is not a plain origin-form path');
        }
        $this->assertNoDotSegments($rawTarget);
        $scheme = $request->encrypted ? 'https' : 'http';
        $hosts = $request->headerValues('host');
        $host = count($hosts) === 1 ? trim($hosts[0]) : '';
        if ($this->fromKnownProxy($request)) {
            $proto = $request->headerValues('x-forwarded-proto');
            if (count($proto) === 1 && trim($proto[0]) === 'https') {
                $scheme = 'https';
            }
            $forwarded = $request->headerValues('x-forwarded-host');
            if (count($forwarded) > 1) {
                throw new ForwardFormatException('several X-Forwarded-Host values');
            }
            if (count($forwarded) === 1 && trim($forwarded[0]) !== '') {
                $host = trim($forwarded[0]);
            }
        }
        $origin = self::originOf($scheme, $host);
        if ($origin === null) {
            throw new ForwardFormatException('the Host is missing or malformed');
        }

        return $origin . $rawTarget;
    }

    /** @throws ForwardFormatException */
    private function assertNoDotSegments(string $rawTarget): void
    {
        $queryAt = strpos($rawTarget, '?');
        $path = $queryAt === false ? $rawTarget : substr($rawTarget, 0, $queryAt);
        if (preg_match(self::DOT_SEGMENT, $path) !== 0) {
            throw new ForwardFormatException('the request path has dot segments');
        }
    }

    private function fromKnownProxy(RequestView $request): bool
    {
        if ($this->config->knownProxies === []) {
            return false;
        }
        $peer = self::canonicalIp($request->remoteAddress);
        if ($peer === null) {
            return false;
        }
        foreach ($this->config->knownProxies as $proxy) {
            if (self::canonicalIp($proxy) === $peer) {
                return true;
            }
        }

        return false;
    }

    private static function canonicalIp(?string $address): ?string
    {
        $ip = (string) preg_replace('/%.*\z/s', '', (string) $address);
        if (preg_match('/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})\z/i', $ip, $m) === 1) {
            $ip = $m[1];
        }
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        $packed = inet_pton($ip);

        return $packed === false ? null : (string) inet_ntop($packed);
    }

    /**
     * ForwardedMessageDto: `['method', 'uri', 'headers' => object, 'body' => base64]`. O corpo vazio é "".
     *
     * @return array{method: string, uri: string, headers: \stdClass, body: string}
     * @throws BodyTooLargeException|ForwardFormatException|MissingRawBodyException
     */
    public function build(RequestView $request, ?string $publicBaseOverride = null): array
    {
        $uri = $this->targetUri($request, $publicBaseOverride);
        $body = $this->rawBody($request);
        $headers = [];
        foreach ($request->headerPairs as [$name, $value]) {
            if (in_array($name, self::FORWARDED_HEADERS, true)) {
                $headers[$name][] = $value;
            }
        }
        // Sinais observados pelo cliente só valem como um valor; vários são descartados (ausente = desconhecido).
        // Um servidor web que funde a repetição entrega `{..}, {..}` como um valor só: o PSR-7 não vê duas linhas, mas o texto
        // tem uma vírgula depois do primeiro valor JSON; tratado como repetido (mesmo efeito do .NET).
        if (isset($headers[self::SIGNALS_HEADER])
            && (count($headers[self::SIGNALS_HEADER]) !== 1 || self::looksMerged($headers[self::SIGNALS_HEADER][0]))) {
            unset($headers[self::SIGNALS_HEADER]);
        }
        foreach ($headers as $values) {
            foreach ($values as $value) {
                if (preg_match('//u', $value) !== 1) {
                    throw new ForwardFormatException('a forwarded header value is not valid UTF-8');
                }
            }
        }

        return [
            'method' => strtoupper($request->method),
            'uri' => $uri,
            'headers' => (object) $headers, // objeto, nunca lista: `[]` quebraria o contrato quando vazio
            'body' => $body === '' ? '' : base64_encode($body),
        ];
    }

    /** @throws BodyTooLargeException|MissingRawBodyException */
    private function rawBody(RequestView $request): string
    {
        if ($request->bodyTooLarge) {
            throw new BodyTooLargeException();
        }
        if ($request->body === null) {
            throw new MissingRawBodyException();
        }
        if (strlen($request->body) > self::MAX_BODY_BYTES) {
            throw new BodyTooLargeException();
        }

        return $request->body;
    }

    /** Verdadeiro quando, fechado o primeiro valor JSON do texto, o próximo caractere não branco é uma vírgula (fusão `a, b`). */
    private static function looksMerged(string $value): bool
    {
        $length = strlen($value);
        $depth = 0;
        $inString = false;
        for ($i = 0; $i < $length; $i++) {
            $c = $value[$i];
            if ($inString) {
                if ($c === '\\') {
                    $i++;
                } elseif ($c === '"') {
                    $inString = false;
                    if ($depth === 0) {
                        return self::commaFollows($value, $i + 1);
                    }
                }
                continue;
            }
            if ($c === '"') {
                $inString = true;
            } elseif ($c === '{' || $c === '[') {
                $depth++;
            } elseif ($c === '}' || $c === ']') {
                if (--$depth <= 0) {
                    return self::commaFollows($value, $i + 1);
                }
            }
        }

        return false;
    }

    private static function commaFollows(string $value, int $from): bool
    {
        return preg_match('/\G[ \t]*,/', $value, $m, 0, $from) === 1;
    }
}
