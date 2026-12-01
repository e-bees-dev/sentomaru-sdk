<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Psr15;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Sentomaru\Adapter\EnvelopeBuilder;
use Sentomaru\Adapter\Logger;
use Sentomaru\Adapter\RequestView;

/** Ponte PSR-7: monta a RequestView (alvo cru, cabeçalhos, corpo cru) e as respostas JSON. */
final class PsrRequests
{
    /**
     * O request-target CRU vem de `REQUEST_URI` (o que o servidor web recebeu, sem decodificar); só na falta dele, do
     * `getRequestTarget()` do PSR-7, que algumas implementações normalizam. O corpo é lido dos bytes do stream, no máximo 64 KiB + 1.
     *
     * @return array{0: RequestView, 1: ServerRequestInterface}
     */
    public static function view(ServerRequestInterface $request, Logger $logger, ?StreamFactoryInterface $streams): array
    {
        $server = $request->getServerParams();
        $target = is_string($server['REQUEST_URI'] ?? null) && $server['REQUEST_URI'] !== '' ? $server['REQUEST_URI'] : $request->getRequestTarget();

        $pairs = [];
        $hasHost = false;
        foreach ($request->getHeaders() as $name => $values) {
            foreach ($values as $value) {
                $pairs[] = [strtolower((string) $name), (string) $value];
            }
            $hasHost = $hasHost || strtolower((string) $name) === 'host';
        }
        if (!$hasHost && $request->getUri()->getHost() !== '') {
            $port = $request->getUri()->getPort();
            $pairs[] = ['host', $request->getUri()->getHost() . ($port !== null ? ':' . $port : '')];
        }
        $https = strtolower((string) ($server['HTTPS'] ?? ''));
        $encrypted = $request->getUri()->getScheme() === 'https' || $https === 'on' || $https === '1';
        $remote = is_string($server['REMOTE_ADDR'] ?? null) ? $server['REMOTE_ADDR'] : null;

        [$body, $tooLarge, $request] = self::rawBody($request, $logger, $streams);

        return [new RequestView($request->getMethod(), $target, $pairs, $remote, $encrypted, $body, $tooLarge), $request];
    }

    /** @return array{0: ?string, 1: bool, 2: ServerRequestInterface} */
    private static function rawBody(ServerRequestInterface $request, Logger $logger, ?StreamFactoryInterface $streams): array
    {
        $limit = EnvelopeBuilder::MAX_BODY_BYTES;
        $stream = $request->getBody();
        $size = $stream->getSize();
        if ($size !== null && $size > $limit) {
            return [null, true, $request];
        }
        $seekable = $stream->isSeekable();
        try {
            if ($seekable) {
                $stream->rewind();
            }
            $buffer = '';
            while (!$stream->eof() && strlen($buffer) <= $limit) {
                $chunk = $stream->read(min(8192, $limit + 1 - strlen($buffer)));
                if ($chunk === '') {
                    break;
                }
                $buffer .= $chunk;
            }
        } catch (\Throwable) {
            $logger->error('Sentomaru: não foi possível ler o corpo cru da requisição PSR-7.');

            return [null, false, $request];
        }
        if (strlen($buffer) > $limit) {
            return [null, true, $request];
        }
        if ($seekable) {
            $stream->rewind(); // o controlador lê o mesmo corpo depois
        } elseif ($streams !== null) {
            $request = $request->withBody($streams->createStream($buffer));
        } else {
            $logger->error('Sentomaru: o corpo da requisição não é rebobinável e não há StreamFactory; passe uma ao middleware.');

            return [null, false, $request];
        }

        return [$buffer, false, $request];
    }

    /** @param array<string, mixed> $body @param array<string, string> $headers */
    public static function json(ResponseFactoryInterface $factory, int $status, array $body, array $headers = []): ResponseInterface
    {
        $response = $factory->createResponse($status)->withHeader('Content-Type', 'application/json');
        foreach ($headers as $name => $value) {
            $response = $response->withHeader($name, $value);
        }
        $response->getBody()->write($body === [] ? '{}' : json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR));

        return $response;
    }
}
