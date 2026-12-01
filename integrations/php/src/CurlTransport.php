<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Transporte padrão sobre ext-curl. Verifica o certificado e o nome do servidor (sem desligar), não segue redirecionamentos (o token de
 * workload nunca vai a um `Location`) e recusa resposta acima do limite.
 */
final class CurlTransport implements Transport
{
    public function send(string $method, string $url, array $headers, ?string $body, int $timeoutMs, int $maxResponseBytes): TransportResponse
    {
        $handle = curl_init();
        if ($handle === false) {
            throw new TransportException('curl_init failed');
        }
        $lines = [];
        foreach ($headers as $name => $value) {
            $lines[] = $name . ': ' . $value;
        }
        $lines[] = 'Expect:';
        $received = '';
        $truncated = false;
        $responseHeaders = [];
        curl_setopt_array($handle, [
            CURLOPT_URL => $url,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $lines,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT_MS => $timeoutMs,
            CURLOPT_CONNECTTIMEOUT_MS => $timeoutMs,
            CURLOPT_NOSIGNAL => true,
            CURLOPT_HEADERFUNCTION => static function ($ch, string $line) use (&$responseHeaders): int {
                $colon = strpos($line, ':');
                if ($colon !== false) {
                    $responseHeaders[strtolower(trim(substr($line, 0, $colon)))] = trim(substr($line, $colon + 1));
                }

                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($ch, string $chunk) use (&$received, &$truncated, $maxResponseBytes): int {
                if (strlen($received) + strlen($chunk) > $maxResponseBytes) {
                    $truncated = true;

                    return 0; // aborta a transferência
                }
                $received .= $chunk;

                return strlen($chunk);
            },
        ]);
        if ($body !== null) {
            curl_setopt($handle, CURLOPT_POSTFIELDS, $body);
        }
        $ok = curl_exec($handle);
        $status = (int) curl_getinfo($handle, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($handle);
        curl_close($handle);
        if (!$truncated && ($ok === false || $errno !== 0)) {
            throw new TransportException('curl error ' . $errno);
        }

        return new TransportResponse($status, $responseHeaders, $received, $truncated);
    }
}
