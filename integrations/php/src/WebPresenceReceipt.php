<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Plano 46 / W-B02 (paridade com o Sentomaru.AspNetCore): conferência offline do recibo de presença web. A asserção WebAuthn quem confere é
 * o servidor Sentomaru; aqui só se confere o RECIBO que o servidor emitiu, com a chave pública do Trust já publicada (ECDSA P-256, SHA-256,
 * assinatura IEEE P1363 de 64 bytes, convertida para DER para o ext-openssl), sem segredo nenhum.
 */
final class WebPresenceReceipt
{
    public const SCHEMA = 'sentomaru-web-presence-receipt/2';

    // The largest verifiedAt the other ports accept (2^53 - 1, the JavaScript safe integer).
    private const MAX_VERIFIED_AT = 9007199254740991;

    /** base64url sem preenchimento, exatamente `$length` bytes, e canônico (os bits baixos do último caractere zerados). */
    public static function canonicalBase64Url(mixed $text, int $length): bool
    {
        if (!is_string($text) || strlen($text) !== intdiv($length * 4 + 2, 3) || preg_match('/\A[A-Za-z0-9_-]+\z/', $text) !== 1) {
            return false;
        }
        $raw = base64_decode(strtr($text, '-_', '+/'), true);

        return $raw !== false && strlen($raw) === $length && rtrim(strtr(base64_encode($raw), '+/', '-_'), '=') === $text;
    }

    /**
     * Os bytes que a chave do Trust assinou: os 12 membros unidos por LF, sem LF final. `null` quando o schema não é a v2 ou um membro está
     * fora do formato.
     *
     * @param array<string, mixed> $r
     */
    public static function message(array $r): ?string
    {
        $match = static fn (string $pattern, mixed $v): bool => is_string($v) && preg_match($pattern, $v) === 1;
        $verifiedAt = $r['verifiedAt'] ?? null;
        $rpId = $r['rpId'] ?? null;
        if (($r['schema'] ?? null) !== self::SCHEMA
            || !$match('/\A[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}\/[a-z0-9][a-z0-9-]{0,62}\z/', $r['scope'] ?? null)
            || !$match('/\A[A-Za-z0-9._:-]{1,128}\z/', $r['subjectRef'] ?? null)
            || !$match('/\A[a-z0-9._-]{1,64}\z/', $r['operation'] ?? null)
            || !$match('/\A[A-Za-z0-9._:-]{1,128}\z/', $r['operationId'] ?? null)
            || !self::canonicalBase64Url($r['payloadDigest'] ?? null, 32) || !self::canonicalBase64Url($r['nonce'] ?? null, 16)
            || !self::canonicalBase64Url($r['credentialIdSha256'] ?? null, 32) || !is_bool($r['userVerified'] ?? null)
            || !is_string($rpId) || strlen($rpId) > 253
            || !$match('/\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z/', $rpId)
            || !$match('/\A[a-z0-9][a-z0-9.-]{0,79}\z/', $r['keyId'] ?? null)
            || !is_int($verifiedAt) || $verifiedAt < 0 || $verifiedAt > self::MAX_VERIFIED_AT) {
            return null;
        }

        return implode("\n", [$r['schema'], $r['scope'], $r['subjectRef'], $r['operation'], $r['operationId'], $r['payloadDigest'], $r['nonce'],
            $r['credentialIdSha256'], $r['userVerified'] ? 'uv' : 'up', $rpId, (string) $verifiedAt, $r['keyId']]);
    }

    /**
     * Confere o recibo com a chave pública do Trust do `keyId` dele (PEM de `/.well-known/sentomaru-trust-keys/keys/{keyId}.pub`).
     * `$publicKey` é o PEM, ou uma função `keyId => PEM|null` (só a chave que o próprio recibo nomeia confere). Falso para qualquer outra
     * coisa; nunca lança. Prova que o servidor Sentomaru emitiu o recibo, não que é recente nem desta operação: compare `verifiedAt` com a
     * sua janela e use `matches`.
     *
     * @param array<string, mixed>|null $receipt
     * @param string|callable(string): ?string|null $publicKey
     */
    public static function verify(?array $receipt, string|callable|null $publicKey): bool
    {
        if ($receipt === null) {
            return false;
        }
        $message = self::message($receipt);
        if ($message === null || !self::canonicalBase64Url($receipt['signature'] ?? null, 64)) {
            return false;
        }
        $pem = $publicKey;
        if (is_callable($publicKey) && !is_string($publicKey)) {
            try {
                $pem = $publicKey($receipt['keyId']);
            } catch (\Throwable) {
                return false;
            }
        }
        if (!is_string($pem) || trim($pem) === '') {
            return false;
        }
        try {
            $key = @openssl_pkey_get_public($pem);
            if ($key === false) {
                return false;
            }
            $details = openssl_pkey_get_details($key);
            if ($details === false || $details['type'] !== OPENSSL_KEYTYPE_EC || ($details['ec']['curve_name'] ?? null) !== 'prime256v1') {
                return false;
            }
            $raw = (string) base64_decode(strtr($receipt['signature'], '-_', '+/'), true);

            return openssl_verify($message, self::p1363ToDer($raw), $key, OPENSSL_ALGO_SHA256) === 1;
        } finally {
            while (openssl_error_string() !== false) {
                // drain the OpenSSL error queue: a refused key or signature leaves nothing behind for the caller
            }
        }
    }

    /**
     * O recibo é deste escopo (`org/app/env`), conta, operação, id e resumo (comparação exata). Sozinho não prova nada: junto de `verify`.
     *
     * @param array<string, mixed> $receipt
     * @param array{scope: string, subjectRef: string, operation: string, operationId: string, payloadDigest: string} $expected
     */
    public static function matches(array $receipt, array $expected): bool
    {
        foreach (['scope', 'subjectRef', 'operation', 'operationId', 'payloadDigest'] as $member) {
            if (($receipt[$member] ?? null) !== ($expected[$member] ?? null) || !isset($expected[$member])) {
                return false;
            }
        }

        return true;
    }

    /** The 64-byte r||s signature as the DER SEQUENCE of two INTEGERs that openssl_verify reads. */
    private static function p1363ToDer(string $raw): string
    {
        $integer = static function (string $bytes): string {
            $bytes = ltrim($bytes, "\0");
            if ($bytes === '' || (ord($bytes[0]) & 0x80) !== 0) {
                $bytes = "\0" . $bytes;
            }

            return "\x02" . chr(strlen($bytes)) . $bytes;
        };
        $body = $integer(substr($raw, 0, 32)) . $integer(substr($raw, 32, 32));

        return "\x30" . chr(strlen($body)) . $body;
    }
}
