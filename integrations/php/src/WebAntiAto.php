<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Plano 46 / W-B11 + W-B12 + W-B14 (#608/#609, porte #635): os membros Anti-ATO do contrato Fraud v1.2 e a leitura dos cabeçalhos
 * `X-Sentomaru-Edge-*` dos conectores de borda. Mesmo comportamento do porte Node (`antiAtoWebSignals`, `leakedCredentialSignal`,
 * `edgeWebSignals`) e do adaptador .NET 4.37.0; casos neutros em `contracts/sdk/web-anti-ato-vectors-v1.json`.
 */
final class WebAntiAto
{
    private const JA4_SHAPE = '/\A[0-9a-z]{10}_[0-9a-f]{12}_[0-9a-f]{12}\z/';
    private const KEYS = ['leakedCredentialHit', 'ja4Automation', 'ja4Fingerprint', 'asnDatacenterOrTor', 'cdpAutomation'];
    private const PROVIDERS = ['cloudflare', 'aws-cloudfront', 'fastly-compute', 'envoy', 'nginx'];
    private const ALIASES = ['cloudfront' => 'aws-cloudfront', 'fastly' => 'fastly-compute'];

    /**
     * Keeps only the members the backend really declared, by wire name. A null or absent value is left out (never sent as false); a text
     * or a number is not a boolean; a `ja4Fingerprint` outside the JA4 shape is dropped. Null when nothing is left.
     *
     * @param array<string, mixed>|null $signals
     * @return array<string, bool|string>|null
     */
    public static function webSignals(?array $signals): ?array
    {
        $out = [];
        foreach (self::KEYS as $key) {
            $value = $signals[$key] ?? null;
            if ($key === 'ja4Fingerprint') {
                if (is_string($value) && preg_match(self::JA4_SHAPE, $value) === 1) {
                    $out[$key] = $value;
                }
            } elseif (is_bool($value)) {
                $out[$key] = $value;
            }
        }

        return $out === [] ? null : $out;
    }

    /**
     * Fail-open (#608, ExampleBackend#1819): a leaked-credential check that did not complete (`checked` not true) declares nothing, never
     * "not leaked"; only the boolean `compromised` goes out, as `leakedCredentialHit`.
     *
     * @param array<string, mixed>|null $result
     * @return array{leakedCredentialHit: bool}|null
     */
    public static function leakedCredentialSignal(?array $result): ?array
    {
        if (($result['checked'] ?? null) !== true || !is_bool($result['compromised'] ?? null)) {
            return null;
        }

        return ['leakedCredentialHit' => $result['compromised']];
    }

    /**
     * Maps the edge connectors' headers to Anti-ATO web signals ONLY when the integrator trusts its edge (`$trustEdgeHeaders`, default
     * false) and the provider is listed: a client reaching the origin without the edge can forge them. The switch alone is not trust:
     * the request must carry exactly one `X-Sentomaru-Edge-Auth` equal (fixed time) to `$sharedSecret` (16 to 512 visible ASCII, the
     * value configured on the connector); with the switch on and no valid secret nothing is read (fail closed). The JA4 text goes as
     * `ja4Fingerprint` (the server matches its curated table); an ASN declares `asnDatacenterOrTor: true` only when it is in the
     * integrator's own list (nothing is downloaded), otherwise nothing. Providers are the names the connectors stamp; `cloudfront` and
     * `fastly` are aliases.
     *
     * @param array<string, string|list<string>> $headers name => value or values, any case (PSR-7 `getHeaders()` fits)
     * @param list<string> $trustedProviders
     * @param list<int> $datacenterOrTorAsns
     * @return array<string, bool|string>|null
     */
    public static function edgeWebSignals(
        array $headers,
        bool $trustEdgeHeaders = false,
        ?string $sharedSecret = null,
        array $trustedProviders = [],
        array $datacenterOrTorAsns = [],
    ): ?array {
        if (!$trustEdgeHeaders || $trustedProviders === [] || $sharedSecret === null
            || preg_match('/\A[!-~]{16,512}\z/', $sharedSecret) !== 1) {
            return null;
        }
        $auth = self::single($headers, 'x-sentomaru-edge-auth', 512);
        if ($auth === null || !hash_equals(hash('sha256', $sharedSecret, true), hash('sha256', $auth, true))) {
            return null;
        }
        $stamped = self::single($headers, 'x-sentomaru-edge-provider', 64);
        $provider = $stamped === null ? '' : self::canonical($stamped);
        if (!in_array($provider, self::PROVIDERS, true)
            || !in_array($provider, array_map(self::canonical(...), $trustedProviders), true)) {
            return null;
        }
        $ja4 = self::single($headers, 'x-sentomaru-edge-ja4', 64);
        $asnText = self::single($headers, 'x-sentomaru-edge-asn', 64);
        $asnText = $asnText === null ? null : self::trim($asnText);
        $asn = $asnText !== null && preg_match('/\A[0-9]{1,10}\z/', $asnText) === 1 ? (int) $asnText : 0;
        $listed = $asn > 0 && in_array($asn, array_map('intval', $datacenterOrTorAsns), true);

        return self::webSignals([
            'ja4Fingerprint' => $ja4 === null ? null : self::trim($ja4),
            'asnDatacenterOrTor' => $listed ? true : null,
        ]);
    }

    /** @param array<string, string|list<string>> $headers */
    private static function single(array $headers, string $name, int $limit): ?string
    {
        $values = [];
        foreach ($headers as $key => $value) {
            if (is_string($key) && strtolower($key) === $name) {
                array_push($values, ...(is_array($value) ? array_values($value) : [$value]));
            }
        }
        if (count($values) !== 1 || !is_string($values[0])) {
            return null;
        }
        $length = mb_strlen($values[0], 'UTF-8');

        return $length > 0 && $length <= $limit && !str_contains($values[0], ',') ? $values[0] : null;
    }

    private static function canonical(string $value): string
    {
        $v = strtolower(self::trim($value));

        return self::ALIASES[$v] ?? $v;
    }

    private static function trim(string $value): string
    {
        return preg_replace('/\A\s+|\s+\z/u', '', $value) ?? $value;
    }
}
