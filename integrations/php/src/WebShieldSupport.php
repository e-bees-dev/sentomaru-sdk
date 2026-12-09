<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Plano 46 / W-B02 (#601) + W-B10 + W-B15 (#607):
 * Shield Web non-PII device/reference helpers, per-operation fail-open/fail-closed resilience,
 * and context-aware sliding-window rate limiting for PHP backends.
 */
final class WebShieldSupport
{
    public static function webDeviceId(string $tenantPart, string $userPart, string $browserClass = 'web'): string
    {
        // The .NET form: a blank part falls back, '|' becomes '_', nothing is trimmed.
        $part = static fn (string $v, string $fallback): string => trim($v) === '' ? $fallback : str_replace('|', '_', $v);
        $t = $part($tenantPart, '-');
        $u = $part($userPart, '-');
        $b = $part($browserClass, 'web');

        return 'web-' . substr(hash('sha256', "{$t}|{$u}|{$b}"), 0, 32);
    }

    /** The .NET SentomaruWebPseudonym.Derive: 43 base64url characters of HMAC-SHA256 over `domain|part|part`. */
    public static function pseudonymizeRef(string $hmacKey, string $domain, string ...$parts): string
    {
        if (trim($hmacKey) === '' || trim($domain) === '' || $parts === []) {
            throw new \InvalidArgumentException('hmacKey, domain e ao menos uma parte são obrigatórios.');
        }
        $mac = hash_hmac('sha256', $domain . '|' . implode('|', $parts), $hmacKey, true);

        return rtrim(strtr(base64_encode($mac), '+/', '-_'), '=');
    }

    /** The advisory answer of the web evaluation: `advisory: true`, `mode: "shadow"` and a non-empty `recommendation`. */
    public static function isAdvisoryAnswer(?array $data): bool
    {
        return $data !== null && ($data['advisory'] ?? null) === true && ($data['mode'] ?? null) === 'shadow'
            && is_string($data['recommendation'] ?? null) && $data['recommendation'] !== '';
    }

    /**
     * The enforced answer of contract v2: `advisory: false`, `mode: "enforce"`, `recommendation: "challenge"`, `challengeKind: "step_up"`.
     * Valid only to a call that sent `Sentomaru-Web-Contract: 2`; the server sends no `enforced` field.
     */
    public static function isEnforcedAnswer(?array $data): bool
    {
        return $data !== null && ($data['advisory'] ?? null) === false && ($data['mode'] ?? null) === 'enforce'
            && ($data['recommendation'] ?? null) === 'challenge' && ($data['challengeKind'] ?? null) === 'step_up';
    }

    /** @param array<string, string> $operationResilience */
    public static function isFailClosed(array $operationResilience, string $operation): bool
    {
        return isset($operationResilience[$operation])
            && strtolower($operationResilience[$operation]) === 'fail-closed';
    }

    /** Live keys cap: a new key over it is answered as would-block and never stored. */
    public const MAX_KEYS = 100_000;

    /** @var array<string, list<float>> */
    private array $buckets = [];

    private int $limit;
    private float $windowSeconds;
    private string $mode;
    /** @var callable(): float */
    private $clock;

    /** SAPIs that start every request with a fresh process state: an in-process limiter never limits there. */
    private const PER_REQUEST_SAPIS = ['fpm-fcgi', 'cgi-fcgi', 'cgi'];

    private bool $perRequestProcess;
    private static bool $warnedPerRequest = false;

    /**
     * @param callable(): float|null $clock
     * @param string|null $sapi PHP SAPI name; null reads php_sapi_name() (tests pass it explicitly)
     */
    public function __construct(int $limit = 60, float $windowSeconds = 60.0, string $mode = 'observe', ?callable $clock = null, private int $maxKeys = self::MAX_KEYS, ?string $sapi = null)
    {
        $this->perRequestProcess = in_array($sapi ?? PHP_SAPI, self::PER_REQUEST_SAPIS, true);
        $this->limit = max(1, $limit);
        $this->windowSeconds = $windowSeconds > 0 ? $windowSeconds : 60.0;
        $this->mode = strtolower($mode) === 'enforce' ? 'enforce' : 'observe';
        $this->clock = $clock ?? static fn (): float => microtime(true);
    }

    /**
     * Plano 46 / W-B10 (#607): sliding-window check keyed by (tenant, subject, session, operation).
     *
     * Bounded: at most MAX_KEYS live keys, expired buckets are pruned when the cap is reached, and the key is a SHA-256 of the four
     * parts, so no raw subject or session id stays in memory.
     *
     * IN-PROCESS ONLY: the buckets live in this object's array. Under PHP-FPM (or any per-request process model)
     * every request starts with an empty array, so this method never limits there. Limit at the Sentomaru gateway
     * verifier (route member rateLimit) or with a store shared by the workers; this package ships no store.
     * So under PHP-FPM/CGI the answer is mode 'unsupported' (allowed, never would-block) and a warning goes to the PHP
     * error log once per process: it is never a silent "allowed" that reads as if a limit had been checked (#628).
     *
     * @return array{allowed: bool, wouldBlock: bool, mode: string, count: int, limit: int, retryAfterSeconds: int}
     */
    public function checkRateLimit(string $tenant, string $subject, string $session, string $operation): array
    {
        if ($this->perRequestProcess) {
            if (!self::$warnedPerRequest) {
                self::$warnedPerRequest = true;
                error_log('sentomaru: WebShieldSupport::checkRateLimit is in-process only and does not limit under PHP-FPM/CGI; '
                    . 'limit at the Sentomaru gateway verifier or with a store shared by the workers (mode=unsupported)');
            }

            return [
                'allowed' => true,
                'wouldBlock' => false,
                'mode' => 'unsupported',
                'count' => 0,
                'limit' => $this->limit,
                'retryAfterSeconds' => 0,
            ];
        }

        $key = hash('sha256', self::clean($tenant, '-') . '|' . self::clean($subject, '-') . '|'
            . self::clean($session, '-') . '|' . self::clean($operation, '-'));
        $now = (float) ($this->clock)();
        $cutoff = $now - $this->windowSeconds;

        if (!isset($this->buckets[$key]) && count($this->buckets) >= $this->maxKeys) {
            $this->buckets = array_filter($this->buckets, static fn (array $hits): bool => $hits !== [] && end($hits) > $cutoff);
            if (count($this->buckets) >= $this->maxKeys) {
                return [
                    'allowed' => $this->mode === 'observe',
                    'wouldBlock' => true,
                    'mode' => $this->mode,
                    'count' => 0,
                    'limit' => $this->limit,
                    'retryAfterSeconds' => max(1, (int) ceil($this->windowSeconds)),
                ];
            }
        }

        $existing = $this->buckets[$key] ?? [];
        $kept = [];
        foreach ($existing as $ts) {
            if ($ts > $cutoff) {
                $kept[] = $ts;
            }
        }

        $wouldBlock = count($kept) >= $this->limit;
        if (!$wouldBlock) {
            $kept[] = $now;
        }
        $this->buckets[$key] = $kept;

        $retry = 0;
        if ($wouldBlock && count($kept) > 0) {
            $retry = max(1, (int) ceil(($kept[0] + $this->windowSeconds) - $now));
        }

        return [
            'allowed' => $this->mode === 'observe' || !$wouldBlock,
            'wouldBlock' => $wouldBlock,
            'mode' => $this->mode,
            'count' => count($kept),
            'limit' => $this->limit,
            'retryAfterSeconds' => $retry,
        ];
    }

    /** Live keys (tests). */
    public function keyCount(): int
    {
        return count($this->buckets);
    }

    private static function clean(string $value, string $fallback): string
    {
        $trimmed = trim($value);
        return $trimmed === '' ? $fallback : str_replace('|', '_', $trimmed);
    }
}
