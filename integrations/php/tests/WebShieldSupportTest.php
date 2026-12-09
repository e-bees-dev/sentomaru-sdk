<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\WebShieldSupport;

final class WebShieldSupportTest extends TestCase
{
    public function testWebDeviceIdPseudonymizeRefAndFailClosed(): void
    {
        $d1 = WebShieldSupport::webDeviceId('t1', 'u1', 'chrome');
        $d2 = WebShieldSupport::webDeviceId('t1', 'u1', 'chrome');
        self::assertSame($d1, $d2);
        self::assertStringStartsWith('web-', $d1);
        self::assertStringNotContainsString('u1', $d1);

        $ref = WebShieldSupport::pseudonymizeRef('secret', 'session', 'raw-sid');
        self::assertSame(43, strlen($ref));
        self::assertStringNotContainsString('raw-sid', $ref);

        self::assertTrue(WebShieldSupport::isFailClosed(['pix_transfer' => 'fail-closed'], 'pix_transfer'));
        self::assertFalse(WebShieldSupport::isFailClosed(['pix_transfer' => 'fail-closed'], 'web_session'));
    }

    public function testContextRateLimiterObserveAndEnforce(): void
    {
        $now = 1700000000.0;
        $clock = static function () use (&$now): float {
            return $now;
        };

        $observe = new WebShieldSupport(1, 10.0, 'observe', $clock);
        self::assertTrue($observe->checkRateLimit('t1', 'u1', 's1', 'pix')['allowed']);
        $obs2 = $observe->checkRateLimit('t1', 'u1', 's1', 'pix');
        self::assertTrue($obs2['allowed']);
        self::assertTrue($obs2['wouldBlock']);

        $enforce = new WebShieldSupport(1, 10.0, 'enforce', $clock);
        self::assertTrue($enforce->checkRateLimit('t1', 'u1', 's1', 'pix')['allowed']);
        $enf2 = $enforce->checkRateLimit('t1', 'u1', 's1', 'pix');
        self::assertFalse($enf2['allowed']);
        self::assertGreaterThanOrEqual(1, $enf2['retryAfterSeconds']);

        $now += 11.0;
        self::assertTrue($enforce->checkRateLimit('t1', 'u1', 's1', 'pix')['allowed']);
    }

    public function testRateLimiterSaysUnsupportedUnderPerRequestSapis(): void
    {
        foreach (['fpm-fcgi', 'cgi-fcgi', 'cgi'] as $sapi) {
            $limiter = new WebShieldSupport(1, 60.0, 'enforce', static fn (): float => 1000.0, WebShieldSupport::MAX_KEYS, $sapi);
            $first = $limiter->checkRateLimit('t1', 'u1', 's1', 'pix');
            $second = $limiter->checkRateLimit('t1', 'u1', 's1', 'pix');
            self::assertSame('unsupported', $first['mode'], $sapi);
            self::assertTrue($second['allowed'], $sapi);
            self::assertFalse($second['wouldBlock'], $sapi);
            self::assertSame(0, $limiter->keyCount(), $sapi);
        }
        $cli = new WebShieldSupport(1, 60.0, 'enforce', static fn (): float => 1000.0, WebShieldSupport::MAX_KEYS, 'cli');
        $cli->checkRateLimit('t1', 'u1', 's1', 'pix');
        self::assertSame('enforce', $cli->checkRateLimit('t1', 'u1', 's1', 'pix')['mode']);
        self::assertFalse($cli->checkRateLimit('t1', 'u1', 's1', 'pix')['allowed']);
    }
}
