<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests;

use PHPUnit\Framework\TestCase;
use Sentomaru\Adapter\Transport;
use Sentomaru\Adapter\TransportResponse;
use Sentomaru\Adapter\WebAntiAto;
use Sentomaru\Adapter\WebShieldClient;

/**
 * #635: auxiliares de Anti-ATO e dos cabeçalhos da borda com os mesmos casos neutros dos demais portes
 * (contracts/sdk/web-anti-ato-vectors-v1.json). Classes de falha: valor nulo ou de outro tipo enviado como false; checagem de credencial
 * vazada incompleta enviada como "não vazou"; cabeçalho da borda lido sem a chave, sem o segredo certo ou de provedor não listado;
 * cabeçalho repetido aceito; ASN fora da lista do integrador enviado como "limpo".
 */
final class WebAntiAtoTest extends TestCase
{
    /** @return array<string, mixed> */
    private static function vectors(): array
    {
        $file = file_get_contents(__DIR__ . '/../../../contracts/sdk/web-anti-ato-vectors-v1.json');

        return json_decode((string) $file, true, 64, JSON_THROW_ON_ERROR);
    }

    public function testAntiAtoWebSignalsAndLeakedCredentialSignal(): void
    {
        $vectors = self::vectors();
        self::assertGreaterThanOrEqual(8, count($vectors['antiAtoWebSignals']));
        foreach ($vectors['antiAtoWebSignals'] as $case) {
            self::assertSame($case['expected'], WebAntiAto::webSignals($case['input']), $case['name']);
        }
        foreach ($vectors['leakedCredentialSignal'] as $case) {
            self::assertSame($case['expected'], WebAntiAto::leakedCredentialSignal($case['input']), $case['name']);
        }
    }

    public function testEdgeWebSignalsWithLowerAndMixedCaseNames(): void
    {
        $cases = self::vectors()['edgeWebSignals'];
        self::assertGreaterThanOrEqual(25, count($cases));
        foreach ($cases as $case) {
            $o = $case['options'];
            $args = [$o['trustEdgeHeaders'], $o['sharedSecret'], $o['trustedProviders'], $o['datacenterOrTorAsns']];
            self::assertSame($case['expected'], WebAntiAto::edgeWebSignals($case['headers'], ...$args), $case['name']);
            $mixed = [];
            foreach ($case['headers'] as $name => $values) {
                $mixed[ucwords($name, '-')] = count($values) === 1 ? $values[0] : $values;
            }
            self::assertSame($case['expected'], WebAntiAto::edgeWebSignals($mixed, ...$args), $case['name'] . ' (mixed case)');
        }
    }

    public function testReportWebLoginFraudMergesTheFilteredMembers(): void
    {
        foreach (self::vectors()['reportWebLoginFraud'] as $case) {
            $transport = new class implements Transport {
                public ?string $body = null;

                public function send(string $method, string $url, array $headers, ?string $body, int $timeoutMs, int $maxResponseBytes): TransportResponse
                {
                    $this->body = $body;

                    return new TransportResponse(200, [], '{"decision":"Allow","riskScore":0}');
                }
            };
            $client = new WebShieldClient('https://api.example.test', 'ebees', 'portal', 'hml', 'tok', transport: $transport);
            $input = $case['input'];
            self::assertSame(200, $client->reportWebLoginFraud('uid-1', 'web_login', challengeResult: $input['challengeResult'] ?? '',
                antiAtoSignals: $input['antiAtoSignals'] ?? null)['status']);
            $sent = json_decode((string) $transport->body, true, 64, JSON_THROW_ON_ERROR);
            self::assertSame($case['expectedWebSignals'], $sent['webSignals'] ?? null, $case['name']);
        }
    }
}
