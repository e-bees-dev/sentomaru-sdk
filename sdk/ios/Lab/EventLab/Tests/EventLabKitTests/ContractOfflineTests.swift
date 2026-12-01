import XCTest
@testable import EventLabKit
@testable import Sentomaru

/// O que o laboratório prova SEM rede nem aparelho sobre o que o SDK iOS emite: a versão 1.0.0-rc.1 (pacotes locais), o
/// formato do evento de sinais (`x-sentomaru-signals`) e que o cliente não envia o que o servidor deriva
/// (`attested_version_code` do vetor de replay; contrato de treino de ML, `export=drop`).
final class ContractOfflineTests: XCTestCase {
    private let forbidden = ["attested_version_code", "attestedVersionCode", "versionCode", "version_code"]

    func testVersaoDoSdkERc1() {
        XCTAssertEqual(SdkModesJson.sdkVersion, "1.0.0-rc.1")
        XCTAssertEqual(SdkModesJson.sdk, "sentomaru_ios")
    }

    func testEventoDeSinaisTemOsCamposDoContrato() throws {
        let value = try SignalsCollector().snapshot(rasp: true).headerValue()
        for k in ["catalogVersion", "collectedAt", "durationMs", "observations", "capabilityId", "version", "state", "source", "observedAt", "detail"] {
            XCTAssertTrue(value.contains("\"\(k)\""), k)
        }
        XCTAssertTrue(value.contains("\"source\":\"client_observed\""))
        XCTAssertTrue(value.utf8.allSatisfy { $0 >= 0x20 && $0 <= 0x7E })
        XCTAssertLessThanOrEqual(value.utf8.count, 4096)
        // `platform` aparece como detalhe do sinal os_version (dado do aparelho); o `platform` do vetor de replay é derivado no servidor.
        for n in forbidden { XCTAssertFalse(value.contains(n), n) }
    }

    func testCorpoDeEnrollSoDeclaraSdkModes() throws {
        let cfg = try SentomaruConfig(organization: "o", app: "a", environment: "hml", allowedHosts: ["h.example"],
                                      enrollmentUrl: "https://h.example/v1/o/a/hml/installations")
        let modes = SdkModesJson.encode(cfg)
        for n in forbidden + ["platform"] { XCTAssertFalse(modes.contains(n), n) }
        XCTAssertTrue(modes.contains("\"sdkVersion\":\"1.0.0-rc.1\""))
    }

    func testLogDoLabNuncaImprimeOCampoProibido() {
        var out: [String] = []
        let lock = NSLock()
        let log = LabLog(console: { lock.lock(); out.append($0); lock.unlock() }, persist: { _ in })
        log.line("Snapshot RASP", "OK", "campos: catalogVersion,collectedAt,durationMs,observations=12")
        XCTAssertTrue(out.allSatisfy { l in !forbidden.contains { l.contains($0) } })
    }
}
