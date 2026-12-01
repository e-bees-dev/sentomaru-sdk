import Foundation
@testable import Sentomaru
@testable import SentomaruCore
import XCTest
#if canImport(Darwin)
import Darwin
#endif

/// D-19 (catalog 1.16.0): `native_instrumentation` on iOS, opt-in and consultive. Same ids, indicator codes and states as the
/// Android detector (`NativeInstrumentationDetectorTest`).
final class NativeInstrumentationTests: XCTestCase {
    private func observe(_ environment: SignalsEnvironment) throws -> SignalObservation {
        let snapshot = SignalsTests.collector(environment).snapshot(instrumentation: true)
        return try XCTUnwrap(snapshot.observations.first { $0.capabilityId == "native_instrumentation" })
    }

    func testCleanDeviceIsNotDetectedWithAllFiveChecksRun() throws {
        let o = try observe(SignalsTests.environment())
        XCTAssertEqual(o.state, .notDetected)
        XCTAssertEqual(o.detail, ["indicators": "none"])
        XCTAssertEqual(o.version, "1.0.0")
        XCTAssertEqual(o.source, "client_observed")
    }

    func testEachIndicatorAloneIsDetected() throws {
        let cases: [(String, SignalsEnvironment)] = [
            ("tracer_attached", SignalsTests.environment(traced: .success(true))),
            ("frida_map", SignalsTests.environment(images: ["/private/var/containers/Bundle/Application/X/FridaGadget.dylib"])),
            ("frida_map", SignalsTests.environment(images: ["/usr/lib/frida-agent-64.dylib"])),
            ("hook_map", SignalsTests.environment(images: ["/var/jb/usr/lib/libellekit.dylib"])),
            ("hook_map", SignalsTests.environment(images: ["/Library/MobileSubstrate/DynamicLibraries/Tweak.dylib"])),
            ("dyld_insert", SignalsTests.environment(dyldInsert: true)),
            ("frida_port", SignalsTests.environment(fridaPort: true)),
        ]
        for (indicator, environment) in cases {
            let o = try observe(environment)
            XCTAssertEqual(o.state, .detected, indicator)
            XCTAssertEqual(o.detail["indicators"], indicator)
            XCTAssertNil(o.detail["partial"], indicator)
        }
    }

    func testIndicatorsComeInTheFixedOrder() throws {
        let environment = SignalsTests.environment(traced: .success(true), images: ["frida-gadget.dylib", "libsubstitute.dylib"],
                                                   dyldInsert: true, fridaPort: true)
        let o = try observe(environment)
        XCTAssertEqual(o.detail["indicators"], "tracer_attached,frida_map,hook_map,dyld_insert,frida_port")
    }

    func testAnUnrelatedLibraryWithFridaInItsNameDoesNotMatch() throws {
        let o = try observe(SignalsTests.environment(images: ["/usr/lib/libfridayplanner.dylib", "/usr/lib/libSystem.B.dylib"]))
        XCTAssertEqual(o.state, .notDetected)
    }

    func testAMissingCheckMakesTheResultUnknownWithItsCode() throws {
        struct Failed: Error {}
        let o = try observe(SignalsTests.environment(traced: .failure(Failed()), dyldInsert: nil, fridaPort: nil))
        XCTAssertEqual(o.state, .unknown)
        XCTAssertEqual(o.detail["indicators"], "none")
        XCTAssertEqual(o.detail["partial"], "tracer_pid,dyld_insert,frida_port")
        let one = try observe(SignalsTests.environment(fridaPort: nil))
        XCTAssertEqual(one.state, .unknown)
        XCTAssertEqual(one.detail["partial"], "frida_port")
    }

    func testAnIndicatorStandsEvenWhenAnotherCheckDidNotRun() throws {
        let o = try observe(SignalsTests.environment(images: ["frida-agent.dylib"], fridaPort: nil))
        XCTAssertEqual(o.state, .detected)
        XCTAssertEqual(o.detail, ["indicators": "frida_map", "partial": "frida_port"])
    }

    func testSimulatorAndOtherRuntimesAreUnknownNeverClean() throws {
        for runtime in [SignalsEnvironment.Runtime.simulator, .other] {
            let o = try observe(SignalsTests.environment(runtime, traced: .success(true), images: ["frida-agent.dylib"], dyldInsert: true, fridaPort: true))
            XCTAssertEqual(o.state, .unknown)
            XCTAssertEqual(o.detail, ["indicators": "none", "partial": "not_ios_device"])
        }
    }

    func testItIsOptInAndKeepsTheOtherGroupsUnchanged() throws {
        let collector = SignalsTests.collector(SignalsTests.environment())
        XCTAssertNil(collector.snapshot().observations.first { $0.capabilityId == "native_instrumentation" })
        XCTAssertNil(collector.snapshot(rasp: true, appIntegrity: true, screen: true, session: true)
            .observations.first { $0.capabilityId == "native_instrumentation" })
        let all = collector.snapshot(rasp: true, appIntegrity: true, screen: true, session: true, instrumentation: true)
        XCTAssertEqual(all.observations.last?.capabilityId, "native_instrumentation")
        XCTAssertEqual(SignalsCollector.instrumentationCapabilityIds, ["native_instrumentation"])
        XCTAssertEqual(all.observations.map(\.capabilityId).filter { $0 == "native_instrumentation" }.count, 1)
        XCTAssertNoThrow(try all.headerValue())
    }

    func testDetailCarriesOnlyFixedCodes() throws {
        let o = try observe(SignalsTests.environment(traced: .success(true), images: ["/private/var/secret/Frida-Gadget.dylib"], dyldInsert: true))
        let allowed = Set(["indicators", "partial"])
        XCTAssertTrue(Set(o.detail.keys).isSubset(of: allowed))
        let json = SignalsTests.collector(SignalsTests.environment(images: ["/private/var/secret/frida-gadget.dylib"]))
            .snapshot(instrumentation: true).json()
        XCTAssertFalse(json.contains("secret"))
        XCTAssertFalse(json.contains("dylib"))
    }

    // MARK: - The live port probe, on an ephemeral local port

    private func listener() throws -> (fd: Int32, port: UInt16) {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = UInt32(0x7F00_0001).bigEndian
        let bound = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(listen(fd, 1), 0)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(fd, $0, &length) }
        }
        XCTAssertEqual(named, 0)
        return (fd, UInt16(bigEndian: address.sin_port))
    }

    func testLiveProbeSeesAnAcceptingPortAndARefusingOne() throws {
        let (fd, port) = try listener()
        XCTAssertEqual(NativeInstrumentationProbe.portOpen(port), true)
        close(fd)
        XCTAssertEqual(NativeInstrumentationProbe.portOpen(port), false)
    }

    func testLiveDyldInsertReaderFollowsTheEnvironment() {
        unsetenv("DYLD_INSERT_LIBRARIES")
        XCTAssertEqual(NativeInstrumentationProbe.liveDyldInsertSet(), false)
    }
}
