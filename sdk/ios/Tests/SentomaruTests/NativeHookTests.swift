import Foundation
@testable import Sentomaru
import XCTest

/// A class of this test image whose one method the swizzle test replaces (never one of the SDK's watched methods).
@objc(SentomaruHookProbe) final class HookProbe: NSObject {
    @objc dynamic func probe() -> Int { 1 }
}

/// w220-19 (catalog 1.25.0): `native_hook_indicated` on iOS, `inline_trampoline` and `symbol_rebound`, with a memory double
/// (every jump encoding, clean prologues, failed reads) and one real read of this process's libsystem on the host.
/// w221-6 (catalog 1.26.0): `symbol_rebound` reads the import tables (all eight functions), and `objc_swizzle`.
final class NativeHookTests: XCTestCase {
    static let libsystem = NativeHookMemory.Image(base: 0x1_8000_0000, system: true)
    static let libdyld = NativeHookMemory.Image(base: 0x1_8200_0000, system: true)
    static let foundation = NativeHookMemory.Image(base: 0x1_8400_0000 + 0x100_0000, system: true)
    static let tweak = NativeHookMemory.Image(base: 0x1_8600_0000, system: false)
    static let sdk = NativeHookMemory.Image(base: 0x1_0000_0000, system: false)
    static let mainExecutable = NativeHookMemory.Image(base: 0x1_0200_0000, system: false)

    /// A function at `0x1_8000_1000` in libsystem; images are ranges of 16 MiB from their base.
    final class Fake: @unchecked Sendable {
        var symbols: [String: UInt] = [:]
        /// One slot of the SDK's image per name (the common case); `slots` overrides it.
        var imports: [String: UInt] = [:]
        var slots: [String: [NativeHookMemory.ImportSlot]] = [:]
        var tablesUnreadable = false
        var methods: [String: NativeHookMemory.MethodRead] = Dictionary(uniqueKeysWithValues:
            SignalsCollector.objcWatchedMethods.enumerated().map { i, m in
                ("\(m.0) \(m.1)", .init(implementation: NativeHookTests.foundation.base + 0x1000 + UInt(i) * 0x10,
                                        classAddress: NativeHookTests.foundation.base + 0x80_0000 + UInt(i) * 0x10))
            })
        var bytes: [UInt: [UInt8]] = [:]
        var images: [NativeHookMemory.Image] = [NativeHookTests.libsystem, NativeHookTests.libdyld, NativeHookTests.foundation,
                                                NativeHookTests.tweak, NativeHookTests.sdk, NativeHookTests.mainExecutable]
        var failedReads: Set<UInt> = []

        var memory: NativeHookMemory {
            NativeHookMemory(
                resolve: { self.symbols[$0] },
                imports: { name in
                    if self.tablesUnreadable { return nil }
                    if let slots = self.slots[name] { return slots }
                    return self.imports[name].map { [.init(value: $0, importer: NativeHookTests.sdk)] } ?? []
                },
                read: { address, count in
                    guard !self.failedReads.contains(address) else { return nil }
                    if let exact = self.bytes[address] { return Array(exact.prefix(count)) }
                    return [UInt8](repeating: 0x1F, count: count) // NOPs never match a jump
                },
                image: { address in self.images.first { address >= $0.base && address < $0.base + 0x100_0000 } },
                method: { self.methods["\($0) \($1)"] })
        }
    }

    static func words(_ w: [UInt32]) -> [UInt8] {
        (w + [UInt32](repeating: 0xD503_201F, count: max(0, 4 - w.count))).flatMap { v in (0..<4).map { UInt8((v >> (8 * $0)) & 0xFF) } }
    }

    static let pc: UInt = 0x1_8000_1000
    /// PACIBSP; STP X29, X30, [SP, #-16]!; MOV X29, SP; NOP: a stock prologue.
    static let clean = words([0xD503_237F, 0xA9BF_7BFD, 0x9100_03FD, 0xD503_201F])

    static func branch(from pc: UInt, to target: UInt) -> UInt32 {
        let delta = (Int64(bitPattern: UInt64(target)) - Int64(bitPattern: UInt64(pc))) >> 2
        return 0x1400_0000 | UInt32(truncatingIfNeeded: delta) & 0x03FF_FFFF
    }

    func fake(_ prologue: [UInt8], name: String = "open") -> Fake {
        let f = Fake()
        f.symbols = Dictionary(uniqueKeysWithValues: SignalsCollector.hookWatchedSymbols.enumerated().map { i, s in
            (s, Self.pc + UInt(i) * 0x100)
        })
        f.symbols[name] = Self.pc
        for (s, a) in f.symbols where s != name { f.bytes[a] = Self.clean }
        f.bytes[Self.pc] = prologue
        return f
    }

    func scan(_ f: Fake) -> NativeHookScan.Result {
        NativeHookScan.run(memory: f.memory, symbols: SignalsCollector.hookWatchedSymbols, methods: SignalsCollector.objcWatchedMethods)
    }

    // MARK: - inline_trampoline

    func testCleanProloguesGiveNothing() {
        XCTAssertEqual(scan(fake(Self.clean)), .init())
    }

    func testBranchToAnonymousMemoryIsATrampoline() {
        let f = fake(Self.words([Self.branch(from: Self.pc, to: 0x1_8400_0000)])) // in no image (Frida's trampoline page)
        XCTAssertEqual(scan(f).found, ["inline_trampoline"])
    }

    func testBranchToAForeignImageIsATrampolineAndBackwardsDecodes() {
        let target = Self.tweak.base + 0x40
        let f = fake(Self.words([Self.branch(from: Self.pc, to: target)]))
        XCTAssertEqual(NativeHookScan.decodeJump([Self.branch(from: Self.pc, to: target), 0, 0, 0], pc: Self.pc), .direct(target))
        XCTAssertEqual(scan(f).found, ["inline_trampoline"])
    }

    func testTailCallInsideItsOwnImageOrIntoTheSystemIsNotATrampoline() {
        XCTAssertEqual(scan(fake(Self.words([Self.branch(from: Self.pc, to: Self.pc + 0x2000)]))), .init())
        XCTAssertEqual(scan(fake(Self.words([Self.branch(from: Self.pc, to: Self.libdyld.base + 0x10)]))), .init())
    }

    func testLiteralLoadThenBranchReadsTheSlot() {
        // LDR X16, #8 ; BR X16 ; .quad target
        let ldr: UInt32 = 0x5800_0000 | (2 << 5) | 16
        let f = fake(Self.words([ldr, 0xD61F_0200]))
        f.bytes[Self.pc + 8] = (0..<8).map { UInt8((UInt64(Self.tweak.base + 0x80) >> (8 * UInt64($0))) & 0xFF) }
        XCTAssertEqual(scan(f).found, ["inline_trampoline"])
        // the same with X17, and a slot that cannot be read: partial, never clean
        let g = fake(Self.words([0x5800_0000 | (2 << 5) | 17, 0xD61F_0220]))
        g.failedReads = [Self.pc + 8]
        XCTAssertEqual(scan(g), .init(found: [], notRun: ["inline_trampoline"]))
    }

    func testAdrpAddBranch() {
        // ADRP X16, #1 page ; ADD X16, X16, #0x20 ; BR X16 -> pc page + 0x1000 + 0x20, in no image
        let f = fake(Self.words([0x9000_0010 | (1 << 29), 0x9100_0210 | (0x20 << 10), 0xD61F_0200]))
        f.images = [NativeHookMemory.Image(base: Self.pc - 0x100_0000 + 0x1000, system: true), Self.tweak]
        XCTAssertEqual(NativeHookScan.decodeJump([0x9000_0010 | (1 << 29), 0x9100_0210 | (0x20 << 10), 0xD61F_0200, 0], pc: Self.pc + 0x123),
                       .direct((Self.pc & ~0xFFF) + 0x1000 + 0x20))
        XCTAssertEqual(scan(f).found, ["inline_trampoline"])
    }

    func testOtherFirstInstructionsAreNotJumps() {
        let cases: [[UInt32]] = [
            [0x5800_0040, 0xD61F_0000], // LDR X0, #8 ; BR X0: not a scratch register
            [0x5800_0050, 0xD61F_0220], // LDR X16 ; BR X17: registers differ
            [0x9000_0010, 0x9100_0211, 0xD61F_0220], // ADRP X16 ; ADD X17, X16 ; BR X17
            [0x9400_0010], // BL: a call, not a jump
            [0xD280_0430, 0xD400_1001], // MOV X16, #33 ; SVC #0x80: a syscall stub
        ]
        for w in cases { XCTAssertNil(NativeHookScan.decodeJump(w + [0, 0, 0, 0], pc: Self.pc), "\(w)") }
    }

    func testFailedReadOrUnresolvedSymbolIsPartial() {
        let f = fake(Self.clean)
        f.failedReads = [Self.pc]
        XCTAssertEqual(scan(f), .init(found: [], notRun: ["inline_trampoline"]))
        let g = fake(Self.clean)
        g.symbols["getenv"] = nil
        XCTAssertEqual(scan(g), .init(found: [], notRun: ["inline_trampoline", "symbol_rebound"]))
        let h = fake(Self.words([Self.branch(from: Self.pc, to: 0x1_8400_0000)]))
        h.symbols["getenv"] = nil // a hit stands even when another symbol is missing
        XCTAssertEqual(scan(h), .init(found: ["inline_trampoline"], notRun: ["symbol_rebound"]))
    }

    // MARK: - symbol_rebound

    func testImportPointingOutsideTheSystemIsRebound() {
        let f = fake(Self.clean, name: "getenv")
        f.imports["getenv"] = Self.tweak.base + 0x100
        XCTAssertEqual(scan(f).found, ["symbol_rebound"])
        f.imports["getenv"] = 0x7_0000_0000 // in no image
        XCTAssertEqual(scan(f).found, ["symbol_rebound"])
    }

    func testImportEqualOrInsideTheSameOrASystemImageIsNotRebound() {
        let f = fake(Self.clean, name: "getenv")
        f.imports["getenv"] = Self.pc
        XCTAssertEqual(scan(f), .init())
        f.imports["getenv"] = Self.pc + 0x40 // an alias in the same image
        XCTAssertEqual(scan(f), .init())
        f.imports["getenv"] = Self.libdyld.base + 0x40 // a re-export
        XCTAssertEqual(scan(f), .init())
    }

    /// w221-6: every slot of every image read counts; a slot still in its own importing image is a lazy stub, never a hit.
    func testEverySlotIsReadAndLazyStubsAreSkipped() {
        for name in SignalsCollector.hookWatchedSymbols { // all eight, `open` and `stat` included
            let f = fake(Self.clean, name: name)
            f.slots[name] = [.init(value: Self.pc, importer: Self.sdk), .init(value: Self.tweak.base + 0x8, importer: Self.mainExecutable)]
            XCTAssertEqual(scan(f), .init(found: ["symbol_rebound"]), name)
            f.slots[name] = [.init(value: Self.sdk.base + 0x4000, importer: Self.sdk), .init(value: Self.pc, importer: Self.mainExecutable)]
            XCTAssertEqual(scan(f), .init(), "\(name): a lazy stub of the SDK's own image is not bound yet")
            f.slots[name] = [.init(value: Self.mainExecutable.base + 0x4000, importer: Self.sdk)]
            XCTAssertEqual(scan(f), .init(found: ["symbol_rebound"]), "\(name): a stub of another image is a rebinding")
            f.slots[name] = []
            XCTAssertEqual(scan(f), .init(), "\(name): imported by neither image, nothing to rebind")
        }
    }

    func testUnreadableImportTablesArePartial() {
        let f = fake(Self.clean)
        f.tablesUnreadable = true
        XCTAssertEqual(scan(f), .init(found: [], notRun: ["symbol_rebound"]))
        f.bytes[Self.pc] = Self.words([Self.branch(from: Self.pc, to: 0x1_8400_0000 - 0x10_0000)])
        XCTAssertEqual(scan(f), .init(found: ["inline_trampoline"], notRun: ["symbol_rebound"]))
    }

    // MARK: - objc_swizzle

    func testSwizzledFoundationMethodIsFound() {
        let key = "NSFileManager fileExistsAtPath:"
        let f = fake(Self.clean)
        let clean = f.methods[key]!
        f.methods[key] = .init(implementation: Self.tweak.base + 0x200, classAddress: clean.classAddress)
        XCTAssertEqual(scan(f), .init(found: ["objc_swizzle"]))
        f.methods[key] = .init(implementation: 0x7_0000_0000, classAddress: clean.classAddress) // a block trampoline page
        XCTAssertEqual(scan(f), .init(found: ["objc_swizzle"]))
        f.methods[key] = .init(implementation: Self.libsystem.base + 0x10, classAddress: clean.classAddress) // another system image
        XCTAssertEqual(scan(f), .init())
    }

    func testMethodInTheClassOwnImageIsNotASwizzle() {
        let f = fake(Self.clean)
        f.methods["NSBundle bundlePath"] = .init(implementation: Self.mainExecutable.base + 0x10, classAddress: Self.mainExecutable.base + 0x9000)
        XCTAssertEqual(scan(f), .init())
    }

    func testUnresolvedMethodOrClassIsPartial() {
        let f = fake(Self.clean)
        f.methods["NSProcessInfo isiOSAppOnMac"] = nil
        XCTAssertEqual(scan(f), .init(found: [], notRun: ["objc_swizzle"]))
        let g = fake(Self.clean)
        g.methods["NSProcessInfo isiOSAppOnMac"] = .init(implementation: Self.foundation.base, classAddress: 0x7_0000_0000)
        XCTAssertEqual(scan(g), .init(found: [], notRun: ["objc_swizzle"]))
        g.methods["NSBundle bundlePath"] = .init(implementation: Self.tweak.base, classAddress: Self.foundation.base)
        XCTAssertEqual(scan(g), .init(found: ["objc_swizzle"]), "a hit stands even when another method is missing")
    }

    // MARK: - Collector

    func collector(_ runtime: SignalsEnvironment.Runtime, _ memory: NativeHookMemory?) -> SignalsCollector {
        var environment = SignalsTests.environment(runtime)
        environment.nativeHookMemory = { memory }
        return SignalsTests.collector(environment)
    }

    func testObservationStatesAndFixedCodes() throws {
        func hook(_ runtime: SignalsEnvironment.Runtime, _ f: Fake?) throws -> SignalObservation {
            let snapshot = collector(runtime, f?.memory).snapshot(nativeHook: true)
            XCTAssertEqual(snapshot.observations.last?.capabilityId, "native_hook_indicated")
            return try XCTUnwrap(snapshot.observations.last)
        }
        let clean = try hook(.device, fake(Self.clean))
        XCTAssertEqual(clean.state, .notDetected); XCTAssertEqual(clean.detail, ["indicators": "none"])
        XCTAssertEqual(clean.version, "1.0.0"); XCTAssertEqual(clean.source, "client_observed")

        let both = fake(Self.words([Self.branch(from: Self.pc, to: 0x1_8400_0000 - 0x10_0000)]), name: "getenv")
        both.imports["getenv"] = Self.tweak.base
        let hit = try hook(.device, both)
        XCTAssertEqual(hit.state, .detected); XCTAssertEqual(hit.detail, ["indicators": "inline_trampoline,symbol_rebound"])
        both.methods["NSBundle bundlePath"] = .init(implementation: Self.tweak.base + 0x40, classAddress: Self.foundation.base)
        XCTAssertEqual(try hook(.device, both).detail, ["indicators": "inline_trampoline,symbol_rebound,objc_swizzle"])
        let unresolved = fake(Self.clean); unresolved.methods = [:]; unresolved.tablesUnreadable = true
        XCTAssertEqual(try hook(.device, unresolved).detail, ["indicators": "none", "partial": "symbol_rebound,objc_swizzle"])

        let failed = fake(Self.clean); failed.failedReads = [Self.pc]
        let partial = try hook(.device, failed)
        XCTAssertEqual(partial.state, .unknown); XCTAssertEqual(partial.detail, ["indicators": "none", "partial": "inline_trampoline"])

        for (runtime, f) in [(SignalsEnvironment.Runtime.simulator, fake(Self.clean)), (.other, fake(Self.clean)), (.device, nil)] {
            let off = try hook(runtime, f)
            XCTAssertEqual(off.state, .unknown); XCTAssertEqual(off.detail, ["indicators": "none", "partial": "not_ios_device"])
        }
        XCTAssertFalse(collector(.device, fake(Self.clean).memory).snapshot().observations.contains { $0.capabilityId == "native_hook_indicated" },
                       "opt-in: never in the default group")
        let json = collector(.device, both.memory).snapshot(nativeHook: true).json()
        for leak in ["getenv", "open", "0x", "libsystem", "dylib", "NSBundle", "bundlePath", "NSFileManager"] {
            XCTAssertFalse(json.contains(leak), leak)
        }
    }

    // MARK: - Real reads (host)

    /// The live reader against this process's real libsystem (the macOS host of `swift test`, arm64): every watched symbol
    /// resolves, every prologue reads, nothing jumps out of the system and no import is rebound. On a host that is not arm64
    /// the live reader is nil by design.
    func testLiveReaderOnTheHostFindsNothingAndIsCheap() throws {
        guard let memory = NativeHookMemory.live else { throw XCTSkip("live reader exists on arm64 only") }
        _ = NativeHookScan.run(memory: memory, symbols: SignalsCollector.hookWatchedSymbols) // warm dyld caches
        let start = DispatchTime.now().uptimeNanoseconds
        let rounds = 20
        var result = NativeHookScan.Result()
        for _ in 0..<rounds {
            result = NativeHookScan.run(memory: memory, symbols: SignalsCollector.hookWatchedSymbols,
                                        methods: SignalsCollector.objcWatchedMethods)
        }
        let perRunMs = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000 / Double(rounds)
        XCTAssertEqual(result, .init(), "a clean host must give no indicator and read everything")
        // The import tables of this test image (the SDK linked in) and of the xctest runner: every slot found for the eight
        // names holds what dlsym gives, or a system address (a re-export).
        var imported: [String] = []
        for name in SignalsCollector.hookWatchedSymbols {
            let slots = try XCTUnwrap(memory.imports(name), name)
            if !slots.isEmpty { imported.append(name) }
            for slot in slots { XCTAssertTrue(slot.value == memory.resolve(name) || memory.image(slot.value)?.system == true, name) }
        }
        // `open` and `stat` have no canary (variadic; required-reason API): read only where an image imports them.
        for name in SignalsCollector.hookWatchedSymbols where name != "open" && name != "stat" {
            XCTAssertTrue(imported.contains(name), "\(name) is imported by the SDK (a canary): its slot must be found")
        }
        print("native_hook_indicated host import slots: \(imported.joined(separator: ","))")
        for (cls, selector) in SignalsCollector.objcWatchedMethods {
            XCTAssertNotNil(memory.method(cls, selector), "\(cls) \(selector)")
        }
        XCTAssertLessThan(perRunMs, 5, "budget: \(perRunMs) ms per run")
        print("native_hook_indicated host scan: \(String(format: "%.3f", perRunMs)) ms per run")
    }

    /// A real read of a buffer this test wrote, through `vm_read_overwrite`, and a bad address answered with nil, never a crash.
    func testLiveReadIsReadOnlyAndNeverFaults() throws {
        guard let memory = NativeHookMemory.live else { throw XCTSkip("live reader exists on arm64 only") }
        let bytes: [UInt8] = Array(0..<16)
        let read = bytes.withUnsafeBytes { memory.read(UInt(bitPattern: $0.baseAddress), 16) }
        XCTAssertEqual(read, bytes)
        XCTAssertNil(memory.read(0x10, 16))
        XCTAssertNil(memory.image(0x10))
    }

    /// A real swizzle on the host: the probe method of this test image, replaced by a block implementation, then restored.
    /// Unswizzled, the implementation lies in the class's own image (clean); swizzled, it lies in the runtime's block
    /// trampolines, outside that image (found), unless the runtime maps them inside a system image, which the test reports.
    func testRealSwizzleOfAProbeClassIsSeen() throws {
        guard let memory = NativeHookMemory.live else { throw XCTSkip("live reader exists on arm64 only") }
        let probe = [(NSStringFromClass(HookProbe.self), "probe")]
        XCTAssertEqual(NativeHookScan.run(memory: memory, symbols: [], methods: probe), .init())
        let method = try XCTUnwrap(class_getInstanceMethod(HookProbe.self, #selector(HookProbe.probe)))
        let block: @convention(block) (AnyObject) -> Int = { _ in 2 }
        let original = method_setImplementation(method, imp_implementationWithBlock(block))
        defer { method_setImplementation(method, original) }
        XCTAssertEqual(HookProbe().probe(), 2)
        let read = try XCTUnwrap(memory.method(probe[0].0, probe[0].1))
        if let image = memory.image(read.implementation), image.system {
            print("objc_swizzle host: the block trampoline lies in a system image; a block swizzle is not seen")
        } else {
            XCTAssertEqual(NativeHookScan.run(memory: memory, symbols: [], methods: probe), .init(found: ["objc_swizzle"]))
        }
    }
}
