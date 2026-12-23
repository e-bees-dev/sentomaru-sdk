import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(MachO)
import MachO
#endif
#if canImport(ObjectiveC)
import ObjectiveC
#endif

/// w220-19 (catalog 1.25.0, consultive, opt-in, observe): the iOS side of `native_hook_indicated` (Android G13), with its
/// own indicators, as `native_instrumentation` does. Public APIs only (`dlsym`, `dladdr`, `vm_read_overwrite`,
/// `_dyld_shared_cache_contains_path`, the `<mach-o/loader.h>` and `<mach-o/nlist.h>` layouts read in place, and the
/// Objective-C runtime's `class_getInstanceMethod` / `method_getImplementation`); the SDK only **reads** its own memory,
/// never writes a code page or a pointer.
///
/// | indicator | how | counts when |
/// |---|---|---|
/// | `inline_trampoline` | first 16 bytes of each function of ``hookWatchedSymbols`` (address by `dlsym(RTLD_DEFAULT, …)`) | the first instruction is an unconditional jump (`B`; `LDR X16/X17, #lit` then `BR X16/X17`; `ADRP X16/X17` + `ADD` then `BR X16/X17`) whose target is in no image, or in an image that is neither the function's own nor the system (dyld shared cache or dyld) |
/// | `symbol_rebound` | for the same eight functions, every import slot of the SDK's image and of the main executable (the indirect symbol table of their `__got`, `__auth_got` and `__la_symbol_ptr` sections, as fishhook reads it, here read-only) against `dlsym(RTLD_DEFAULT, …)` | a slot differs and lies in no image, or in one that is neither the function's own nor the system (fishhook-style rebinding); a slot still pointing into its own image (a lazy stub not bound yet) is skipped |
/// | `objc_swizzle` (w221-6, catalog 1.26.0) | `method_getImplementation` of a fixed list of Foundation methods the SDK's detectors go through (``objcWatchedMethods``) | the implementation lies in no image, or in one that is neither the class's own nor the system (method swizzling by a tweak) |
///
/// `DETECTED` with at least one indicator; `UNKNOWN` `partial` (the indicator names that did not fully run) when a symbol
/// did not resolve or a read failed and nothing was found; `NOT_DETECTED` only when everything was read; `UNKNOWN`
/// `partial=not_ios_device` off an iPhone or iPad (the simulator runs the Mac's libsystem). `detail` carries the fixed codes
/// only, never an address, image, class, method or function name. Evadable: a hook on `dlsym`/`dladdr`/`vm_read_overwrite`
/// or on the Objective-C runtime, a trampoline past the first 16 bytes, a tool that restores the prologue between calls, a
/// rebinding in another image than the two read, and a swizzle of a method outside the list are not seen.
///
/// `objc_swizzle` (w221-6) answers P5 of the Android/iOS parity review with a narrow list: analytics and crash SDKs
/// swizzle `UIApplicationDelegate`, `UIViewController` and `NSURLSession` methods, none of which is in it; a legitimate SDK
/// that swizzles one of these six is a false positive (not measured in an app with common SDKs yet).
extension SignalsCollector {
    static let nativeHookIndicatorOrder = ["inline_trampoline", "symbol_rebound", "objc_swizzle"]

    /// The functions the SDK's own detectors call (the ones a tweak would hook to blind them).
    static let hookWatchedSymbols = ["open", "stat", "access", "sysctl", "getenv", "dlopen", "_dyld_get_image_name", "fopen"]

    /// The Foundation instance methods the SDK's own detectors go through (jailbreak paths, bundle path, OS version, the
    /// runtime gate), as `(class, selector)`. All of them are implemented by the system.
    static let objcWatchedMethods: [(String, String)] = [
        ("NSFileManager", "fileExistsAtPath:"),
        ("NSFileManager", "fileExistsAtPath:isDirectory:"),
        ("NSBundle", "bundlePath"),
        ("NSProcessInfo", "operatingSystemVersion"),
        ("NSProcessInfo", "isiOSAppOnMac"),
        ("NSProcessInfo", "isMacCatalystApp"),
    ]

    func nativeHookIndicated() -> SignalObservation {
        let at = now()
        guard environment.runtime == .device, let memory = environment.nativeHookMemory() else {
            return SignalObservation("native_hook_indicated", .unknown, at: at,
                                     detail: ["indicators": "none", "partial": "not_ios_device"])
        }
        let result = NativeHookScan.run(memory: memory, symbols: Self.hookWatchedSymbols, methods: Self.objcWatchedMethods)
        let indicators = Self.nativeHookIndicatorOrder.filter(result.found.contains)
        let partial = Self.nativeHookIndicatorOrder.filter(result.notRun.contains)
        var detail = ["indicators": indicators.isEmpty ? "none" : indicators.joined(separator: ",")]
        if !partial.isEmpty { detail["partial"] = partial.joined(separator: ",") }
        let state: SignalState = !indicators.isEmpty ? .detected : (partial.isEmpty ? .notDetected : .unknown)
        return SignalObservation("native_hook_indicated", state, at: at, detail: detail)
    }
}

/// What `native_hook_indicated` reads, as a port: tests give bytes and images, `live` reads this process.
/// Addresses are plain integers with any pointer-authentication bits already removed.
struct NativeHookMemory: Sendable {
    /// One loaded image: the address of its Mach-O header and whether it belongs to the dyld shared cache (the system).
    struct Image: Sendable, Equatable {
        let base: UInt
        let system: Bool
    }

    /// One import slot: the pointer it holds now and the image whose table it belongs to.
    struct ImportSlot: Sendable, Equatable {
        let value: UInt
        let importer: Image
    }

    /// One Objective-C method: its implementation and the address of the class object (which lies in the class's image).
    struct MethodRead: Sendable, Equatable {
        let implementation: UInt
        let classAddress: UInt
    }

    /// `dlsym(RTLD_DEFAULT, name)`; nil when it does not resolve.
    var resolve: @Sendable (String) -> UInt?
    /// The import slots for `name` in the images read (the SDK's and the main executable); empty when neither imports it
    /// (nothing to rebind there); nil when a table or a slot could not be read.
    var imports: @Sendable (String) -> [ImportSlot]?
    /// `count` bytes at an address; nil when the read fails (never a fault).
    var read: @Sendable (UInt, Int) -> [UInt8]?
    /// The image an address lies in (`dladdr`); nil when it lies in none (anonymous memory, a trampoline page).
    var image: @Sendable (UInt) -> Image?
    /// `-[class selector]`; nil when the class or the method does not resolve.
    var method: @Sendable (String, String) -> MethodRead? = { _, _ in nil }
}

/// The analysis, apart from the live reads so `swift test` covers every branch.
enum NativeHookScan {
    struct Result: Equatable {
        var found: Set<String> = []
        var notRun: Set<String> = []
    }

    static let prologueLength = 16

    static func run(memory: NativeHookMemory, symbols: [String], methods: [(String, String)] = []) -> Result {
        var result = Result()
        for name in symbols {
            guard let address = memory.resolve(name), let own = memory.image(address) else {
                result.notRun.insert("inline_trampoline")
                result.notRun.insert("symbol_rebound")
                continue
            }
            switch trampoline(at: address, own: own, memory: memory) {
            case .some(true): result.found.insert("inline_trampoline")
            case .some(false): break
            case .none: result.notRun.insert("inline_trampoline")
            }
            guard let slots = memory.imports(name) else {
                result.notRun.insert("symbol_rebound")
                continue
            }
            for slot in slots where slot.value != address && rebound(slot, own: own, memory: memory) {
                result.found.insert("symbol_rebound")
            }
        }
        for (cls, selector) in methods {
            guard let read = memory.method(cls, selector), let owner = memory.image(read.classAddress) else {
                result.notRun.insert("objc_swizzle")
                continue
            }
            if let target = memory.image(read.implementation) {
                if target != owner && !target.system { result.found.insert("objc_swizzle") }
            } else {
                result.found.insert("objc_swizzle") // an implementation in no image: a block or trampoline page
            }
        }
        for indicator in result.found { result.notRun.remove(indicator) }
        return result
    }

    /// A slot that points elsewhere than `dlsym` is rebound, unless it still lands in the same image as the function (an
    /// alias), in the system (a re-export the dyld resolved differently) or in the importing image itself (a lazy stub not
    /// bound yet, on binaries without chained fixups).
    static func rebound(_ slot: NativeHookMemory.ImportSlot, own: NativeHookMemory.Image, memory: NativeHookMemory) -> Bool {
        guard let target = memory.image(slot.value) else { return true }
        return target != own && target != slot.importer && !target.system
    }

    /// true: the prologue jumps out of the system; false: it does not; nil: it could not be read.
    static func trampoline(at address: UInt, own: NativeHookMemory.Image, memory: NativeHookMemory) -> Bool? {
        guard let bytes = memory.read(address, prologueLength), bytes.count == prologueLength else { return nil }
        let words: [UInt32] = (0..<4).map { i in littleEndian(bytes, at: i * 4, count: 4) }
        let target: UInt
        switch decodeJump(words, pc: address) {
        case .none: return false
        case .some(.direct(let t)): target = t
        case .some(.literal(let slot)):
            guard let raw = memory.read(slot, 8), raw.count == 8 else { return nil }
            let slotValue: UInt64 = littleEndian(raw, at: 0, count: 8)
            target = UInt(slotValue) & PointerBits.addressMask
        }
        guard let destination = memory.image(target) else { return true } // code in no image: a trampoline page
        return destination != own && !destination.system
    }

    static func littleEndian<T: FixedWidthInteger>(_ bytes: [UInt8], at start: Int, count: Int) -> T {
        var value: T = 0
        for i in 0..<count {
            let byte: T = T(bytes[start + i])
            value |= byte << T(8 * i)
        }
        return value
    }

    enum Jump: Equatable {
        case direct(UInt)
        /// `LDR Xn, #lit`: the target is the 8 bytes at this address.
        case literal(UInt)
    }

    /// The unconditional jumps an inline hook writes at a function's entry (arm64 encodings).
    static func decodeJump(_ w: [UInt32], pc: UInt) -> Jump? {
        // B imm26
        if w[0] & 0xFC00_0000 == 0x1400_0000 {
            return .direct(offset(pc, signExtend(UInt64(w[0] & 0x03FF_FFFF), bits: 26) << 2))
        }
        // LDR X16|X17, #imm19 ; BR X16|X17
        if w[0] & 0xFF00_0000 == 0x5800_0000, let reg = scratch(w[0] & 0x1F), w[1] == br(reg) {
            return .literal(offset(pc, signExtend(UInt64((w[0] >> 5) & 0x7FFFF), bits: 19) << 2))
        }
        // ADRP X16|X17, page ; ADD X16|X17, X16|X17, #imm12 ; BR X16|X17
        if w[0] & 0x9F00_0000 == 0x9000_0000, let reg = scratch(w[0] & 0x1F),
           w[1] & 0xFFC0_0000 == 0x9100_0000, w[1] & 0x1F == reg, (w[1] >> 5) & 0x1F == reg, w[2] == br(reg) {
            let immlo = UInt64((w[0] >> 29) & 0x3), immhi = UInt64((w[0] >> 5) & 0x7FFFF)
            let page = offset(pc & ~UInt(0xFFF), signExtend(immhi << 2 | immlo, bits: 21) << 12)
            return .direct(page &+ UInt((w[1] >> 10) & 0xFFF))
        }
        return nil
    }

    private static func scratch(_ reg: UInt32) -> UInt32? { reg == 16 || reg == 17 ? reg : nil }
    private static func br(_ reg: UInt32) -> UInt32 { 0xD61F_0000 | reg << 5 }

    private static func signExtend(_ value: UInt64, bits: Int) -> Int64 {
        let shift = 64 - bits
        return Int64(bitPattern: value << UInt64(shift)) >> Int64(shift)
    }

    private static func offset(_ pc: UInt, _ delta: Int64) -> UInt {
        UInt(bitPattern: Int(bitPattern: pc) &+ Int(delta))
    }
}

/// Pointer bits on iOS: user addresses fit in 39 bits (T0SZ 25); anything above is a pointer-authentication signature on
/// arm64e. Every address is masked and the result cross-checked with `dladdr` before it is read.
enum PointerBits {
    static let addressMask: UInt = (1 << 39) - 1
}

extension NativeHookMemory {
    /// This process. Reads go through `vm_read_overwrite` (a bad address is an error, never a crash). Off arm64 there is
    /// nothing to decode: nil (the capability is `UNKNOWN`).
    static let live: NativeHookMemory? = {
        #if arch(arm64) && canImport(Darwin)
        return NativeHookMemory(resolve: liveResolve, imports: liveImports, read: liveRead, image: liveImage, method: liveMethod)
        #else
        return nil
        #endif
    }()

    #if arch(arm64) && canImport(Darwin)
    @Sendable static func liveResolve(_ name: String) -> UInt? {
        guard let handle = UnsafeMutableRawPointer(bitPattern: -2), // RTLD_DEFAULT
              let symbol = dlsym(handle, name) else { return nil }
        return strip(UInt(bitPattern: symbol))
    }

    /// The slots of the SDK's image and of the main executable, found once (the tables do not change), read at each scan.
    static let liveSlots: [String: [(address: UInt, importer: Image)]]? = {
        guard canaries.count == 6 else { return nil }
        return ImportTables.slots(names: Set(SignalsCollector.hookWatchedSymbols))
    }()

    /// Import canaries. The SDK's detectors reach most of these functions through Foundation, so its image would import
    /// only some of them; taking their address from Swift makes this image import six of the eight, and a rebinding that
    /// rewrites every image's slots (fishhook's `rebind_symbols`) rewrites these too. `open` is variadic: Swift cannot
    /// reference it (the `open` Swift calls is the Darwin overlay's, in the system), so its slot is read only where an image
    /// imports it (C or Objective-C code of the main executable). `stat` is read the same way, on purpose: a static
    /// reference to it is a use of an Apple required-reason API (file timestamp) and no approved reason describes taking
    /// only its address (`PrivacyInfo.xcprivacy`, `PrivacyManifestTests`).
    static let canaries: [UInt] = {
        let access: @convention(c) (UnsafePointer<CChar>?, Int32) -> Int32 = access
        let getenv: @convention(c) (UnsafePointer<CChar>?) -> UnsafeMutablePointer<CChar>? = getenv
        let dlopen: @convention(c) (UnsafePointer<CChar>?, Int32) -> UnsafeMutableRawPointer? = dlopen
        let fopen: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?) -> UnsafeMutablePointer<FILE>? = fopen
        let sysctl: @convention(c) (UnsafeMutablePointer<Int32>?, u_int, UnsafeMutableRawPointer?, UnsafeMutablePointer<Int>?,
                                    UnsafeMutableRawPointer?, Int) -> Int32 = sysctl
        let imageName: @convention(c) (UInt32) -> UnsafePointer<CChar>? = _dyld_get_image_name
        return [UInt(bitPattern: unsafeBitCast(access, to: UnsafeRawPointer.self)), UInt(bitPattern: unsafeBitCast(getenv, to: UnsafeRawPointer.self)),
                UInt(bitPattern: unsafeBitCast(dlopen, to: UnsafeRawPointer.self)), UInt(bitPattern: unsafeBitCast(fopen, to: UnsafeRawPointer.self)),
                UInt(bitPattern: unsafeBitCast(sysctl, to: UnsafeRawPointer.self)), UInt(bitPattern: unsafeBitCast(imageName, to: UnsafeRawPointer.self))]
    }()

    @Sendable static func liveImports(_ name: String) -> [ImportSlot]? {
        guard let table = liveSlots else { return nil }
        var slots: [ImportSlot] = []
        for slot in table[name] ?? [] {
            guard let raw = liveRead(slot.address, 8) else { return nil }
            let value: UInt64 = NativeHookScan.littleEndian(raw, at: 0, count: 8)
            guard let stripped = strip(UInt(value)) else { return nil }
            slots.append(ImportSlot(value: stripped, importer: slot.importer))
        }
        return slots
    }

    @Sendable static func liveMethod(_ cls: String, _ selector: String) -> MethodRead? {
        #if canImport(ObjectiveC)
        guard let type: AnyClass = NSClassFromString(cls),
              let method = class_getInstanceMethod(type, NSSelectorFromString(selector)) else { return nil }
        let implementation = UInt(bitPattern: unsafeBitCast(method_getImplementation(method), to: Int.self))
        let classAddress = UInt(bitPattern: Unmanaged.passUnretained(type as AnyObject).toOpaque())
        guard let imp = strip(implementation), let owner = strip(classAddress) else { return nil }
        return MethodRead(implementation: imp, classAddress: owner)
        #else
        return nil
        #endif
    }

    @Sendable static func liveRead(_ address: UInt, _ count: Int) -> [UInt8]? {
        var buffer = [UInt8](repeating: 0, count: count)
        var size: vm_size_t = 0
        let status = buffer.withUnsafeMutableBytes { raw in
            vm_read_overwrite(mach_task_self_, vm_address_t(address), vm_size_t(count),
                              vm_address_t(UInt(bitPattern: raw.baseAddress)), &size)
        }
        return status == KERN_SUCCESS && Int(size) == count ? buffer : nil
    }

    /// Addresses already found in the system (the shared cache and dyld never unload): `dladdr` there walks a large symbol
    /// table (about 0.1 ms per call on the host), so each one is looked up once per process. Bounded; nothing else is kept.
    nonisolated(unsafe) private static var systemHits: [UInt: Image] = [:]
    private static let systemHitsLock = NSLock()

    @Sendable static func liveImage(_ address: UInt) -> Image? {
        if let hit = systemHitsLock.withLock({ systemHits[address] }) { return hit }
        let image = lookUpImage(address)
        if let image, image.system {
            systemHitsLock.withLock { if systemHits.count < 256 { systemHits[address] = image } }
        }
        return image
    }

    static func lookUpImage(_ address: UInt) -> Image? {
        guard let pointer = UnsafeRawPointer(bitPattern: address) else { return nil }
        var info = Dl_info()
        guard dladdr(pointer, &info) != 0, let base = info.dli_fbase, let path = info.dli_fname else { return nil }
        // dyld itself is not in the shared cache, and libdyld's entry points may jump into it.
        let system = _dyld_shared_cache_contains_path(path) || strcmp(path, "/usr/lib/dyld") == 0
        return Image(base: UInt(bitPattern: base) & PointerBits.addressMask, system: system)
    }

    /// Drops the signature bits, then checks with `dladdr` that the masked address lies in the same image as the original
    /// one (when either is in no image, the masked address is kept: the caller's own `dladdr` decides).
    static func strip(_ address: UInt) -> UInt? {
        let masked = address & PointerBits.addressMask
        guard masked != address else { return address }
        var a = Dl_info(), b = Dl_info()
        guard let original = UnsafeRawPointer(bitPattern: address), let plain = UnsafeRawPointer(bitPattern: masked),
              dladdr(original, &a) != 0, dladdr(plain, &b) != 0 else { return masked }
        return a.dli_fbase.map { UInt(bitPattern: $0) & PointerBits.addressMask }
            == b.dli_fbase.map { UInt(bitPattern: $0) & PointerBits.addressMask } ? masked : nil
    }
    #endif
}

#if canImport(MachO)
/// w221-6: the import slots (`symbol_rebound`) of the SDK's image and of the main executable, found the way fishhook finds
/// them, read-only: for each section of type `S_NON_LAZY_SYMBOL_POINTERS` or `S_LAZY_SYMBOL_POINTERS` (`__got`,
/// `__auth_got`, `__la_symbol_ptr`), `reserved1` indexes the indirect symbol table (`LC_DYSYMTAB`), whose entries index the
/// symbol table (`LC_SYMTAB`), whose `n_strx` names the import. Every index is checked against its table's size; an
/// image that cannot be parsed makes the whole read nil (the indicator is `partial`, never clean).
enum ImportTables {
    static let indirectSymbolLocal: UInt32 = 0x8000_0000
    static let indirectSymbolAbs: UInt32 = 0x4000_0000

    /// One parsed slot: its name without the leading underscore and its address in this process.
    struct Slot: Equatable {
        let name: String
        let address: UInt
    }

    /// The slots for `names` in the SDK's image (`#dsohandle`) and in the main executable (once when they are the same).
    static func slots(names: Set<String>) -> [String: [(address: UInt, importer: NativeHookMemory.Image)]]? {
        var headers: [UnsafeRawPointer] = [UnsafeRawPointer(#dsohandle)]
        for index in 0..<_dyld_image_count() {
            guard let header = _dyld_get_image_header(index), header.pointee.filetype == UInt32(MH_EXECUTE) else { continue }
            let raw = UnsafeRawPointer(header)
            if raw != headers[0] { headers.append(raw) }
            break
        }
        var table: [String: [(address: UInt, importer: NativeHookMemory.Image)]] = [:]
        for header in headers {
            guard let slide = slide(of: header), let found = parse(header: header, slide: slide, names: names) else { return nil }
            let importer = NativeHookMemory.Image(base: UInt(bitPattern: header) & PointerBits.addressMask, system: false)
            for slot in found { table[slot.name, default: []].append((slot.address, importer)) }
        }
        return table
    }

    static func slide(of header: UnsafeRawPointer) -> Int? {
        for index in 0..<_dyld_image_count() where _dyld_get_image_header(index).map(UnsafeRawPointer.init) == header {
            return _dyld_get_image_vmaddr_slide(index)
        }
        return nil
    }

    /// Parses one loaded 64-bit Mach-O. nil when the header is not 64-bit or a table is missing or out of bounds.
    static func parse(header: UnsafeRawPointer, slide: Int, names: Set<String>) -> [Slot]? {
        let mach = header.loadUnaligned(as: mach_header_64.self)
        guard mach.magic == MH_MAGIC_64 else { return nil }
        var cursor = header + MemoryLayout<mach_header_64>.size
        var linkedit: segment_command_64?
        var symtab: symtab_command?
        var dysymtab: dysymtab_command?
        var pointerSections: [section_64] = []
        for _ in 0..<mach.ncmds {
            let command = cursor.loadUnaligned(as: load_command.self)
            guard command.cmdsize >= UInt32(MemoryLayout<load_command>.size) else { return nil }
            switch command.cmd {
            case UInt32(LC_SEGMENT_64):
                let segment = cursor.loadUnaligned(as: segment_command_64.self)
                if name(segment.segname) == "__LINKEDIT" { linkedit = segment }
                var section = cursor + MemoryLayout<segment_command_64>.size
                for _ in 0..<segment.nsects {
                    let s = section.loadUnaligned(as: section_64.self)
                    let type = s.flags & UInt32(SECTION_TYPE)
                    if type == UInt32(S_NON_LAZY_SYMBOL_POINTERS) || type == UInt32(S_LAZY_SYMBOL_POINTERS) {
                        pointerSections.append(s)
                    }
                    section += MemoryLayout<section_64>.size
                }
            case UInt32(LC_SYMTAB): symtab = cursor.loadUnaligned(as: symtab_command.self)
            case UInt32(LC_DYSYMTAB): dysymtab = cursor.loadUnaligned(as: dysymtab_command.self)
            default: break
            }
            cursor += Int(command.cmdsize)
        }
        guard let linkedit, let symtab, let dysymtab else { return nil }
        let base = UInt(bitPattern: slide) &+ UInt(linkedit.vmaddr) &- UInt(linkedit.fileoff)
        guard let symbols = UnsafeRawPointer(bitPattern: base &+ UInt(symtab.symoff)),
              let strings = UnsafeRawPointer(bitPattern: base &+ UInt(symtab.stroff)),
              let indirect = UnsafeRawPointer(bitPattern: base &+ UInt(dysymtab.indirectsymoff)) else { return nil }
        var slots: [Slot] = []
        for section in pointerSections {
            let count = Int(section.size) / MemoryLayout<UInt>.size
            for i in 0..<count {
                let entry = Int(section.reserved1) + i
                guard entry < Int(dysymtab.nindirectsyms) else { return nil }
                let symbol = indirect.loadUnaligned(fromByteOffset: entry * 4, as: UInt32.self)
                if symbol & (indirectSymbolLocal | indirectSymbolAbs) != 0 { continue }
                guard symbol < symtab.nsyms else { return nil }
                let nlist = symbols.loadUnaligned(fromByteOffset: Int(symbol) * MemoryLayout<nlist_64>.size, as: nlist_64.self)
                let offset = Int(nlist.n_un.n_strx)
                guard offset > 0, offset < Int(symtab.strsize) else { continue }
                var symbolName = String(cString: (strings + offset).assumingMemoryBound(to: CChar.self))
                if symbolName.hasPrefix("_") { symbolName.removeFirst() }
                guard names.contains(symbolName) else { continue }
                let address = UInt(bitPattern: slide) &+ UInt(section.addr) &+ UInt(i * MemoryLayout<UInt>.size)
                slots.append(Slot(name: symbolName, address: address))
            }
        }
        return slots
    }

    private static func name(_ raw: (CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar,
                                     CChar, CChar, CChar, CChar, CChar, CChar, CChar, CChar)) -> String {
        withUnsafeBytes(of: raw) { bytes in
            String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}
#endif
