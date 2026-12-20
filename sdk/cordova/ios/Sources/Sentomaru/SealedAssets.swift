import Compression
import CryptoKit
import Foundation

/// G11 (w202): the reader of the sealed assets format v1 (contracts/devsecops/cli-v1.md, asset-encryption, "Formato selado
/// v1" and "Leitura"; ADR 0003), the Swift twin of `sdk/android/sealed`. CryptoKit and Apple's Compression only: HKDF-SHA256,
/// AES-256-GCM (tag at the end, the `javax.crypto` convention) and raw DEFLATE (`COMPRESSION_ZLIB` is RFC 1951 without a
/// header). Checked against every case of `contracts/devsecops/sealed-v1-vectors.json`, the vectors the Kotlin reader, the
/// Dart plugin, the C# reader and the Python reference reader share.
///
/// This is data obfuscation, not secrecy (D-14x1): the key comes from values in the package and a public constant, so whoever
/// has the app recovers the files. A failed tag is a typed error, never a tamper verdict.
///
/// #753 (w205): the producer is `sentomaru seal-ios`, run in the app's Xcode build before the bundle is signed (not on a
/// finished `.ipa`). It binds `package` to `CFBundleIdentifier` and `versionCode` to an integer `CFBundleVersion`, and writes
/// the entries to `<bundle>/assets/sentomaru/sealed/`; `Reader.forBundle` applies the same rule. That binding is the one
/// the owner chose in #753 (15/12/2026); the explicit initialisers stay for any other binding.
public enum SentomaruSealed {
    /// The contract's three error codes (`not-sealed`, `integrity`, `format-unsupported`).
    public enum Failure: Error, Equatable, Sendable {
        case notSealed
        case integrity
        case formatUnsupported

        /// The contract's code.
        public var code: String {
            switch self {
            case .notSealed: return "not-sealed"
            case .integrity: return "integrity"
            case .formatUnsupported: return "format-unsupported"
            }
        }
    }

    /// The format's constants (contract "Formato selado v1").
    enum Format {
        static let directory = "assets/sentomaru/sealed/"
        static let header = directory + "header.bin"
        static let headerMagic: [UInt8] = Array("SNTS".utf8)
        static let assetMagic: [UInt8] = Array("SNTA".utf8)
        static let version: UInt8 = 1
        static let maxFile = 4 * 1024 * 1024
        /// 5 magic+version, 16 salt, 12 nonce, 32 dek, 16 tag.
        static let minHeader = 5 + 16 + 12 + 32 + 16
        /// The strings path is up to 512 bytes.
        static let maxHeader = minHeader + 512
        /// 5 magic+version, 4 length, 12 nonce, 16 tag.
        static let minEntry = 5 + 4 + 12 + 16
        /// 4 KiB for the DEFLATE overhead of incompressible data; the CLI never writes more.
        static let maxEntry = minEntry + maxFile + 4096
        /// `K_fmt` = SHA-256("Sentomaru sealed assets format v1 public constant"): public by design.
        static let kFmt = Data(SHA256.hash(data: Data("Sentomaru sealed assets format v1 public constant".utf8)))

        /// `assets/sentomaru/sealed/<sha256(path) in lowercase hex>.bin`.
        static func entryName(_ path: String) -> String {
            directory + Hashing.hex(Hashing.sha256(Data(path.utf8))) + ".bin"
        }

        /// HKDF-SHA256 with 32 bytes of output; an empty salt is 32 zero bytes (RFC 5869, CryptoKit does the same).
        static func hkdf(_ ikm: Data, salt: Data, info: String) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: ikm), salt: salt, info: Data(info.utf8),
                                   outputByteCount: 32)
        }
    }

    /// Reads the entries of one installed package. Thread-safe; the opened header (and so the `dek`) stays in the process
    /// memory, the plaintext is never cached and never written to disk.
    public final class Reader: @unchecked Sendable {
        private let package: String
        private let versionCode: Int64
        private let source: @Sendable (_ name: String, _ limit: Int) -> Data?
        private let allowPlainFallback: Bool
        private let plainStringsPath: String?
        private let lock = NSLock()
        private let probeLock = NSLock()
        private var opened: (dek: Data, stringsPath: String?)?
        private var absent = false
        /// Probe seams for the vectors' `probe` cases (the error code alone does not prove those rules).
        private(set) var aeadRuns = 0
        private(set) var inflateCaps: [Int] = []

        /// - Parameters:
        ///   - package: the value the producer bound as the format's `package` (on Android, the `applicationId`).
        ///   - versionCode: the value bound as `versionCode`, a non-negative integer written in decimal.
        ///   - root: the folder that holds `assets/sentomaru/sealed/` (entries are read relative to it, by canonical path).
        ///   - allowPlainFallback: read plain files when the package has no `header.bin` (D-14x10). Honoured only in a
        ///     `DEBUG` build of the SDK: in any other build it is ignored and an unsealed package is `not-sealed`, the
        ///     rule the Android reader applies to a non-debuggable build (decision of 30/11/2026).
        ///   - plainStringsPath: the canonical path of the plain strings file `string(_:)` reads in that case.
        public convenience init(package: String, versionCode: Int64, root: URL, allowPlainFallback: Bool = false,
                                plainStringsPath: String? = nil) {
            self.init(package: package, versionCode: versionCode, allowPlainFallback: allowPlainFallback,
                      plainStringsPath: plainStringsPath, source: Self.fileSource(root))
        }

        /// #753 (w205): the reader of what `sentomaru seal-ios` wrote into [bundle] (by default the app's), bound the way the
        /// producer binds it (`ios-bundle-id-and-integer-bundle-version-v1`, the owner's choice in #753, 15/12/2026):
        /// `package` = `CFBundleIdentifier`, `versionCode` = `CFBundleVersion` as a plain decimal integer,
        /// root = the bundle's resource folder. Nil when the bundle has no such pair (a dotted `CFBundleVersion`, for one):
        /// the producer refuses those bundles too, so nothing sealed can be in them.
        public static func forBundle(_ bundle: Bundle = .main, allowPlainFallback: Bool = false,
                                     plainStringsPath: String? = nil) -> Reader? {
            guard let info = bundle.infoDictionary, let root = bundle.resourceURL,
                  let (package, versionCode) = binding(info) else { return nil }
            return Reader(package: package, versionCode: versionCode, root: root, allowPlainFallback: allowPlainFallback,
                          plainStringsPath: plainStringsPath)
        }

        /// The iOS binding of an `Info.plist` dictionary, the rule of the producer (`IosSeal.binding` in the CLI).
        static func binding(_ info: [String: Any]) -> (String, Int64)? {
            guard let id = info["CFBundleIdentifier"] as? String, !id.isEmpty, id.count <= 255,
                  id.range(of: #"^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$"#, options: .regularExpression) != nil,
                  let version = info["CFBundleVersion"] as? String,
                  version.range(of: #"^[0-9]{1,18}$"#, options: .regularExpression) != nil,
                  let code = Int64(version) else { return nil }
            return (id, code)
        }

        init(package: String, versionCode: Int64, allowPlainFallback: Bool = false, plainStringsPath: String? = nil,
             source: @escaping @Sendable (_ name: String, _ limit: Int) -> Data?) {
            precondition(!package.isEmpty && versionCode >= 0, "package and a non-negative versionCode are required")
            self.package = package
            self.versionCode = versionCode
            self.source = source
            self.allowPlainFallback = Self.fallbackAllowed(requested: allowPlainFallback)
            self.plainStringsPath = plainStringsPath
        }

        /// The plaintext of the asset at its canonical `path` (`assets/...`). Up to 4 MiB to decrypt: call off the main
        /// thread.
        public func bytes(_ path: String) throws -> Data {
            Self.checkPath(path)
            guard let header = try headerOrNil() else {
                guard allowPlainFallback else { throw Failure.notSealed }
                return try plainFile(path)
            }
            return try openEntry(header, path)
        }

        /// The value of `key` in the strings file, or nil when the file has no such key. Opens and parses the whole file
        /// on each call.
        public func string(_ key: String) throws -> String? {
            guard let header = try headerOrNil() else {
                guard allowPlainFallback, let path = plainStringsPath else { throw Failure.notSealed }
                return try Self.lookup(try plainFile(path), key)
            }
            guard let path = header.stringsPath else { throw Failure.notSealed }
            return try Self.lookup(try openEntry(header, path), key)
        }

        /// The plain fallback reads the whole file; an absent file fails like the file system (no contract code), as the
        /// Android reader fails like the `AssetManager`.
        private func plainFile(_ path: String) throws -> Data {
            guard let plain = source(path, Int.max - 1) else { throw CocoaError(.fileReadNoSuchFile) }
            return plain
        }

        static func fallbackAllowed(requested: Bool) -> Bool {
            #if DEBUG
            return requested
            #else
            return false
            #endif
        }

        private static func checkPath(_ path: String) {
            precondition(path.hasPrefix("assets/") && path.count > "assets/".count, "canonical asset path expected (assets/...)")
        }

        /// The opened header, or nil when the package has no `header.bin`. Both outcomes are kept; a failure is not.
        func headerOrNil() throws -> (dek: Data, stringsPath: String?)? {
            lock.lock()
            defer { lock.unlock() }
            if let opened { return opened }
            if absent { return nil }
            guard let data = source(Format.header, Format.maxHeader) else {
                absent = true
                return nil
            }
            let result = try openHeader([UInt8](data))
            opened = result
            return result
        }

        private func openHeader(_ bytes: [UInt8]) throws -> (dek: Data, stringsPath: String?) {
            guard bytes.count >= 5, Array(bytes[0..<4]) == Format.headerMagic, bytes[4] == Format.version else {
                throw Failure.formatUnsupported
            }
            guard (Format.minHeader...Format.maxHeader).contains(bytes.count) else { throw Failure.integrity }
            let kek = Format.hkdf(Format.kFmt, salt: Data(bytes[5..<21]), info: "sentomaru-sealed-v1|\(package)|\(versionCode)")
            let plain = try open(kek, nonce: Data(bytes[21..<33]), sealed: Data(bytes[33...]),
                                 aad: "header|v1|\(package)|\(versionCode)")
            guard let text = String(data: plain.dropFirst(32), encoding: .utf8) else { throw Failure.integrity }
            return (Data(plain.prefix(32)), text.isEmpty ? nil : text)
        }

        private func openEntry(_ header: (dek: Data, stringsPath: String?), _ path: String) throws -> Data {
            guard let data = source(Format.entryName(path), Format.maxEntry) else { throw Failure.notSealed }
            let b = [UInt8](data)
            guard b.count >= 5, Array(b[0..<4]) == Format.assetMagic, b[4] == Format.version else {
                throw Failure.formatUnsupported
            }
            guard (Format.minEntry...Format.maxEntry).contains(b.count) else { throw Failure.integrity }
            let declared = Int(b[5]) << 24 | Int(b[6]) << 16 | Int(b[7]) << 8 | Int(b[8])
            guard declared <= Format.maxFile else { throw Failure.integrity }
            let key = Format.hkdf(header.dek, salt: Data(), info: "asset|\(path)")
            let deflated = try open(key, nonce: Data(b[9..<21]), sealed: Data(b[21...]),
                                    aad: "asset|v1|\(package)|\(versionCode)|\(path)")
            probeLock.lock()
            inflateCaps.append(declared + 1)
            probeLock.unlock()
            return try Self.inflate(deflated, length: declared)
        }

        private func open(_ key: SymmetricKey, nonce: Data, sealed: Data, aad: String) throws -> Data {
            lockedIncrementAead()
            guard sealed.count >= 16 else { throw Failure.integrity }
            do {
                let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: sealed.prefix(sealed.count - 16),
                                                tag: sealed.suffix(16))
                return try AES.GCM.open(box, using: key, authenticating: Data(aad.utf8))
            } catch {
                throw Failure.integrity
            }
        }

        private func lockedIncrementAead() {
            probeLock.lock()
            aeadRuns += 1
            probeLock.unlock()
        }

        /// Raw DEFLATE, capped at `length + 1` bytes of output; the exact end of the stream (END with no input left) and
        /// exactly `length` bytes are required.
        static func inflate(_ deflated: Data, length: Int) throws -> Data {
            let capacity = max(length + 1, 1)
            var output = [UInt8](repeating: 0, count: capacity)
            let input = [UInt8](deflated)
            let stream = UnsafeMutablePointer<compression_stream>.allocate(capacity: 1)
            defer { stream.deallocate() }
            stream.initialize(to: compression_stream(dst_ptr: UnsafeMutablePointer<UInt8>(bitPattern: 1)!, dst_size: 0,
                                                     src_ptr: UnsafePointer<UInt8>(bitPattern: 1)!, src_size: 0, state: nil))
            guard compression_stream_init(stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
                throw Failure.integrity
            }
            defer { compression_stream_destroy(stream) }
            // Fed one byte at a time (plus one sentinel past the data), the decoder has taken exactly the bytes it needed
            // when it reports END: bytes left over are trailing data, a sentinel taken means the stream was cut short.
            var produced = 0
            var consumed = 0
            var ended = false
            var failed = false
            let fed = input + [0xFF]
            output.withUnsafeMutableBufferPointer { dst in
                stream.pointee.dst_ptr = dst.baseAddress!
                stream.pointee.dst_size = dst.count
                for byte in fed {
                    var one = byte
                    withUnsafePointer(to: &one) { pointer in
                        stream.pointee.src_ptr = pointer
                        stream.pointee.src_size = 1
                        let status = compression_stream_process(stream, 0)
                        consumed += 1 - stream.pointee.src_size
                        produced = dst.count - stream.pointee.dst_size
                        ended = status == COMPRESSION_STATUS_END
                        failed = status == COMPRESSION_STATUS_ERROR
                    }
                    if ended || failed || stream.pointee.dst_size == 0 { break }
                }
            }
            guard ended, !failed, consumed == input.count, produced == length else { throw Failure.integrity }
            return Data(output.prefix(length))
        }

        /// The strings file: strict UTF-8 and a JSON object whose values are all strings, else `integrity`.
        static func lookup(_ bytes: Data, _ key: String) throws -> String? {
            guard let text = String(data: bytes, encoding: .utf8),
                  let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)),
                  let values = object as? [String: Any], values.values.allSatisfy({ $0 is String }) else {
                throw Failure.integrity
            }
            return values[key] as? String
        }

        /// Entries read from files under `root`, by canonical path; at most `limit + 1` bytes, so an oversized entry is seen
        /// without reading it all.
        static func fileSource(_ root: URL) -> @Sendable (String, Int) -> Data? {
            { name, limit in
                guard let handle = try? FileHandle(forReadingFrom: root.appendingPathComponent(name)) else { return nil }
                defer { try? handle.close() }
                if limit >= Int.max - 1 { return try? handle.readToEnd() ?? Data() }
                return (try? handle.read(upToCount: limit + 1)) ?? Data()
            }
        }
    }
}
