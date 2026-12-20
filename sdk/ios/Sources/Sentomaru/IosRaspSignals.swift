import Foundation

/// iOS RASP (catalog 1.18.0, consultive, opt-in, iOS only): two capabilities that split what `root_indicated` folds into one
/// boolean per source, so a policy can weigh each kind of evidence. Public APIs only; `detail` carries fixed codes, never a path,
/// image name or bundle path. Declared by the app and evadable: a hook on `stat`, a hidden tweak or a renamed library is not seen.
///
/// `jailbreak_artifacts` (`indicators`): `package_manager` (Cydia, Sileo, Zebra or apt state), `remote_shell` (sshd, bash),
/// `rootful_path` (MobileSubstrate, Substitute, libhooker, unc0ver stash), `rootless_path` (`/var/jb`, `/var/binpack`, preboot jb)
/// and `sandbox_write` (a file could be created outside the sandbox; the result of the cached `root_indicated` check, never a
/// second write attempt). `DETECTED` when any appears; `NOT_DETECTED` when all ran and found nothing; `UNKNOWN` off an iPhone
/// or iPad (`partial=not_ios_device`) and on the simulator (it sees the Mac's file system).
///
/// `dyld_injection` (`indicators`): `insert_env` (`DYLD_INSERT_LIBRARIES` set), `hook_image` (an image name carries a hook
/// framework marker, the `root_indicated` list) and `foreign_image` (an image loaded from outside the system paths and this app's
/// bundle). `foreign_image` is the weakest: development builds load `/Developer` libraries (allowed here) but other legitimate
/// injections (a third-party keyboard, an enterprise MDM agent) may exist; it is not measured on a device.
/// `UNKNOWN` `partial` (`bundle_path`, `dyld_insert`) when a source could not be read and nothing was found.
extension SignalsCollector {
    static let jailbreakArtifactOrder = ["package_manager", "remote_shell", "rootful_path", "rootless_path", "sandbox_write"]
    static let dyldInjectionOrder = ["insert_env", "hook_image", "foreign_image"]

    static let jailbreakPathGroups: [(String, [String])] = [
        ("package_manager", ["/Applications/Cydia.app", "/Applications/Sileo.app", "/Applications/Zebra.app", "/usr/libexec/cydia",
                             "/etc/apt", "/private/var/lib/apt", "/private/var/lib/cydia"]),
        ("remote_shell", ["/usr/sbin/sshd", "/usr/bin/sshd", "/bin/bash"]),
        ("rootful_path", ["/Applications/blackra1n.app", "/Library/MobileSubstrate/MobileSubstrate.dylib",
                          "/Library/MobileSubstrate/DynamicLibraries", "/usr/lib/libsubstitute.dylib", "/usr/lib/libhooker.dylib",
                          "/private/var/stash", "/.bootstrapped", "/.installed_unc0ver"]),
        ("rootless_path", ["/var/jb", "/var/jb/basebin", "/var/jb/usr/bin/sshd", "/var/jb/Applications/Sileo.app",
                           "/var/binpack", "/private/preboot/jb"]),
    ]

    /// Image paths a stock process loads from: the shared cache and system volumes. The app's own bundle is added at run time.
    static let systemImagePrefixes = ["/usr/lib/", "/System/", "/Library/Apple/", "/private/preboot/Cryptexes/", "/Developer/"]

    func jailbreakArtifacts() -> SignalObservation {
        let at = now()
        guard environment.runtime == .device else {
            return SignalObservation("jailbreak_artifacts", .unknown, at: at,
                                     detail: ["indicators": "none", "partial": "not_ios_device"])
        }
        var found = Set<String>()
        for (indicator, paths) in Self.jailbreakPathGroups where paths.contains(where: environment.fileExists) {
            found.insert(indicator)
        }
        if rootIndicated().detail["sandbox_write"] == "true" { found.insert("sandbox_write") }
        let indicators = Self.jailbreakArtifactOrder.filter(found.contains)
        return SignalObservation("jailbreak_artifacts", indicators.isEmpty ? .notDetected : .detected, at: at,
                                 detail: ["indicators": indicators.isEmpty ? "none" : indicators.joined(separator: ",")])
    }

    func dyldInjection() -> SignalObservation {
        let at = now()
        guard environment.runtime == .device else {
            return SignalObservation("dyld_injection", .unknown, at: at, detail: ["indicators": "none", "partial": "not_ios_device"])
        }
        var found = Set<String>()
        var partial: [String] = []
        if let inserted = environment.dyldInsertSet() {
            if inserted { found.insert("insert_env") }
        } else {
            partial.append("dyld_insert")
        }
        let images = environment.loadedImages()
        if images.contains(where: { image in
            let lower = image.lowercased()
            return Self.hookingImageMarkers.contains { lower.contains($0) }
        }) { found.insert("hook_image") }
        if let bundle = environment.bundlePath(), !bundle.isEmpty {
            let own = bundle.hasSuffix("/") ? bundle : bundle + "/"
            if images.contains(where: { image in
                !image.isEmpty && !image.hasPrefix(own) && !Self.systemImagePrefixes.contains { image.hasPrefix($0) }
            }) { found.insert("foreign_image") }
        } else {
            partial.append("bundle_path")
        }
        let indicators = Self.dyldInjectionOrder.filter(found.contains)
        var detail = ["indicators": indicators.isEmpty ? "none" : indicators.joined(separator: ",")]
        if !partial.isEmpty { detail["partial"] = partial.joined(separator: ",") }
        let state: SignalState = !indicators.isEmpty ? .detected : (partial.isEmpty ? .notDetected : .unknown)
        return SignalObservation("dyld_injection", state, at: at, detail: detail)
    }
}
