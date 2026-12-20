package br.com.ebees.sentomaru.perf

/**
 * D-19 (#752), lab only: loads a native library by absolute path from this app's own class loader. `System.load` takes the
 * linker namespace of its caller's class loader; called from the instrumented test, that would be the test APK's namespace,
 * whose permitted paths do not include this app's data directory. Called from here, a library the emulator runner copied into
 * this app's `files` directory (the Frida gadget of `NativeInstrumentationEmulatorInstrumentedTest`) is inside the namespace.
 * Nothing in the app calls it; it exists for that test only.
 */
object LabNativeLoad {
    fun load(path: String) = System.load(path)
}
