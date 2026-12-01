package br.com.ebees.sentomaru.kmp

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import org.json.JSONObject

/**
 * K1 probe turned into a CI check (no device, no Xcode): sdk/kmp/platform-matrix.json must say what the build files say. Targets, minimum
 * Android API and iOS deployment target, and the Kotlin plugin version are read from the files; nothing is run on a platform.
 */
class PlatformMatrixTest {
    private val kmp = File(checkNotNull(System.getProperty("sentomaru.kmp.dir")))
    private val matrix = JSONObject(File(kmp, "platform-matrix.json").readText())
    private val module = File(kmp, "sentomaru-kmp/build.gradle.kts").readText()

    private fun strings(key: String) = matrix.getJSONArray(key).let { a -> (0 until a.length()).map { a.getString(it) } }

    private fun declaredTargets(): Set<String> {
        val out = mutableSetOf<String>()
        if (Regex("""\bandroid\s*\{""").containsMatchIn(module)) out += "android"
        Regex("""\b(ios\w+|jvm|js|wasmJs|macos\w+|watchos\w+|tvos\w+|linux\w+|mingw\w+)\(\)""").findAll(module).forEach { out += it.groupValues[1].replaceFirstChar { c -> c.lowercase() } }
        return out
    }

    @Test
    fun declaredTargetsAreExactlyTheSupportedOnes() {
        val supported = strings("supportedTargets").map { it.replaceFirstChar { c -> c.lowercase() } }.toSet()
        assertEquals(supported, declaredTargets())
    }

    @Test
    fun noUnsupportedTargetIsDeclared() {
        val unsupported = strings("unsupportedTargets").toSet()
        assertTrue(declaredTargets().none { it in unsupported }, "declared: ${declaredTargets()}")
        assertTrue(strings("supportedTargets").none { it in unsupported })
    }

    @Test
    fun androidMinSdkIsTheModulesAndTheNativeSdks() {
        val android = matrix.getJSONObject("android")
        val declared = Regex("""minSdk\s*=\s*(\d+)""").find(module)!!.groupValues[1].toInt()
        assertEquals(android.getInt("minSdk"), declared)
        val nativeBuild = File(checkNotNull(System.getProperty("sentomaru.android.sdk.dir")), "sdk/build.gradle.kts").readText()
        assertEquals(android.getInt("nativeSdkMinSdk"), Regex("""minSdk\s*=\s*(\d+)""").find(nativeBuild)!!.groupValues[1].toInt())
        assertTrue(declared >= android.getInt("nativeSdkMinSdk"), "the module must not claim a lower API than the native SDK")
    }

    @Test
    fun iosDeploymentTargetIsTheBridgesAndTheNativeSdks() {
        val ios = matrix.getJSONObject("ios")
        val bridge = File(kmp, "ios-bridge/Package.swift").readText()
        val native = File(checkNotNull(System.getProperty("sentomaru.ios.sdk.dir")), "Package.swift").readText()
        val re = Regex("""\.iOS\(\.v(\d+)\)""")
        assertEquals(ios.getString("deploymentTarget"), re.find(bridge)!!.groupValues[1])
        assertEquals(ios.getString("swiftPackageMinimum"), re.find(native)!!.groupValues[1])
        assertEquals(ios.getString("deploymentTarget"), ios.getString("swiftPackageMinimum"))
    }

    @Test
    fun kotlinPluginVersionAndClientMinimumAreTheMatrixOnes() {
        val root = File(kmp, "build.gradle.kts").readText()
        val plugin = Regex("""org\.jetbrains\.kotlin\.multiplatform"\)\s*version\s*"([^"]+)"""").find(root)!!.groupValues[1]
        val kotlin = matrix.getJSONObject("kotlin")
        assertEquals(kotlin.getString("plugin"), plugin)
        // A klib is read by a compiler of the same version or newer: the client minimum cannot be below the plugin that built it.
        assertEquals(kotlin.getString("plugin"), kotlin.getString("minimumClient"))
    }

    @Test
    fun outOfScopeListIsNotEmptyAndNamesTheKnownLimits() {
        val text = strings("outOfScope").joinToString("\n")
        listOf("Play Integrity", "Keychain", "RASP", "Maven Central", "iOS").forEach { assertTrue(text.contains(it), it) }
    }
}
