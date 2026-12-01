plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.compose")
    id("com.android.kotlin.multiplatform.library")
}

val sdkVersion = property("sentomaru.sdkVersion") as String

kotlin {
    compilerOptions { freeCompilerArgs.add("-Xexpect-actual-classes") }
    android {
        namespace = "br.com.ebees.sentomaru.lab.shared"
        compileSdk = 36
        minSdk = 28
        withHostTest { }
    }
    listOf(iosArm64(), iosSimulatorArm64()).forEach { it.binaries.framework { baseName = "LabApp"; isStatic = true } }

    sourceSets {
        commonMain.dependencies {
            // The KMP module has no UI and no Compose dependency: it is used from commonMain of any app, with or without Compose.
            api("br.com.ebees.sentomaru:kmp:$sdkVersion")
            // Same coroutines version as the KMP module; the lab's own HTTP is expect/actual (HttpURLConnection, NSURLSession): no Ktor.
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
            implementation("org.jetbrains.compose.runtime:runtime:1.10.3")
            implementation("org.jetbrains.compose.foundation:foundation:1.10.3")
            implementation("org.jetbrains.compose.material3:material3:1.9.0")
        }
        commonTest.dependencies { implementation(kotlin("test")) }
        // The lab's own HTTP (A in kmp-desenho §14.1): HttpURLConnection on Android, NSURLSession on iOS. No Ktor, no new supply chain.
    }
}
