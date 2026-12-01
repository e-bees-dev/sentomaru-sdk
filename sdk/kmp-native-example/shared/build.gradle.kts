plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
}

val sdkVersion = property("sentomaru.sdkVersion") as String

kotlin {
    android {
        namespace = "br.com.ebees.sentomaru.example.shared"
        compileSdk = 36
        minSdk = 28
        withHostTest { }
    }
    // The iOS side of the native SDK is Swift: this module only exposes the interface to Swift (framework `Shared`).
    listOf(iosArm64(), iosSimulatorArm64()).forEach { it.binaries.framework { baseName = "Shared"; isStatic = true } }

    sourceSets {
        commonMain.dependencies {
            api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
        }
        androidMain.dependencies {
            // `api`: the app module builds the SentomaruConfig itself.
            api("br.com.ebees.sentomaru:sdk:$sdkVersion")
        }
    }
}
