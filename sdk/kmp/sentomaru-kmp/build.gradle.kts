plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
    `maven-publish`
}

group = "br.com.ebees.sentomaru"
version = property("sentomaru.sdkVersion") as String
val sdkVersion = version as String

kotlin {
    compilerOptions {
        freeCompilerArgs.add("-Xexpect-actual-classes")
        allWarningsAsErrors.set(true)
    }
    android {
        namespace = "br.com.ebees.sentomaru.kmp"
        compileSdk = 36
        minSdk = 28
        withHostTest { }
    }

    // iOS (K3): Kotlin/Native reads Objective-C headers only, so it calls the Swift SDK through the @objc facade in ../ios-bridge
    // (`ios-bridge/build.sh` stages its -Swift.h and framework). Only macOS with Xcode builds these targets.
    val bridgeHeaders = rootProject.file("ios-bridge/build/headers")
    val bridgeFrameworks = rootProject.file("ios-bridge/build/frameworks/iphonesimulator")
    listOf(iosArm64(), iosSimulatorArm64()).forEach { target ->
        target.binaries.framework { baseName = "SentomaruKmp"; isStatic = true }
        // The klib records the absolute path of every source file (default/ir/fileEntries.knf): the signed package must not carry the
        // build machine's paths (tools/devsecops/scan_dist_names.py refuses them). Relative to the Gradle root, the paths are the same everywhere.
        target.compilations.all {
            compileTaskProvider.configure { compilerOptions.freeCompilerArgs.add("-Xklib-relative-path-base=${rootProject.projectDir}") }
        }
        target.compilations.getByName("main").cinterops.create("SentomaruKmpBridge") {
            defFile(project.file("src/nativeInterop/cinterop/SentomaruKmpBridge.def"))
            includeDirs(bridgeHeaders)
        }
    }
    // The simulator test executable links the Swift framework (an app adds it through SwiftPM/Xcode).
    iosSimulatorArm64().binaries.all {
        linkerOpts("-F$bridgeFrameworks", "-framework", "SentomaruKmpBridge", "-rpath", bridgeFrameworks.path)
    }

    sourceSets {
        commonMain.dependencies {
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
        }
        androidMain {
            // The only transport that sends a signed enrollment/renewal is the hybrid bridge's EnrollmentTransport
            // (allowlisted https host, no redirect, one send). Shared by source, as the React Native layer does; the
            // bridge dispatchers next to it are not part of this module.
            kotlin.srcDir("../../hybrid-core/src/main/kotlin")
            kotlin.exclude("**/SentomaruBridge.kt", "**/TextBridge.kt", "**/PluginConfig.kt", "**/InitializeSecurityLock.kt", "**/CanonicalBase64.kt",
                "**/HybridTransaction.kt", "**/HybridOffline.kt", "**/HybridBiometricPromptAuthenticator.kt") // #840: despachantes das pontes JavaScript
            dependencies {
                // `api` of the SDK stays hidden: the common API does not expose native types. Exact version, not a range.
                implementation("br.com.ebees.sentomaru:sdk:$sdkVersion")
                implementation("br.com.ebees.sentomaru:core:$sdkVersion")
                implementation("br.com.ebees.sentomaru:signals:$sdkVersion")
                implementation("com.squareup.okhttp3:okhttp:4.12.0")
            }
        }
        getByName("androidHostTest").dependencies {
            implementation("org.json:json:20240303")
        }
    }
}

// Host tests read the contract files and the version sources of the repository.
// w226-7: the plugin's default simulator does not exist in every Xcode (27.1 refuses it). The CI and a developer name one
// (name or UDID) in SENTOMARU_IOS_SIM_DEVICE.
tasks.withType<org.jetbrains.kotlin.gradle.targets.native.tasks.KotlinNativeSimulatorTest>().configureEach {
    providers.environmentVariable("SENTOMARU_IOS_SIM_DEVICE").orNull?.let { device.set(it) }
}

tasks.withType<org.gradle.api.tasks.testing.Test>().configureEach {
    systemProperty("sentomaru.contracts.dir", rootDir.resolve("../../contracts").canonicalPath)
    systemProperty("sentomaru.kmp.dir", rootDir.canonicalPath)
    systemProperty("sentomaru.ios.sdk.dir", rootDir.resolve("../ios").canonicalPath)
    systemProperty("sentomaru.android.sdk.dir", rootDir.resolve("../android").canonicalPath)
    // PlatformMatrixTest reads these files: a change in any of them must rerun the test.
    inputs.files(rootDir.resolve("platform-matrix.json"), rootDir.resolve("build.gradle.kts"), rootDir.resolve("ios-bridge/Package.swift"),
        rootDir.resolve("../ios/Package.swift"), rootDir.resolve("../android/sdk/build.gradle.kts")).withPropertyName("platformMatrixSources")
}

// K4: a local Maven layout, like sdk/android's `localRepo`; the signed package (ADR 0004) carries it. Nothing is published to a
// remote repository from here, and never to Maven Central (decision 2). The root module `kmp` + one artifact per target.
publishing {
    // Coordinates br.com.ebees.sentomaru:kmp (+ -android, -iosarm64, -iossimulatorarm64), same group and version as the SDK.
    publications.withType<MavenPublication>().configureEach { artifactId = artifactId.replaceFirst("sentomaru-kmp", "kmp") }
    repositories {
        maven {
            name = "localRepo"
            url = uri(rootProject.layout.buildDirectory.dir("repo"))
        }
    }
}
