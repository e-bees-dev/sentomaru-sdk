plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
}

val sdkVersion = property("sentomaru.sdkVersion") as String

kotlin {
    compilerOptions { freeCompilerArgs.add("-Xexpect-actual-classes") }
    android {
        namespace = "br.com.ebees.sentomaru.kmpprobe"
        compileSdk = 36
        minSdk = 28
        withHostTest { }
    }

    // cinterop over the @objc facade (ios-bridge). `ios-bridge/build.sh` builds it and stages the generated
    // SentomaruKmpProbeBridge-Swift.h into ios-bridge/build/headers and the framework into ios-bridge/build/frameworks.
    val bridgeHeaders = rootProject.file("ios-bridge/build/headers")
    val bridgeFrameworks = rootProject.file("ios-bridge/build/frameworks/iphonesimulator")
    listOf(iosArm64(), iosSimulatorArm64()).forEach { target ->
        target.binaries.framework { baseName = "SentomaruKmpProbe" }
        target.compilations.getByName("main").cinterops.create("SentomaruKmpProbeBridge") {
            defFile(project.file("src/nativeInterop/cinterop/SentomaruKmpProbeBridge.def"))
            includeDirs(bridgeHeaders)
        }
    }
    // Link the Swift framework into the simulator test executable (an app would add it through SwiftPM/Xcode).
    iosSimulatorArm64().binaries.all {
        linkerOpts("-F$bridgeFrameworks", "-framework", "SentomaruKmpProbeBridge", "-rpath", bridgeFrameworks.path)
    }

    sourceSets {
        commonMain.dependencies {
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
        }
        commonTest.dependencies {
            implementation(kotlin("test"))
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.2")
        }
        androidMain.dependencies {
            implementation("br.com.ebees.sentomaru:sdk:$sdkVersion")
        }
    }
}
