// Unity layer over the Android SDK (design of the Unity SDK, Android section). No logic of its own: sdk/hybrid-core is compiled in
// (the same srcDirs pattern as sdk/react-native/android) and the Unity C# adapter calls SentomaruTextBridge through JNI.
// Build (needs a JDK 17 and ANDROID_HOME; compiled and unit-tested by the CI job `unity-android-tests`, gradle/verification-metadata.xml):
//   cd <Sentomaru>/sdk/android && ./gradlew publishAllPublicationsToLocalRepoRepository
//   cd <Sentomaru>/sdk/unity/android && <gradle 8.14> assembleRelease testDebugUnitTest collectUnityLibs
// `collectUnityLibs` copies sentomaru-unity.aar and the runtime dependencies to build/unity-plugins, ready for
// `sdk/unity/tools/package_unity.py --android-libs`. Whether this AAR resolves in the Gradle/AGP/JDK that Unity 2022.3 embeds is
// risk R11 of the design: unmeasured. jvmTarget is kept low (11) for that reason.
import org.gradle.api.artifacts.component.ModuleComponentIdentifier

plugins {
    id("com.android.library") version "8.11.1"
    id("org.jetbrains.kotlin.android") version "2.2.20"
}

// Same single source as the Flutter and React Native plugins (the vendor's sdk registry check keeps them equal).
val sentomaruSdkVersion = "1.0.0-rc.5"
val sentomaruSdkRepo: File = run {
    val override = (findProperty("sentomaru.sdkRepo") as String?) ?: System.getenv("SENTOMARU_SDK_REPO")
    val dir = override?.let { File(it) } ?: File(projectDir, "../../android/build/repo")
    val marker = File(dir, "br/com/ebees/sentomaru/sdk/$sentomaruSdkVersion/sdk-$sentomaruSdkVersion.aar")
    if (!marker.isFile) {
        throw GradleException(
            "Sentomaru SDK $sentomaruSdkVersion not found in ${dir.canonicalPath}. Build it first: " +
                "cd <Sentomaru>/sdk/android && ./gradlew publishAllPublicationsToLocalRepoRepository " +
                "(or set -Psentomaru.sdkRepo / SENTOMARU_SDK_REPO)."
        )
    }
    dir.canonicalFile
}

// Same rule as sdk/android: every configuration is locked (gradle.lockfile is source-controlled); refresh deliberately with
// `<gradle 8.14> dependencies assembleRelease testDebugUnitTest --write-locks`. Checksums live in gradle/verification-metadata.xml.
dependencyLocking {
    lockAllConfigurations()
}

repositories {
    exclusiveContent {
        forRepository { maven { url = uri(sentomaruSdkRepo) } }
        filter { includeGroup("br.com.ebees.sentomaru") }
    }
    google()
    mavenCentral()
}

android {
    namespace = "br.com.ebees.sentomaru.unity"
    compileSdk = 36
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    sourceSets {
        getByName("main") {
            java.srcDirs("../../hybrid-core/src/main/kotlin")
        }
    }
    defaultConfig {
        minSdk = 28 // same floor as the SDK AARs
        consumerProguardFiles("consumer-rules.pro")
    }
    testOptions {
        unitTests.isReturnDefaultValues = true // the stub android.jar answers null/0 instead of throwing
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_11)
    }
}

// Unity 2022.3 LTS ships AGP 7.4.2. security-crypto 1.1.0 requires AGP 8.1.1 or newer (its aar-metadata minAndroidGradlePluginVersion), so the
// 2022.3 Gradle build refuses it. 1.1.0-alpha06 requires AGP 1.0.0 and still has MasterKey and EncryptedSharedPreferences, the two types the
// SDK uses. Only this Unity module is pinned; the other Android SDK modules keep 1.1.0.
configurations.configureEach {
    resolutionStrategy.force("androidx.security:security-crypto:1.1.0-alpha06")
}

dependencies {
    implementation("br.com.ebees.sentomaru:sdk:$sentomaruSdkVersion")
    implementation("br.com.ebees.sentomaru:signals:$sentomaruSdkVersion")
    implementation("br.com.ebees.sentomaru:core:$sentomaruSdkVersion")
    // Sealed reader types are referenced by SentomaruBridge (sealed* answer NotImplemented in the Unity layer for now).
    implementation("br.com.ebees.sentomaru:sealed:$sentomaruSdkVersion")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    // #840: the shared core's system prompt (HybridBiometricPromptAuthenticator, compiled here by source); same lines as the
    // Capacitor, Cordova, React Native and Flutter plugins. Unity does not expose txSign/txConfirmAndSign yet, so they are compileOnly:
    // as `implementation` they put appcompat 1.2.0 and its tree (startup, profileinstaller, kotlinx-coroutines...) in collectUnityLibs,
    // which duplicates Unity 6.3's appcompat 1.6.1, and excluding that tree leaves profileinstaller's androidx.startup provider without
    // its class on Unity 2022.3, which declares no androidx at all (crash at launch). compileOnly keeps the runtime set of before #840,
    // proven on a device with both (docs/sdk/provas/unity-aparelho-2026-11-28.md). Exposing txSign in Unity needs these on the runtime
    // classpath first: declare them in the generated Gradle project (SentomaruAndroidGradlePatch), never copied next to Unity's.
    // Not transitive: its own fragment 1.2.5 would clash with the fragment the SDK already puts on the runtime classpath (AGP aligns the
    // compile classpath to it). FragmentActivity and ContextCompat are compiled against those same runtime versions.
    compileOnly("androidx.biometric:biometric:1.1.0") { isTransitive = false }
    compileOnly("androidx.fragment:fragment:1.1.0")
    compileOnly("androidx.core:core:1.2.0")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20240303")
}

// Plugins/Android of the Unity package: this module's AAR plus the dependency artifacts (Unity has no Gradle resolution of its own
// without the External Dependency Manager). UNVERIFIED: the classpath type Android resolves here (aar vs jar) was not checked
// on a runner with the Android SDK; adjust when U1 first builds this module.
tasks.register<Copy>("collectUnityLibs") {
    dependsOn("assembleRelease")
    from(layout.buildDirectory.dir("outputs/aar")) {
        include("*-release.aar")
        rename { "sentomaru-unity.aar" }
    }
    // Unity's own Gradle project already depends on androidx.appcompat (1.6.1 in Unity 6.3), which brings these groups at newer versions.
    // Copying older copies next to it fails the build ("Namespace 'androidx.customview' is used in multiple modules", and
    // ViewCompat.getRootWindowInsets missing from an old androidx.core). androidx.security (security-crypto) is NOT provided by it: it stays.
    // Unity 2022.3 declares no androidx at all, so nothing here may need another androidx group at runtime either (w223-2): the copied set
    // may hold no group of Unity 6.3's appcompat 1.6.1 tree and no androidx group but security-crypto. Both rules are pinned in
    // verification/sdk/test_package_unity.py (it reads gradle.lockfile and this list).
    val providedByUnity = setOf(
        "androidx.activity", "androidx.annotation", "androidx.arch.core", "androidx.collection", "androidx.core", "androidx.customview",
        "androidx.fragment", "androidx.lifecycle", "androidx.loader", "androidx.savedstate", "androidx.versionedparcelable", "androidx.viewpager",
        // appcompat 1.6.1 also resolves kotlin-stdlib 1.7.10 and jetbrains annotations; a second stdlib jar fails with "Duplicate class kotlin.*".
        // The Sentomaru AARs were compiled with Kotlin 2.2.x, so running them on Unity's 1.7.10 stdlib is a RUNTIME risk that only a device
        // run can clear (risk R11 of the design); the alternative is a custom mainTemplate.gradle that pins kotlin-stdlib 2.2.20 from Maven.
        "org.jetbrains.kotlin", "org.jetbrains",
    )
    from(configurations.named("releaseRuntimeClasspath").map { classpath ->
        classpath.incoming.artifactView {
            componentFilter { id -> !(id is ModuleComponentIdentifier && id.group in providedByUnity) }
        }.files
    })
    into(layout.buildDirectory.dir("unity-plugins"))
    doFirst { delete(layout.buildDirectory.dir("unity-plugins")) }
}
