plugins {
    id("com.android.application")
    id("kotlin-android")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "br.com.ebees.sentomaru.sentomaru_flutter_sample"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_17.toString()
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "br.com.ebees.sentomaru.sentomaru_flutter_sample"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = 28 // Sentomaru SDK requires API 28 (KeyGenParameterSpec/StrongBox); never lower it
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        // Real-plugin device tests (integration_test/) run through AndroidJUnitRunner via `am instrument`.
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        release {
            // TODO: Add your own signing config for the release build.
            // Signing with the debug keys for now, so `flutter run --release` works.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

// Laboratorio de eventos (lib/lab_main.dart): app unico `br.com.ebees.sentomaru.lab` (o mesmo pacote nos SDKs; instalar um
// substitui o anterior). So com `--android-project-arg=sentomaru.lab=true`; sem a propriedade o applicationId e o do
// template, de que os scripts de D-07e, D-08 e D-14d dependem.
if ((findProperty("sentomaru.lab") as String?)?.toBoolean() == true) {
    android.defaultConfig.applicationId = "br.com.ebees.sentomaru.lab"
}

// D-07e: only the lab build adds the INTERNET permission to release (src/d07e); without the
// property the build is the template's.
if ((findProperty("sentomaru.d07e") as String?)?.toBoolean() == true) {
    android.sourceSets.getByName("release").manifest.srcFile("src/d07e/AndroidManifest.xml")
}

// Item 35 (local lab, never CI): -Psentomaru.labTls=<dir> lets the DEBUG variant trust one self-signed lab certificate
// (<dir>/raw/sentomaru_lab_cert.pem, written by verification/run_item35_flutter_device.py) through a network security
// config. Only the debug source set gets it; a release task with the property is refused, so a release build can never
// carry the certificate or the config.
(findProperty("sentomaru.labTls") as String?)?.takeIf { it.isNotBlank() }?.let { labDir ->
    // Rodada 14 / showcase (local lab, never CI): -Psentomaru.labTlsRelease=true also gives the RELEASE variant the lab
    // certificate config (and INTERNET, which the release template lacks), so a real non-debuggable AOT build can reach the
    // local lab. Without it a release task with the property is refused, as before.
    val labTlsRelease = (findProperty("sentomaru.labTlsRelease") as String?)?.toBoolean() == true
    check(labTlsRelease || gradle.startParameter.taskNames.none { it.contains("release", ignoreCase = true) }) {
        "sentomaru.labTls is for the debug variant only"
    }
    val variants = if (labTlsRelease) listOf("debug", "release") else listOf("debug")
    variants.forEach { variant ->
        android.sourceSets.getByName(variant).apply {
            manifest.srcFile("src/labTls/AndroidManifest.xml")
            res.srcDir("src/labTls/res")
            res.srcDir(File(labDir))
        }
    }
}
// Showcase app (lib/showcase_main.dart, local lab, never CI): -Psentomaru.showcase=true gives the DEBUG and RELEASE
// variants a launch theme with the opening's navy background and a transparent system-splash icon (no Flutter logo
// before the opening), the Sentomaru launcher icon and the app name "Loja Aurora".
if ((findProperty("sentomaru.showcase") as String?)?.toBoolean() == true) {
    listOf("debug", "release").forEach { android.sourceSets.getByName(it).res.srcDir("src/showcase/res") }
}
flutter {
    source = "../.."
}

dependencies {
    // Prova #507: o laboratório lê a posição pela fonte do SDK (mesma versão que o plugin usa).
    implementation("br.com.ebees.sentomaru:sdk:1.0.0-rc.2")
    // Versions pinned by the integration_test plugin's own runtime classpath (consistent resolution).
    androidTestImplementation("androidx.test:runner:1.2.0")
    androidTestImplementation("androidx.test:rules:1.2.0")
}
