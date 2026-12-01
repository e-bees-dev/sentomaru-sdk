plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "br.com.ebees.sentomaru.lab"
    compileSdk = 36
    defaultConfig {
        // -Prasp.applicationId=... (D-05d-7): the emulator probe never installs over the shared `.lab` package.
        applicationId = (findProperty("rasp.applicationId") as String?) ?: "br.com.ebees.sentomaru.lab"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures { compose = true }
}

dependencies {
    implementation(project(":shared"))
    implementation("androidx.activity:activity-compose:1.10.1")
}
