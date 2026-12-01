plugins {
    id("com.android.application")
}

android {
    namespace = "br.com.ebees.sentomaru.example"
    compileSdk = 36
    defaultConfig {
        applicationId = "br.com.ebees.sentomaru.example"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "1"
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(project(":shared"))
}
