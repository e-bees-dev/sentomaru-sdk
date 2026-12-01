// Laboratório de eventos (Android nativo): app de teste único (br.com.ebees.sentomaru.lab) contra o HML. Não é produto.
// Spec: docs/sdk/lab-eventos-especificacao-2026-11-18.md. Configuração fora do repositório (lab-config.json, ignorado pelo Git).
plugins {
    id("com.android.application")
}

android {
    namespace = "br.com.ebees.sentomaru.eventlab"
    compileSdk = 36

    defaultConfig {
        applicationId = "br.com.ebees.sentomaru.lab"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "0.0.0-lab"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    // Release de laboratório para o AWS Device Farm (docs/sdk/lab-android-device-farm.md). A chave de assinatura NUNCA fica no
    // repositório: vem de -PlabKeystore=<arquivo> -PlabKeystorePassword=... -PlabKeyAlias=... (ou das variáveis de ambiente LAB_*).
    // Sem elas o tipo release não é assinado (o assembleRelease sai "unsigned"); o debug continua como antes.
    fun lab(name: String): String? = (project.findProperty("lab$name") as String?) ?: System.getenv("LAB_" + name.uppercase())
    signingConfigs {
        if (lab("Keystore") != null) {
            create("labRelease") {
                storeFile = file(lab("Keystore")!!)
                storePassword = lab("KeystorePassword")
                keyAlias = lab("KeyAlias")
                keyPassword = lab("KeystorePassword")
                enableV1Signing = false; enableV2Signing = true; enableV3Signing = true
            }
        }
    }
    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfigs.findByName("labRelease")?.let { signingConfig = it }
        }
    }
    // O pacote de teste (instrumentação) precisa rodar contra o APK de release não depurável.
    if (project.findProperty("labTestRelease") == "true") testBuildType = "release"
    // lab-config.json de HML embutido nos assets (só no APK do Device Farm, onde não há `adb push`): -PlabConfigDir=<pasta fora do repo>.
    (project.findProperty("labConfigDir") as String?)?.let { dir -> sourceSets.getByName("main").assets.srcDir(dir) }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(project(":core"))
    implementation(project(":sdk"))
    implementation(project(":signals"))
    // Só as <queries> dos pacotes de gerenciadores de root (root_artifacts); sem isso o sinal reporta "não rodou".
    implementation(project(":signals-rasp"))
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    testImplementation("junit:junit:4.13.2")
    androidTestImplementation("junit:junit:4.13.2")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test.ext:junit:1.3.0")
}
