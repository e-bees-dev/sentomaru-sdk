// Plano 44, F1.1: técnica T3: captura de tela benigna por MediaProjection; só conta quadros e brilho médio, nunca grava imagem. Laboratório de técnicas, nunca publicado; só roda em aparelho de laboratório com o "sim" do dono.
plugins {
    id("com.android.application")
}

android {
    namespace = "br.com.ebees.sentomaru.lab.tecnicas.captura"
    compileSdk = 36

    defaultConfig {
        applicationId = "br.com.ebees.sentomaru.lab.tecnicas.captura"
        minSdk = 29
        targetSdk = 36
        versionCode = 1
        versionName = "0.0.1-lab"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
