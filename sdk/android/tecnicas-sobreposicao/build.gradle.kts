// Plano 44, F1.1: técnica T2/T4: janela sobreposta benigna (faixa parcial ou tela preta), sem toque próprio. Laboratório de técnicas, nunca publicado; só roda em aparelho de laboratório com o "sim" do dono.
plugins {
    id("com.android.application")
}

android {
    namespace = "br.com.ebees.sentomaru.lab.tecnicas.sobreposicao"
    compileSdk = 36

    defaultConfig {
        applicationId = "br.com.ebees.sentomaru.lab.tecnicas.sobreposicao"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "0.0.1-lab"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
