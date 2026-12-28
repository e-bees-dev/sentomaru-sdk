// #914: app de SMS de teste para a prova do sinal sms_app_untrusted no AVD do rasp-emulator. Tem só os componentes que o papel de
// SMS padrão exige, não lê nem envia mensagem e não tem ícone de lançador (como o trojan que se esconde). Laboratório, nunca
// publicado; só roda no emulador da CI (verification/rasp/run_sms_app_emulator.py).
plugins {
    id("com.android.application")
}

android {
    namespace = "br.com.ebees.sentomaru.lab.tecnicas.sms"
    compileSdk = 36

    defaultConfig {
        applicationId = "br.com.ebees.sentomaru.lab.tecnicas.sms"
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
