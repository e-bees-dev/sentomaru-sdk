# Laboratório de eventos (Cordova)

App `br.com.ebees.sentomaru.lab`. Mesmo laboratório do Capacitor (`../../capacitor/example/README.md`): splash com o logo, botões, roteiro completo, eventos das políticas E01–E15 e fumaça D22. Só HML. Estado e lacunas: `docs/sdk/lab/hibridos-lab.md`.

1. Configuração (fora do git): copie `lab-config.example.json` para `www/lab-config.json` e preencha para o escopo (`poc-eval/lab-android/hml` com `…/android`, ou `lab-ios` com `…/ios`).
2. Compilar (JDK 21, `SENTOMARU_SDK_REPO=<Sentomaru>/sdk/android/build/repo`, `ANDROID_HOME`): `cordova create` um projeto, troque `www/` e `config.xml` por estes, `cordova platform add android@13`, `cordova plugin add <Sentomaru>/sdk/cordova`, `cordova build android --debug`. Provado em 26/11 com cordova 13.0.0 e cordova-android 13: exporte `CORDOVA_ANDROID_GRADLE_DISTRIBUTION_URL=https://services.gradle.org/distributions/gradle-8.14-all.zip` (o AGP 8.7.2 do `config.xml` pede Gradle 8.9+), tenha um `gradle` no PATH só para o Cordova gerar o wrapper, e depois do `platform add` acrescente `android.suppressUnsupportedCompileSdk=36` a `platforms/android/gradle.properties` (as AARs do SDK compilam contra android-36). Os plugins `cordova-plugin-file`, `cordova-plugin-advanced-http` (rede nativa, corpo cru) e `cordova-plugin-customurlscheme` (esquema `sentomarulab`) vêm do `config.xml`.
3. Aparelho: `adb install -r platforms/android/app/build/outputs/apk/debug/app-debug.apk`.
4. Disparo sem toque: `adb shell am start -a android.intent.action.VIEW -d 'sentomarulab://lab?mode=policy' br.com.ebees.sentomaru.lab` (`mode=auto` só o roteiro), ou `"autorun"` no `lab-config.json`.
5. Log: `adb logcat | grep -E 'SentomaruLab|SentomaruSmoke'`; as mesmas linhas em `lab.log` (`cordova.file.dataDirectory`).
6. Testes sem aparelho: `npm test` (nucleo sobre a fachada real do Cordova com `exec` falso; cópia idêntica ao Capacitor; adaptadores).

Rodado em aparelho Android real (release, E01–E15). O `config.xml` precisa de `GradlePluginKotlinEnabled=true` e `GradlePluginKotlinVersion=2.2.10`; sem elas o Cordova copia os `.kt` e não compila.
