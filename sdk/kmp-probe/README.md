# Sonda K1 (descartável)

Prova de viabilidade do KMP do Sentomaru (`docs/sdk/kmp-desenho.md` §13, K1). **Não é produto**: não entra em pacote de release,
não é anunciada, não tem versão publicada. Resultado e respostas: `docs/sdk/kmp-sonda-resultado.md`.

Reprodução (macOS com Xcode; JDK 17; Android SDK em `ANDROID_HOME`; rede para o Gradle e para o toolchain Kotlin/Native):

```bash
# 1. SDK Android nativo no repositório Maven local (sdk/android/build/repo)
export ANDROID_HOME=$HOME/Library/Android/sdk
(cd sdk/android && ./gradlew :sdk:publishReleasePublicationToLocalRepoRepository :core:publishAllPublicationsToLocalRepoRepository \
  :signals:publishAllPublicationsToLocalRepoRepository :signer:publishAllPublicationsToLocalRepoRepository)
# 2. fachada @objc sobre sdk/ios (gera o -Swift.h e o framework em sdk/kmp-probe/ios-bridge/build)
sdk/kmp-probe/ios-bridge/build.sh
# 3. Android (JVM, host test) e iOS (simulador)
sdk/android/gradlew -p sdk/kmp-probe :probe:testAndroidHostTest :probe:iosSimulatorArm64Test :probe:linkDebugFrameworkIosSimulatorArm64
```

Sem segundo `gradle-wrapper.jar` no git: o build da sonda usa o wrapper de `sdk/android` (`-p`).
