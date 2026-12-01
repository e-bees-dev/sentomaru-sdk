# Exemplo Unity mínimo, copiável

Um projeto de uma cena e um componente (`SentomaruSmoke`) que chama a ponte do Sentomaru no aparelho: `initialize`, `state`, `collectSignals`, `collectSignalsSnapshot`, `sessionId`. Serve para provar que o pacote entra num projeto, compila e roda sem falha. Não envia nada, não assina e não guarda segredo.

## Como copiar para o seu projeto

1. Instale o pacote: *Window > Package Manager > + > Add package from tarball…* com o `com.ebees.sentomaru.unity-<versão>.tgz` que você recebeu (confira o SHA-256 em `SHA256SUMS`).
2. Importe o exemplo *Minimal smoke* (*Samples*) ou copie `SentomaruSmoke.cs` para `Assets/`. Ponha o componente num GameObject de uma cena vazia e preencha `organization`, `app`, `environment`, `enrollmentUrl` e `allowedHost` do **seu** app (os valores iniciais são marcadores).
3. Ajuste o Player: **Android**: IL2CPP, ARM64, Minimum API Level 28, NDK r27c para o Unity 6.3. **iOS**: iOS 15 ou superior, capacidade App Attest (veja o `index.md` do pacote).

## Compilar um APK de debug sem abrir o Editor

```bash
# 1) as bibliotecas Android do pacote (uma vez; precisa de JDK 17, Android SDK e o Gradle 8.14)
(cd sdk/android && ./gradlew publishAllPublicationsToLocalRepoRepository)
(cd sdk/unity/android && gradle-8.14 -q assembleRelease collectUnityLibs)
# 2) o APK
bash sdk/unity/tools/build_android_example.sh --unity 6000.3.28f1 \
  --android-libs sdk/unity/android/build/unity-plugins --out build/unity-example
```

O script monta o tarball, cria um projeto descartável em `build/unity-example/project`, copia o `SentomaruSmoke.cs` e `Editor/SentomaruExampleBuild.cs` (o ponto de entrada de build: IL2CPP, ARM64, minSdk 28, stripping High, APK de **desenvolvimento** assinado só com a chave de debug do Unity) e chama o Editor em modo batch. A saída é `build/unity-example/sentomaru-example-debug.apk` e o log do Editor fica em `unity-build.log`. Nada é instalado nem enviado; instalar num aparelho (`adb install`) é um passo seu.

## O que NÃO foi provado

Veja a lista na seção "O que só um Editor Unity (ou um aparelho) prova" de `Documentation~/index.md`: o APK deste exemplo foi compilado, mas enroll, `sign` contra um ambiente real e a execução em aparelho não foram provados por este exemplo.
