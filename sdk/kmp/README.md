# Módulo KMP do Sentomaru (K2 Android, K3 iOS)

Biblioteca Kotlin Multiplatform fina sobre o SDK nativo (`docs/sdk/kmp-desenho.md`, Alternativa 1). Contrato: [`contracts/sdk/kmp-api-v1.md`](../../contracts/sdk/kmp-api-v1.md).
**Estado:** `commonMain`, `androidMain` e `iosMain` (fachada `@objc` em `ios-bridge/` + cinterop); **sem publicação** (K4 fechado só localmente), sem revisão independente (K6): não é "concluído". Atestação, Keychain e Secure Enclave não foram provados (só aparelho).

Build Gradle isolado (usa o wrapper de `sdk/android`; sem lockfile nem `verification-metadata.xml` próprios ainda):

```bash
export ANDROID_HOME=$HOME/Library/Android/sdk
(cd sdk/android && ./gradlew :sdk:publishReleasePublicationToLocalRepoRepository :core:publishAllPublicationsToLocalRepoRepository \
  :signals:publishAllPublicationsToLocalRepoRepository :signer:publishAllPublicationsToLocalRepoRepository)
sdk/android/gradlew -p sdk/kmp :sentomaru-kmp:testAndroidHostTest
```

iOS (macOS com Xcode): a fachada Swift primeiro, depois o Gradle.

```bash
(cd sdk/kmp/ios-bridge && swift test)          # 9 casos da fachada, no host
sdk/kmp/ios-bridge/build.sh                    # gera -Swift.h e framework (build/)
sdk/android/gradlew -p sdk/kmp :sentomaru-kmp:iosSimulatorArm64Test :sentomaru-kmp:compileKotlinIosArm64
```

O transporte de inscrição/renovação é o `EnrollmentTransport` de `sdk/hybrid-core`, compartilhado por fonte (como a camada React Native).

## Usar o módulo num app (Android, 30/11/2026)

Medido com um app novo que seguiu só este arquivo (`docs/sdk/provas/esforco-integracao-kmp-2026-11-30.md`). Pré-requisito: os dois blocos de comandos acima (SDK nativo no Maven local e o módulo publicado). Para publicar **só** o Android, sem a fachada Swift, use
`sdk/android/gradlew -p sdk/kmp :sentomaru-kmp:publishAndroidPublicationToLocalRepoRepository :sentomaru-kmp:publishKotlinMultiplatformPublicationToLocalRepoRepository`
(`publishAllPublicationsToLocalRepoRepository` também compila os klibs iOS e, num checkout limpo no macOS, falha com `'SentomaruKmpBridge-Swift.h' file not found` se o `sdk/kmp/ios-bridge/build.sh` não rodou antes; sem Xcode use o comando só Android).

- **Versões que funcionam juntas** (as de `compose-example/`): Kotlin 2.2.10, Android Gradle Plugin 9.4.1, Gradle 9.8.1 (use o wrapper de `sdk/android`: `sdk/android/gradlew -p <seu-app> ...`), `compileSdk` 36, `minSdk` 28. Plugins do módulo compartilhado: `org.jetbrains.kotlin.multiplatform` e `com.android.kotlin.multiplatform.library`.
- **Repositórios** (no `settings.gradle.kts` do app, em `dependencyResolutionManagement.repositories`): `maven { url = uri("<checkout>/sdk/kmp/build/repo") }` e `maven { url = uri("<checkout>/sdk/android/build/repo") }`, mais `google()` e `mavenCentral()`.
- **Dependência** em `commonMain`: `api("br.com.ebees.sentomaru:kmp:<versão>")`, em que `<versão>` é `sentomaru.sdkVersion` de `sdk/kmp/gradle.properties`.
- **Coroutines:** os métodos são `suspend`, mas o módulo não as expõe. O app declara a sua (`org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2` no app Android, a versão do módulo).
- **Cliente:** `createSentomaruClient(SentomaruConfig(organization, app, environment, allowedHosts, enrollmentUrl), PlatformContext(applicationContext))`, um por escopo e por processo. `enrollmentUrl` é a rota pública `https://<seu-host>/integrity/v1/<org>/<app>/<env>/installations` do **seu backend** (adaptador de servidor); `allowedHosts` é só o host dessa URL.
- **Desafio de inscrição:** vem do seu backend (`POST /integrity/challenges`, resposta 201). O `EnrollmentChallenge` do módulo é: `id` = `challengeId`, `token` = `challenge`, `attestationChallenge` = bytes do `attestationChallenge` em **Base64 padrão** (`Base64.DEFAULT`), `expiresAtEpochMs` = `expiresAt` (ISO 8601) em milissegundos. Depois `client.enroll(challenge)`; num app já inscrito `state()` devolve `Enrolled` e o `enroll` não se repete.
- **Assinar:** `client.sign("POST", "<url completa https>", "<operação>", corpo?)` devolve `headers`; mande-os na requisição, com os mesmos bytes de corpo e a mesma URL. O backend protege a rota (`[SentomaruIntegrity("<operação>")]`) e responde 401 sem os cabeçalhos.
- **TLS:** o SDK só assina alvos `https`. Em laboratório com certificado autoassinado, o app precisa confiar nele (`network_security_config` com o certificado em `res/raw`); em produção, certificado de uma autoridade pública.

### Esqueleto mínimo que compila

Cada bloco abaixo começa com `arquivo: <caminho>` (relativo à pasta do app; troque `<checkout>` pelo caminho do repositório). Foi montado a partir destes blocos um app novo, que compilou na primeira tentativa.

```kotlin
// arquivo: settings.gradle.kts
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven { url = uri("<checkout>/sdk/kmp/build/repo") }
        maven { url = uri("<checkout>/sdk/android/build/repo") }
        google(); mavenCentral()
    }
}
rootProject.name = "meu-app"
include(":shared", ":androidApp")
```

```kotlin
// arquivo: build.gradle.kts
plugins {
    id("org.jetbrains.kotlin.multiplatform") version "2.2.10" apply false
    id("com.android.kotlin.multiplatform.library") version "9.4.1" apply false
    id("com.android.application") version "9.4.1" apply false
}
```

```kotlin
// arquivo: shared/build.gradle.kts
plugins {
    id("org.jetbrains.kotlin.multiplatform")
    id("com.android.kotlin.multiplatform.library")
}
kotlin {
    android { namespace = "com.exemplo.shared"; compileSdk = 36; minSdk = 28 }
    sourceSets { commonMain.dependencies { api("br.com.ebees.sentomaru:kmp:1.0.0-rc.2") } }
}
```

```kotlin
// arquivo: androidApp/build.gradle.kts
plugins { id("com.android.application") }
android {
    namespace = "com.exemplo.app"; compileSdk = 36
    defaultConfig { applicationId = "com.exemplo.app"; minSdk = 28; targetSdk = 36; versionCode = 1; versionName = "1" }
    compileOptions { sourceCompatibility = JavaVersion.VERSION_17; targetCompatibility = JavaVersion.VERSION_17 }
}
dependencies {
    implementation(project(":shared"))
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
}
```

```xml
<!-- arquivo: androidApp/src/main/AndroidManifest.xml -->
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <uses-permission android:name="android.permission.INTERNET" />
    <application android:label="Meu app" android:allowBackup="false">
        <activity android:name="com.exemplo.app.MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
```

```kotlin
// arquivo: androidApp/src/main/kotlin/com/exemplo/app/MainActivity.kt
package com.exemplo.app

import android.app.Activity
import android.os.Bundle
import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import br.com.ebees.sentomaru.kmp.createSentomaruClient
import kotlinx.coroutines.runBlocking

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val config = SentomaruConfig("minha-org", "meu-app", "dev", setOf("api.exemplo.com"),
            "https://api.exemplo.com/integrity/v1/minha-org/meu-app/dev/installations")
        // createSentomaruClient roda o `initialize` nativo na thread que chama: fora da thread principal.
        Thread {
            val client = createSentomaruClient(config, PlatformContext(applicationContext))
            runBlocking { println("sentomaru state=" + client.state()) }
        }.start()
    }
}
```

```properties
# arquivo: gradle.properties
org.gradle.jvmargs=-Xmx3g -Dfile.encoding=UTF-8
android.useAndroidX=true
```

Compile com `sdk/android/gradlew -p <pasta-do-app> :androidApp:assembleDebug`.

## Usar o módulo num app iOS (simulador, 30/11/2026)

Medido com um app novo montado só por este arquivo (`docs/sdk/provas/esforco-integracao-kmp-2026-11-30.md`). O app é um projeto Xcode mínimo (abaixo), compilado com `xcodebuild` para o SDK do simulador; **não precisa de perfil de provisionamento nem de App ID**: em build de simulador o Xcode assina ad-hoc e embute as entitlements, então o Keychain funciona. Montar o app por `swiftc` e assinar à mão com `codesign` **não** serve: sem as entitlements embutidas, o `state()` termina em `StorageUnavailable`, e uma assinatura ad-hoc manual com `keychain-access-groups` impede o app de abrir no simulador iOS 27.

1. Gere e publique o módulo (macOS com Xcode), nesta ordem: `sdk/kmp/ios-bridge/build.sh`, `sdk/android/gradlew -p sdk/kmp :sentomaru-kmp:publishAllPublicationsToLocalRepoRepository` e `sdk/kmp/ios-bridge/make-xcframework.sh <pasta-do-app>/xcf` (gera `SentomaruKmpBridge.xcframework`: a fachada Swift com o SDK iOS dentro; o projeto abaixo o lê de `xcf/`).
2. O app tem duas peças: um módulo Kotlin `shared` (framework estático `Shared`, que depende de `br.com.ebees.sentomaru:kmp`) e o host Swift. O `SentomaruKmpBridge.framework` do XCFramework é **dinâmico**: o projeto o embute em `Frameworks/` (fase "Embed Frameworks") e define o rpath; sem isso o app morre ao abrir com `Library not loaded: @rpath/SentomaruKmpBridge.framework`.
3. **iOS 27 exige o ciclo de vida de cenas** (`UIApplicationSceneManifest` no `Info.plist` e um `UIWindowSceneDelegate`); um app só com `UIWindow` no `AppDelegate` é encerrado na abertura.
4. **Threads no iOS:** o `initialize` nativo roda na **primeira chamada** (assíncrona), então criar o cliente na thread principal **ou fora dela** funciona (testado nas duas, com o argumento de lançamento `-offmain`); a regra de "fora da principal" é do Android. O `state()` é `suspend`: chame de uma corrotina.
5. Trate `SentomaruException` como no `Probe.kt`: um código como `StorageUnavailable` (Keychain recusado) derrubaria o app se a exceção escapasse da corrotina.

Cada bloco começa com `arquivo: <caminho>` (troque `<checkout>`):

```kotlin
// arquivo: settings.gradle.kts
pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven { url = uri("<checkout>/sdk/kmp/build/repo") }
        maven { url = uri("<checkout>/sdk/android/build/repo") }
        google(); mavenCentral()
    }
}
rootProject.name = "meu-app-ios"
include(":shared")
```

```kotlin
// arquivo: build.gradle.kts
plugins { id("org.jetbrains.kotlin.multiplatform") version "2.2.10" apply false }
```

```properties
# arquivo: gradle.properties
org.gradle.jvmargs=-Xmx3g -Dfile.encoding=UTF-8
kotlin.mpp.enableCInteropCommonization=true
```

```kotlin
// arquivo: shared/build.gradle.kts
plugins { id("org.jetbrains.kotlin.multiplatform") }
kotlin {
    listOf(iosArm64(), iosSimulatorArm64()).forEach { it.binaries.framework { baseName = "Shared"; isStatic = true } }
    sourceSets {
        commonMain.dependencies {
            api("br.com.ebees.sentomaru:kmp:1.0.0-rc.2")
            implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
        }
    }
}
```

```kotlin
// arquivo: shared/src/commonMain/kotlin/acme/Probe.kt
package acme

import br.com.ebees.sentomaru.kmp.PlatformContext
import br.com.ebees.sentomaru.kmp.SentomaruConfig
import br.com.ebees.sentomaru.kmp.SentomaruException
import br.com.ebees.sentomaru.kmp.createSentomaruClient
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/** Chamado pelo Swift. No iOS o `initialize` nativo roda na primeira chamada (assíncrono), então criar o cliente na thread principal é permitido. */
fun runProbe(onResult: (String) -> Unit) {
    val config = SentomaruConfig("minha-org", "meu-app", "dev", setOf("api.exemplo.com"),
        "https://api.exemplo.com/integrity/v1/minha-org/meu-app/dev/installations")
    val client = createSentomaruClient(config, PlatformContext())
    CoroutineScope(Dispatchers.Default).launch {
        // O Keychain recusa (`StorageUnavailable`) num app sem entitlement; trate `SentomaruException` em vez de deixar a corrotina cair.
        onResult(try { "sentomaru state=" + client.state() } catch (e: SentomaruException) { "sentomaru error=" + e.code })
    }
}
```

```swift
// arquivo: App/AppDelegate.swift
import UIKit
import Shared

@main
class AppDelegate: UIResponder, UIApplicationDelegate {
    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        // Argumento de lançamento `-offmain`: cria o cliente fora da thread principal (teste da regra de threads).
        let run = { ProbeKt.runProbe { text in print(text + " main=" + String(Thread.isMainThread)); fflush(stdout) } }
        if ProcessInfo.processInfo.arguments.contains("-offmain") { DispatchQueue.global().async { run() } } else { run() }
        return true
    }
    func application(_ application: UIApplication, configurationForConnecting session: UISceneSession, options: UIScene.ConnectionOptions) -> UISceneConfiguration {
        let configuration = UISceneConfiguration(name: nil, sessionRole: session.role)
        configuration.delegateClass = SceneDelegate.self
        return configuration
    }
}

class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?
    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options: UIScene.ConnectionOptions) {
        guard let windowScene = scene as? UIWindowScene else { return }
        let window = UIWindow(windowScene: windowScene)
        window.rootViewController = UIViewController()
        window.makeKeyAndVisible()
        self.window = window
    }
}
```

```xml
<!-- arquivo: App/Info.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>$(EXECUTABLE_NAME)</string>
<key>CFBundleIdentifier</key><string>$(PRODUCT_BUNDLE_IDENTIFIER)</string>
<key>CFBundleName</key><string>MeuApp</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleShortVersionString</key><string>1</string>
<key>MinimumOSVersion</key><string>15.0</string>
<key>UILaunchScreen</key><dict/>
<key>UIApplicationSceneManifest</key><dict><key>UIApplicationSupportsMultipleScenes</key><false/><key>UISceneConfigurations</key><dict><key>UIWindowSceneSessionRoleApplication</key><array><dict><key>UISceneConfigurationName</key><string>Default</string></dict></array></dict></dict>
</dict></plist>
```

```xml
<!-- arquivo: App/app.entitlements -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>keychain-access-groups</key><array><string>$(AppIdentifierPrefix)com.exemplo.meuapp</string></array>
</dict></plist>
```

```text
// arquivo: MeuApp.xcodeproj/project.pbxproj
// !$*UTF8*$!
{
	archiveVersion = 1; classes = {}; objectVersion = 56;
	objects = {
		A1 /* AppDelegate.swift in Sources */ = {isa = PBXBuildFile; fileRef = B1; };
		A2 /* SentomaruKmpBridge.xcframework in Frameworks */ = {isa = PBXBuildFile; fileRef = B4; };
		A3 /* SentomaruKmpBridge.xcframework in Embed Frameworks */ = {isa = PBXBuildFile; fileRef = B4; settings = {ATTRIBUTES = (CodeSignOnCopy, RemoveHeadersOnCopy, ); }; };
		B1 /* AppDelegate.swift */ = {isa = PBXFileReference; lastKnownFileType = sourcecode.swift; path = AppDelegate.swift; sourceTree = "<group>"; };
		B2 /* Info.plist */ = {isa = PBXFileReference; lastKnownFileType = text.plist.xml; path = Info.plist; sourceTree = "<group>"; };
		B3 /* app.entitlements */ = {isa = PBXFileReference; lastKnownFileType = text.plist.entitlements; path = app.entitlements; sourceTree = "<group>"; };
		B4 /* SentomaruKmpBridge.xcframework */ = {isa = PBXFileReference; lastKnownFileType = wrapper.xcframework; name = SentomaruKmpBridge.xcframework; path = xcf/SentomaruKmpBridge.xcframework; sourceTree = SOURCE_ROOT; };
		B5 /* MeuApp.app */ = {isa = PBXFileReference; explicitFileType = wrapper.application; includeInIndex = 0; path = MeuApp.app; sourceTree = BUILT_PRODUCTS_DIR; };
		C1 = {isa = PBXGroup; children = (G1, G2, G3); sourceTree = "<group>"; };
		G1 /* App */ = {isa = PBXGroup; children = (B1, B2, B3); path = App; sourceTree = "<group>"; };
		G2 /* Frameworks */ = {isa = PBXGroup; children = (B4); name = Frameworks; sourceTree = "<group>"; };
		G3 /* Products */ = {isa = PBXGroup; children = (B5); name = Products; sourceTree = "<group>"; };
		D1 /* Sources */ = {isa = PBXSourcesBuildPhase; buildActionMask = 2147483647; files = (A1); runOnlyForDeploymentPostprocessing = 0; };
		D2 /* Frameworks */ = {isa = PBXFrameworksBuildPhase; buildActionMask = 2147483647; files = (A2); runOnlyForDeploymentPostprocessing = 0; };
		D3 /* Embed Frameworks */ = {isa = PBXCopyFilesBuildPhase; buildActionMask = 2147483647; dstPath = ""; dstSubfolderSpec = 10; files = (A3); name = "Embed Frameworks"; runOnlyForDeploymentPostprocessing = 0; };
		E1 /* MeuApp */ = {isa = PBXNativeTarget; buildConfigurationList = F2; buildPhases = (D1, D2, D3); buildRules = (); dependencies = (); name = MeuApp; productName = MeuApp; productReference = B5; productType = "com.apple.product-type.application"; };
		E0 /* Project */ = {isa = PBXProject; attributes = {LastUpgradeCheck = 1600; }; buildConfigurationList = F1; compatibilityVersion = "Xcode 14.0"; developmentRegion = en; hasScannedForEncodings = 0; knownRegions = (en, Base, ); mainGroup = C1; productRefGroup = G3; projectDirPath = ""; projectRoot = ""; targets = (E1); };
		F1 /* Project config list */ = {isa = XCConfigurationList; buildConfigurations = (H1); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		F2 /* Target config list */ = {isa = XCConfigurationList; buildConfigurations = (H2); defaultConfigurationIsVisible = 0; defaultConfigurationName = Debug; };
		H1 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = {
			SDKROOT = iphoneos; IPHONEOS_DEPLOYMENT_TARGET = 15.0; SWIFT_VERSION = 5.0; ONLY_ACTIVE_ARCH = YES;
		}; name = Debug; };
		H2 /* Debug */ = {isa = XCBuildConfiguration; buildSettings = {
			PRODUCT_NAME = MeuApp; PRODUCT_BUNDLE_IDENTIFIER = com.exemplo.meuapp; INFOPLIST_FILE = App/Info.plist;
			CODE_SIGN_ENTITLEMENTS = App/app.entitlements; CODE_SIGN_STYLE = Manual; CODE_SIGN_IDENTITY = "-";
			GENERATE_INFOPLIST_FILE = NO; ENABLE_USER_SCRIPT_SANDBOXING = NO;
			FRAMEWORK_SEARCH_PATHS = ("$(SRCROOT)/shared/build/bin/iosSimulatorArm64/debugFramework", );
			OTHER_LDFLAGS = ("-framework", Shared, "-lc++", "-lz", "-lsqlite3", );
			LD_RUNPATH_SEARCH_PATHS = ("$(inherited)", "@executable_path/Frameworks", );
		}; name = Debug; };
	};
	rootObject = E0;
}
```

Montar e rodar no simulador (o log vai por `print` no stdout do processo):

```bash
sdk/android/gradlew -p <pasta-do-app> :shared:linkDebugFrameworkIosSimulatorArm64
cd <pasta-do-app> && xcodebuild -project MeuApp.xcodeproj -target MeuApp -sdk iphonesimulator -arch arm64 -configuration Debug SYMROOT=$PWD/build build
xcrun simctl boot <udid-do-simulador>; xcrun simctl install <udid-do-simulador> build/Debug-iphonesimulator/MeuApp.app
xcrun simctl launch --console-pty --terminate-running-process <udid-do-simulador> com.exemplo.meuapp   # esperado: sentomaru state=NotEnrolled
```

## Empacotamento (K4, local)

O que existe: o layout Maven do KMP (`br.com.ebees.sentomaru:kmp`, `kmp-android`, `kmp-iosarm64`, `kmp-iossimulatorarm64`, versão = a do SDK nativo, dependência exata)
e o pacote iOS (XCFramework da fachada com o SDK Swift dentro + `Package.swift` com `binaryTarget` por caminho). `tools/devsecops/package_sdk.py` aceita
`--kmp-repo`, `--kmp-ios` e `--kmp-properties` e acrescenta `sentomaru-kmp-maven-<v>.zip` e `sentomaru-kmp-ios-<v>.zip` ao `SHA256SUMS` e ao `statement.json`;
`check_sdk_dist.py --with-kmp` exige exatamente esse conjunto (testes: `verification/devsecops/test_sdk_kmp_dist.py`).

```bash
sdk/kmp/ios-bridge/build.sh                                                                   # macOS, antes do publishAll: gera o -Swift.h que o cinterop lê
sdk/android/gradlew -p sdk/kmp :sentomaru-kmp:publishAllPublicationsToLocalRepoRepository   # sdk/kmp/build/repo (macOS: inclui os klibs iOS)
sdk/kmp/ios-bridge/make-xcframework.sh <dir-novo>                                           # XCFramework + Package.swift
```

**Fechado localmente:** `verify_sdk.py --with-kmp` (verificador do cliente: digests, conjunto exato, `kmpModules` assinado, desempacota em `kmp-maven/` e `kmp-ios/`),
`sign_sdk_release.py --with-kmp` e `publish_sdk_s3.py --with-kmp`. Tudo opt-in: sem a flag o comportamento é o do conjunto sem KMP. Testes em `test_sdk_kmp_dist.py`.

**`sdk-release.yml` (26/11/2026):** tem a entrada `with_kmp` (padrão `true` desde 26/11/2026; desmarcar gera o conjunto sem KMP): o job `kmp-build` monta o módulo e o XCFramework no runner macOS (`ios-pr`, sem segredo nem OIDC) e o `package` confere o digest da árvore antes de empacotar com `--kmp-*`; `check`, `sign` e `publish` ganham `--with-kmp`. O workflow **nunca foi disparado**. **Ainda pendente:** a decisão de produto sobre a proveniência (a declaração assinada registra só o runner Linux do `package`) (`with_kmp` já está ligado por padrão).
A assinatura criptográfica com KMP não foi exercida neste Mac (o cosign fixado é linux-amd64; os testes trocam esse passo por um stub). O pacote real (módulo e XCFramework) passa no `scan_dist_names.py`
(o klib e o binário Swift levavam caminhos absolutos; corrigido) e duas construções limpas dão a mesma árvore **na mesma máquina e no mesmo caminho de origem**; entre máquinas ou versões de Xcode não foi provado. Nenhum pacote foi assinado nem publicado.
Revisão independente: [`docs/sdk/kmp-revisao-k6-pacote.md`](../../docs/sdk/kmp-revisao-k6-pacote.md).

## Compose Multiplatform (K5)

Exemplo em [`compose-example/`](compose-example/README.md), com a única combinação de versões testada (Kotlin, AGP, Gradle, Compose Multiplatform, Xcode) e o que não foi executado.

## Versão e toolchain

A versão do KMP é **a do SDK nativo** (`sentomaru.sdkVersion`, igual em `sdk/android/gradle.properties` e `sdk/kmp/gradle.properties`; um teste compara). Hoje é `1.0.0-rc.1` (o valor de `sdk/kmp/gradle.properties`). O alinhamento a `1.0.0-rc.1`
é uma troca única dos dois arquivos junto com os demais SDKs e as linhas de verificador de `contracts/devsecops/sdk-distribution-v1.md`; não foi feita aqui porque nenhum SDK da `main` tem esse valor.
Toolchain Kotlin/Native: pinos e SHA-256 em `toolchain-pins.json` (ADR 0005); `python3 tools/devsecops/check_kmp_toolchain.py [--download]`.

## Prova iOS no simulador (26/11/2026, Xcode 27.1, macOS arm64, sem download)

Com `ios-bridge/build.sh` e depois, com `--offline` (verificação de dependências ligada, nada baixado),
`sdk/android/gradlew --offline -p sdk/kmp :sentomaru-kmp:cleanIosSimulatorArm64Test :sentomaru-kmp:iosSimulatorArm64Test --rerun`:
`BUILD SUCCESSFUL`, 5 testes Kotlin/Native executados no simulador, 0 falhas (`ConfigurationError`, `StorageUnavailable` do Keychain sem entitlement,
`requiresHardware` recusado, mapeamento de erros). `linkDebugFrameworkIosSimulatorArm64` e `compileKotlinIosArm64` também passaram. Continua não provado:
Keychain real, Secure Enclave, App Attest e rede (exigem app hospedeiro assinado ou aparelho), e `iosX64`.

**Operações sensíveis e `expectedSignerDigests`.** Se a operação consta em `sensitiveOperations` da política do escopo e a política cita um sinal do cliente que o snapshot não traz, o servidor soma a regra embutida `builtin_sensitive_signals` (challenge, prioridade 0, razão `SIGNALS_MISSING`) e o adaptador responde `401 challenge-required`, sem `challengeKind`. Os três sinais de integridade do app (`app_signer_mismatch`, `installer_class`, `code_integrity`) só entram no snapshot quando o app os pede, e o `app_signer_mismatch` só sai `NOT_DETECTED` num app saudável com a lista `expectedSignerDigests` (argumento de `collectSignalsSnapshot(rasp, expectedSignerDigests)` e de `signWithSignals`; no iOS não se aplica: os sinais de integridade do app voltam `unsupported`; SHA-256 em hexadecimal do certificado que assina o app; mais de um quando há rotação). Portanto, se a política do escopo cita `app_signer_mismatch` (a regra `rule_deny_app_mismatch` da política do lab cita), um app que não pede esse sinal recebe `401 challenge-required` em toda operação sensível, mesmo num aparelho saudável e com assinatura válida. Operações fora de `sensitiveOperations` não são afetadas; se a política não cita esses sinais, a lista é opcional. Pergunte ao dono do escopo quais sinais a política cita antes de ir para produção. Medido em 28/11/2026 num aparelho Android de teste: sem a lista, as duas operações sensíveis do lab deram `401 challenge-required`; com ela, 200.

## Laboratório de eventos (L1 e L2)

[`lab/`](lab/README.md): o app de teste único (`br.com.ebees.sentomaru.lab`) do roteiro de eventos, com uma implementação em `commonMain` para Android e iOS, só HML. 15 testes por plataforma sem aparelho; **não rodou em aparelho nem no HML** (L3 pendente). O CI Linux (`kmp-gradle-tests`) é uma matriz com o módulo, o `compose-example` e o `lab`.
