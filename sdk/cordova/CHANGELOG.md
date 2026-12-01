# Changelog

## 1.0.0-rc.1

Primeira candidata da numeração reiniciada em 22/11/2026 (nada foi publicado em registro público antes). Sem histórico anterior neste arquivo; o que a candidata prova e o que não prova está em `docs/sdk/matriz-sdk-aparelho.md`.

- iOS: plataforma `ios` no `plugin.xml` (cordova-ios 8, SwiftPM), `Package.swift`, fontes Swift do SDK copiadas em `ios/Sources` (`scripts/vendor-ios.mjs`), ação `call` no shim. Provas e limites: `docs/sdk/provas/cordova-ios-2026-11-29.md`.

- Android: `scripts/sbom-gradle-hook.js` (ganchos `after_plugin_install`, `after_platform_add` e `after_prepare`) refaz o plugin CycloneDX do Gradle em `platforms/android`, para o SBOM do app sobreviver a `platform rm/add`. **Desligado por padrão**: para ligar, `<preference name="SENTOMARU_SBOM_GRADLE" value="true" />` no `config.xml` do app. Idempotente; ligado, falha se os arquivos Gradle gerados pelo Cordova tiverem outra forma.
