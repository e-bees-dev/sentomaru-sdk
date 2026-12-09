# Sentomaru.Desktop (.NET no Windows) — DS2

Núcleo de assinatura `sentomaru-p0` em C#, atrás de `INativeSentomaru` (a mesma fachada `SentomaruSdk` do MAUI e do Unity). Desenho:
`docs/sdk/desktop-desenho.md`. **Não publicado, não suportado ao cliente: em Windows só rodou no laboratório (ver "Prova").**

```csharp
var native = new WindowsNativeSentomaru(new DesktopOptions { KeyStorage = KeyStorage.TpmPreferred });
var sdk = new SentomaruSdk(native);
await sdk.InitializeAsync(organization, app, environment, enrollmentUrl, allowedHosts, renewalUrl: renewalUrl);
await sdk.EnrollAsync(challenge);
var headers = await sdk.SignAsync("POST", uri, "pay", body);
```

## O que faz
- Chave P-256 não exportável pelo CNG do usuário: `Microsoft Platform Crypto Provider` (TPM) e, se permitido, o provedor de software.
- Inscrição com `attestationFormat = windows-none`, renovação, rotação (`predecessor`), reset; estado cifrado com DPAPI do usuário.
- `requiresHardware = true` nunca cai para software; o servidor ainda recusa (422 `hardware-not-proven`) enquanto não houver atestação TPM.

## O que não afirma
- `KeyProtectionAsync` é informação **local** de onde a chave está. Não é prova: o servidor grava hardware `unknown`, Nível de Garantia `not-covered`.
- Sem sinais (DS3), reatestação, valores selados, marcas de tela ou lista de malware: respondem `Unsupported`.
- Um processo por diretório de estado. Outro processo do mesmo usuário pode ler o estado e usar a chave.

## Prova
- Em qualquer host (chaves em memória): `dotnet test sdk/dotnet/Sentomaru.Desktop.Tests` (vetores compartilhados e ciclo de vida) e
  `DesktopSdkEnrollmentTests` (inscrição e rotação contra o handler real com PostgreSQL).
- Em Windows Server 2022 com NitroTPM (corrida do lab de 08/12/2026, `ops/lab-desktop-tpm/README.md`): `CngInstallationKeys`,
  `DpapiStateProtector`, chave no TPM e ciclo de vida contra um servidor falso.
- **Não provado:** sessão de usuário interativa (rodou como `SYSTEM`), TPM de outro fabricante, atestação TPM, Windows 11 e Hello, fallback em
  máquina sem TPM (só forçado por provedor inexistente), renovação e avaliação contra o servidor real, transporte HTTP contra um servidor TLS
  real, `net8.0` em execução (compila; os testes rodam em `net10.0`).

## macOS

`MacNativeSentomaru` (Secure Enclave e Keychain). Exige app assinado com entitlement de Keychain; o servidor ainda não aceita `macos-none`.
O que foi e o que não foi provado: `ops/lab-desktop-mac/README.md`.
