// Depois de `npx cap add ios` e `npx cap sync ios`: prepara o projeto iOS gerado para o laboratorio. Idempotente.
//   node scripts/prepare-ios.mjs [pasta-ios/App]      (padrao: ./ios/App)
// Faz tres coisas, todas no projeto GERADO (fora do repositorio; ios/ esta no .gitignore):
//  1. Podfile: o Capacitor 7 liga plugins por CocoaPods e o SDK iOS e SwiftPM; os quatro alvos tem um podspec gemeo em sdk/*.podspec
//     (mesmos nomes de modulo). As linhas `pod ..., :path` vao DEPOIS de capacitor_pods (o `cap sync` reescreve so essa funcao);
//  2. piso de implantacao: o SDK e iOS 15+ (e o Xcode 27 recusa 14), o app gerado e os pods do Capacitor dizem 14: sobe Podfile,
//     project.pbxproj e os alvos dos pods (post_install) para 15.0;
//  3. Info.plist: esquema de URL sentomarulab:// (disparo sem toque: `xcrun simctl openurl` / `devicectl`), sem mexer no resto.
// Assinatura: nada aqui assina. Os direitos (App Attest) vem do perfil de desenvolvimento na hora de assinar (como sdk/ios/Lab).
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

export const SDK_PODS = ['SentomaruCore', 'Sentomaru', 'SentomaruHybridCore', 'SentomaruCapacitorBridge'];
export const IOS_MIN = '15.0';
// B6 (lote w154): bundle id proprio por lab no iPhone, para o Capacitor e o Flutter nao se sobrescreverem (o mesmo id substituia o app
// anterior e dividia o Documents/lab.log). Sufixo `.capacitor` sobre `br.com.ebees.sentomaru.lab`; `LAB_IOS_BUNDLE_ID` troca (por exemplo,
// para o id compartilhado antigo). Precisa de App ID com App Attest e perfil proprios, e o `apple_app_id` do escopo lab-ios do HML.
// App Attest (ambiente development): sem o entitlement o Xcode cria o App ID sem a capability e o enroll no iPhone falha.
export const ENTITLEMENTS = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.developer.devicecheck.appattest-environment</key>
	<string>development</string>
</dict>
</plist>
`;
export const SHARED_BUNDLE_ID = 'br.com.ebees.sentomaru.lab';
export const LAB_IOS_BUNDLE_ID = process.env.LAB_IOS_BUNDLE_ID || `${SHARED_BUNDLE_ID}.capacitor`;
const URL_TYPES = `	<key>CFBundleURLTypes</key>
	<array>
		<dict>
			<key>CFBundleURLName</key>
			<string>br.com.ebees.sentomaru.lab</string>
			<key>CFBundleURLSchemes</key>
			<array>
				<string>sentomarulab</string>
			</array>
		</dict>
	</array>
`;

// iOS recente aborta (EXC_BREAKPOINT em UIApplicationEvaluateRuntimeIssueForNoSceneLifecycleAdoption) um app sem ciclo de vida de cenas;
// o template do Capacitor 7 nao declara. Cena com o storyboard Main e um SceneDelegate minimo que repassa as URLs ao Capacitor.
const SCENE_MANIFEST = `	<key>UIApplicationSceneManifest</key>
	<dict>
		<key>UIApplicationSupportsMultipleScenes</key>
		<false/>
		<key>UISceneConfigurations</key>
		<dict>
			<key>UIWindowSceneSessionRoleApplication</key>
			<array>
				<dict>
					<key>UISceneConfigurationName</key>
					<string>Default Configuration</string>
					<key>UISceneDelegateClassName</key>
					<string>$(PRODUCT_MODULE_NAME).SceneDelegate</string>
					<key>UISceneStoryboardFile</key>
					<string>Main</string>
				</dict>
			</array>
		</dict>
	</dict>
`;
export const SCENE_DELEGATE = `
// --- laboratorio: ciclo de vida de cenas (scripts/prepare-ios.mjs) ---
class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var window: UIWindow?

    func scene(_ scene: UIScene, willConnectTo session: UISceneSession, options connectionOptions: UIScene.ConnectionOptions) {
        for ctx in connectionOptions.urlContexts {
            _ = ApplicationDelegateProxy.shared.application(UIApplication.shared, open: ctx.url, options: [:])
        }
    }

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        for ctx in URLContexts {
            _ = ApplicationDelegateProxy.shared.application(UIApplication.shared, open: ctx.url, options: [:])
        }
    }
}
`;

// Os podspecs do Capacitor 7 declaram iOS 14 e o Xcode 27 so aceita 15+: sobe os alvos dos pods para o piso do SDK.
const RAISE = `  installer.pods_project.targets.each do |t|
    t.build_configurations.each do |c|
      c.build_settings['IPHONEOS_DEPLOYMENT_TARGET'] = '${IOS_MIN}' if c.build_settings['IPHONEOS_DEPLOYMENT_TARGET'].to_f < ${IOS_MIN}
    end
  end
`;

export function patchPodfile(text, sdkPathFromPodfile) {
  let out = text.replace(/^platform :ios, '[0-9.]+'/m, `platform :ios, '${IOS_MIN}'`);
  if (out.includes("pod 'SentomaruCore'")) return out;
  out = out.replace('  assertDeploymentTarget(installer)\n', '  assertDeploymentTarget(installer)\n' + RAISE);
  const lines = SDK_PODS.map((n) => `  pod '${n}', :path => '${sdkPathFromPodfile}'\n`).join('');
  const marker = '  # Add your Pods here\n';
  if (!out.includes(marker)) throw new Error('Podfile sem o marcador "# Add your Pods here"');
  return out.replace(marker, marker + lines);
}

export function patchPbxproj(text, bundleId = LAB_IOS_BUNDLE_ID) {
  return text
    .replace(/IPHONEOS_DEPLOYMENT_TARGET = [0-9.]+;/g, `IPHONEOS_DEPLOYMENT_TARGET = ${IOS_MIN};`)
    .replace(/PRODUCT_BUNDLE_IDENTIFIER = br\.com\.ebees\.sentomaru\.lab(?:\.[A-Za-z0-9.-]+)?;/g, `PRODUCT_BUNDLE_IDENTIFIER = ${bundleId};`)
    .replace(/(\t+)CODE_SIGN_ENTITLEMENTS = [^;]*;\n/g, '')
    .replace(/(\t+)(PRODUCT_BUNDLE_IDENTIFIER = [^;]*;\n)/g, '$1CODE_SIGN_ENTITLEMENTS = App/App.entitlements;\n$1$2');
}

export function patchInfoPlist(xml) {
  let out = xml;
  if (!out.includes('<string>sentomarulab</string>')) out = insertBeforeEnd(out, URL_TYPES);
  if (!out.includes('UIApplicationSceneManifest')) out = insertBeforeEnd(out, SCENE_MANIFEST);
  return out;
}

function insertBeforeEnd(xml, block) {
  const i = xml.lastIndexOf('</dict>');
  if (i < 0) throw new Error('Info.plist sem </dict>');
  return xml.slice(0, i) + block + xml.slice(i);
}

export function patchAppDelegate(text) {
  return text.includes('class SceneDelegate') ? text : text.replace(/\n*$/, '\n') + SCENE_DELEGATE;
}

function edit(file, fn, create = false) {
  if (create && !existsSync(file)) writeFileSync(file, '');
  if (!existsSync(file)) throw new Error(`nao achei ${file}; rode \`npx cap add ios\` e \`npx cap sync ios\` antes`);
  const before = readFileSync(file, 'utf8');
  const after = fn(before);
  if (after !== before) writeFileSync(file, after);
  return after !== before;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const app = resolve(process.argv[2] ?? 'ios/App');
  const sdk = resolve(dirname(fileURLToPath(import.meta.url)), '../../..'); // a pasta sdk/ (onde estao os podspecs)
  const changed = [
    edit(join(app, 'Podfile'), (t) => patchPodfile(t, relative(app, sdk))),
    edit(join(app, 'App.xcodeproj/project.pbxproj'), patchPbxproj),
    edit(join(app, 'App/Info.plist'), patchInfoPlist),
    edit(join(app, 'App/App.entitlements'), () => ENTITLEMENTS, true),
    edit(join(app, 'App/AppDelegate.swift'), patchAppDelegate),
  ];
  console.log(changed.some(Boolean) ? 'projeto iOS preparado' : 'projeto iOS ja estava preparado');
}
