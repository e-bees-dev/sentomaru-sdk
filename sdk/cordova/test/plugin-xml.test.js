// D-22 H-3: plugin.xml must copy every hybrid-core source file into a consuming app (D22C_CORDOVA.md's "empacotamento" gap) and
// keep its dependency version in lockstep with the standalone module's own build. A partial copy builds nothing (SentomaruPlugin.kt
// resolves br.com.ebees.sentomaru.hybrid.* at compile time), so this guards against either list drifting.
'use strict';
const assert = require('node:assert/strict');
const { readFileSync, readdirSync, existsSync } = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const root = path.join(__dirname, '..');
const pluginXml = readFileSync(path.join(root, 'plugin.xml'), 'utf8');
const sourceFiles = [...pluginXml.matchAll(/<source-file src="([^"]+)" target-dir="([^"]+)" \/>/g)].map(([, src, targetDir]) => ({ src, targetDir }));

test('every hybrid-core Kotlin file is copied into the app, next to its own package path', () => {
  const hybridCoreDir = path.join(root, '../hybrid-core/src/main/kotlin/br/com/ebees/sentomaru/hybrid');
  const hybridCoreFiles = readdirSync(hybridCoreDir).filter((f) => f.endsWith('.kt')).sort();
  assert.ok(hybridCoreFiles.length >= 6, 'sanity: hybrid-core should have several files');

  const copied = sourceFiles.filter((f) => f.src.startsWith('android/hybrid-core/'));
  assert.deepEqual(copied.map((f) => f.src.split('/').pop()).sort(), hybridCoreFiles);
  for (const f of copied) {
    assert.equal(f.targetDir, 'app/src/main/kotlin/br/com/ebees/sentomaru/hybrid');
    assert.ok(existsSync(path.join(root, f.src)), `${f.src} does not exist`);
  }
});

test('the two Cordova-layer files are still copied', () => {
  const layer = sourceFiles.filter((f) => f.src.startsWith('android/src/main/kotlin/'));
  assert.deepEqual(layer.map((f) => f.src.split('/').pop()).sort(), ['BridgeValues.kt', 'SentomaruPlugin.kt']);
  for (const f of layer) assert.equal(f.targetDir, 'app/src/main/kotlin/br/com/ebees/sentomaru/cordova');
});

test('the Gradle dependency fragment is declared, exists, and matches the standalone module\'s version', () => {
  const framework = pluginXml.match(/<framework src="([^"]+)" custom="true" type="gradleReference" \/>/);
  assert.ok(framework, 'missing <framework ... type="gradleReference"> entry');
  const fragmentPath = path.join(root, framework[1]);
  assert.ok(existsSync(fragmentPath), `${framework[1]} does not exist`);
  const fragment = readFileSync(fragmentPath, 'utf8');

  const buildGradle = readFileSync(path.join(root, 'android/build.gradle.kts'), 'utf8');
  const moduleVersion = buildGradle.match(/val sentomaruSdkVersion = "([^"]+)"/)[1];
  const fragmentVersion = fragment.match(/def sentomaruSdkVersion = "([^"]+)"/)[1];
  assert.equal(fragmentVersion, moduleVersion);

  for (const artifact of ['sdk', 'signals', 'core', 'sealed']) {
    assert.match(fragment, new RegExp(`br\\.com\\.ebees\\.sentomaru:${artifact}:\\$\\{sentomaruSdkVersion\\}`));
  }
  assert.match(fragment, /com\.squareup\.okhttp3:okhttp:4\.12\.0/);
});

// `cordova plugin add` copies only the plugin folder: a `../` source fails with "<file> not found".
test('no source-file or asset in plugin.xml points outside the plugin folder', () => {
  for (const [, src] of pluginXml.matchAll(/\ssrc="([^"]+)"/g)) assert.ok(!src.includes('..'), `${src} leaves the plugin folder`);
});

test('the vendored hybrid-core copies are byte-identical to sdk/hybrid-core (run scripts/vendor-hybrid-core.mjs after changing it)', async () => {
  const { differences } = await import('../scripts/vendor-hybrid-core.mjs');
  assert.deepEqual(differences(), []);
});

test('iOS: SwiftPM platform, feature points at the CDVPlugin class, package product named like the plugin id', () => {
  assert.match(pluginXml, /<platform name="ios" package="swift">/);
  assert.match(pluginXml, /<engine name="cordova-ios" version="[^"]+" \/>/);
  const feature = pluginXml.match(/<platform name="ios"[\s\S]*?<param name="ios-package" value="([^"]+)"/);
  assert.ok(feature, 'ios-package param missing');
  const shim = readFileSync(path.join(root, 'ios-bridge/Shim/SentomaruCordovaPlugin.swift'), 'utf8');
  assert.match(shim, new RegExp(`@objc\\(${feature[1]}\\)`));
  const id = pluginXml.match(/<plugin [^>]*\bid="([^"]+)"/)[1];
  const pkg = readFileSync(path.join(root, 'Package.swift'), 'utf8');
  assert.ok(pkg.includes(`.library(name: "${id}"`), 'Package.swift library product must be named after the plugin id');
  assert.deepEqual(JSON.parse(readFileSync(path.join(root, 'package.json'), 'utf8')).cordova.platforms, ['android', 'ios']);
});

test('iOS: the vendored Swift sources are byte copies of ../ios and ../ios-hybrid-core', async () => {
  const { differences } = await import('../scripts/vendor-ios.mjs');
  assert.deepEqual(differences(), []);
});

// K2: the plugin is copied into the app, so the SDK repository cannot be guessed from the checkout: no default path, and an unset or
// empty repository stops the build in the fragment itself, naming the fix.
test('the dependency fragment has no guessed repository path and refuses early when it is absent', () => {
  const fragment = readFileSync(path.join(root, 'android/sentomaru-dependencies.gradle'), 'utf8');
  assert.doesNotMatch(fragment, /\.\.\/\.\.\/\.\.\/\.\.\/android\/build\/repo/);
  assert.match(fragment, /SENTOMARU_SDK_REPO/);
  assert.match(fragment, /sentomaru\.sdkRepo/);
  assert.match(fragment, /throw new GradleException\("Sentomaru SDK \$\{sentomaruSdkVersion\}: the repository is not set\./);
  assert.match(fragment, /throw new GradleException\("Sentomaru SDK \$\{sentomaruSdkVersion\} not found in /);
  assert.match(fragment, /publishAllPublicationsToLocalRepoRepository/);
});

// R8: the plugin class is created by name by Cordova and its sources are compiled into the app (no AAR, no consumer rule), so the
// fragment must hand R8 the keep rule (measured: without it R8 removes SentomaruPlugin in a minified release).
test('the dependency fragment gives R8 a keep rule for the CordovaPlugin class', () => {
  const fragment = readFileSync(path.join(root, 'android/sentomaru-dependencies.gradle'), 'utf8');
  assert.match(fragment, /-keep class \* extends org\.apache\.cordova\.CordovaPlugin/);
  assert.match(fragment, /-keep class org\.apache\.cordova\.\*\* \{ \*; \}/);
  assert.match(fragment, /android\.buildTypes\.all \{ proguardFile sentomaruProguard \}/);
});
