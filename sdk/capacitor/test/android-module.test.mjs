// C2 guard: the Android Gradle module must build as a SUBPROJECT of a plain `npx cap add android` app. `cap sync` includes
// sdk/capacitor/android into the app's build, whose root already has the Android Gradle plugin on its classpath; a module that
// declares `plugins { id("com.android.library") version "..." }` is then refused ("plugin is already on the classpath with an
// unknown version"). The real build is scripts/check-plain-app.sh (opt-in: JDK 21, Android SDK, network); this is the offline guard.
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import test from 'node:test';

const dir = new URL('../android/', import.meta.url);

/** What makes a module unusable as a subproject of a Capacitor app (empty list = fine). */
export function subprojectProblems(gradle) {
  const problems = [];
  const code = gradle.replace(/\/\/.*$/gm, '').replace(/\/\*[\s\S]*?\*\//g, '');
  if (/^\s*plugins\s*\{[\s\S]*?\bversion\b/m.test(code)) problems.push('plugins { id(..) version .. } block: refused inside an app');
  if (!/apply plugin: 'com\.android\.library'/.test(code)) problems.push("no `apply plugin: 'com.android.library'`");
  if (!/buildscript\s*\{[\s\S]*classpath 'com\.android\.tools\.build:gradle:8\.7\.2'/.test(code)) problems.push('buildscript classpath must carry the AGP of the Capacitor 7 app template (8.7.2)');
  if (!/rootProject\.allprojects\s*\{[\s\S]*br\.com\.ebees\.sentomaru/.test(code)) problems.push('the SDK Maven repository must be on every project (the app resolves the AARs too)');
  return problems;
}

test('the module is Groovy with apply plugin, not a Kotlin-DSL plugins block', () => {
  assert.ok(existsSync(new URL('build.gradle', dir)));
  assert.ok(!existsSync(new URL('build.gradle.kts', dir)), 'a build.gradle.kts next to build.gradle would shadow it');
  assert.deepEqual(subprojectProblems(readFileSync(new URL('build.gradle', dir), 'utf8')), []);
});

test('the guard fails on the old module (reproduces C2) and on a module without the app-wide repository', () => {
  const legacy = 'plugins {\n    id("com.android.library") version "8.11.1"\n    id("org.jetbrains.kotlin.android") version "2.2.20"\n}\nandroid { namespace = "x" }\n';
  const problems = subprojectProblems(legacy);
  assert.ok(problems.some((p) => p.includes('plugins {')), problems.join('; '));
  const noRepo = readFileSync(new URL('build.gradle', dir), 'utf8').replace(/rootProject\.allprojects/, 'repositories');
  assert.ok(subprojectProblems(noRepo).some((p) => p.includes('every project')));
});

test('the early refusal names each field and the expected value (the real refusal is checked by scripts/check-plain-app.sh)', () => {
  const g = readFileSync(new URL('build.gradle', dir), 'utf8');
  assert.match(g, /minSdk = 28/);
  assert.match(g, /compileSdk = 36/);
  assert.match(g, /compileSdk is \$\{compile\}, Sentomaru needs 36: set compileSdkVersion = 36 in android\/variables\.gradle/);
  assert.match(g, /minSdk is \$\{min\}, Sentomaru needs 28: set minSdkVersion = 28 in android\/variables\.gradle/);
  assert.match(g, /android:allowBackup is "true"[^\n]*Sentomaru needs "false"[^\n]*set android:allowBackup="false" on <application>/);
  assert.match(g, /throw new GradleException/);
});

// Release path (R8) and two more common plugins are part of scripts/check-plain-app.sh, not a separate script. Offline guard: the script
// still builds debug AND release, turns R8 on, adds the two plugins and checks that R8 kept their classes (a script edited back to
// debug-only would pass the real run silently otherwise).
test('check-plain-app.sh covers assembleDebug, assembleRelease with R8, and two more Capacitor plugins', () => {
  const sh = readFileSync(new URL('../scripts/check-plain-app.sh', import.meta.url), 'utf8');
  assert.match(sh, /\.\/gradlew assembleDebug/);
  assert.match(sh, /\.\/gradlew assembleRelease/);
  assert.match(sh, /minifyEnabled true/);
  assert.match(sh, /minifyReleaseWithR8/);
  assert.match(sh, /npm i @capacitor\/preferences@7 @capacitor\/device@7/);
  for (const cls of ['SentomaruPlugin', 'PreferencesPlugin', 'DevicePlugin']) assert.ok(sh.includes(cls), `R8 keep check for ${cls}`);
  assert.match(sh, /GRADLE_DIST_URL/);
});

// The real run (fresh app, JDK 21, Android SDK, network, the SDK Maven repo): opt-in, because the hybrid-node CI job has no Android SDK.
// SENTOMARU_CAPACITOR_APP_CHECK=1 makes `npm test` run it from scratch, debug then release.
test('real run: fresh Capacitor 7 app, debug and release with R8 (opt-in: SENTOMARU_CAPACITOR_APP_CHECK=1)', { skip: process.env.SENTOMARU_CAPACITOR_APP_CHECK !== '1' && 'set SENTOMARU_CAPACITOR_APP_CHECK=1 (JDK 21, ANDROID_HOME, network, SENTOMARU_SDK_REPO)', timeout: 1_800_000 }, async () => {
  const { spawnSync } = await import('node:child_process');
  const r = spawnSync('bash', [new URL('../scripts/check-plain-app.sh', import.meta.url).pathname], { encoding: 'utf8', maxBuffer: 64 << 20 });
  assert.equal(r.status, 0, (r.stdout + r.stderr).slice(-3000));
  assert.match(r.stdout, /assembleDebug: success/);
  assert.match(r.stdout, /assembleRelease: success with Gradle \d/);
});
