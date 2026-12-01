// The SBOM hook: idempotent, applies the three edits, throws when a generated file has an unknown shape, skips without Android.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const hook = require('../scripts/sbom-gradle-hook.js');

const FILES = {
  'repositories.gradle': 'ext.repos = {\n    google()\n    mavenCentral()\n}\n',
  'build.gradle': "buildscript {\n    repositories repos\n    dependencies {\n        classpath \"com.android.tools.build:gradle:8\"\n    }\n}\n",
  'app/build.gradle': "apply plugin: 'com.android.application'\n\nandroid {}\n",
};

function app(files = FILES) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-hook-'));
  for (const [rel, text] of Object.entries(files)) {
    const file = path.join(root, 'platforms', 'android', rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  }
  return root;
}
const read = (root, rel) => fs.readFileSync(path.join(root, 'platforms', 'android', rel), 'utf8');

test('applies the three edits', () => {
  const root = app();
  assert.deepEqual(hook.apply(root), ['repositories.gradle', 'build.gradle', 'app/build.gradle']);
  assert.match(read(root, 'repositories.gradle'), /ext\.repos = \{\n {4}gradlePluginPortal\(\)\n/);
  assert.match(read(root, 'build.gradle'), /dependencies \{\n {8}classpath "org\.cyclonedx:cyclonedx-gradle-plugin:2\.3\.1"\n/);
  assert.match(read(root, 'app/build.gradle'), /apply plugin: 'org\.cyclonedx\.bom'\ncyclonedxBom \{\n {4}includeConfigs = \['releaseRuntimeClasspath'\]/);
});

test('is idempotent: the second run changes nothing', () => {
  const root = app();
  hook.apply(root);
  const before = Object.keys(FILES).map((f) => read(root, f));
  assert.deepEqual(hook.apply(root), []);
  assert.deepEqual(Object.keys(FILES).map((f) => read(root, f)), before);
});

test('throws, naming the file, when the pattern is missing', () => {
  for (const missing of Object.keys(FILES)) {
    const root = app({ ...FILES, [missing]: '// not the shape Cordova generates\n' });
    assert.throws(() => hook.apply(root), (e) => e.message.includes(missing.split('/').pop()) && /pattern not found/.test(e.message));
  }
});

test('does nothing without platforms/android', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-hook-'));
  assert.deepEqual(hook.apply(root), []);
});

test('plugin.xml registers the hook for the three Android events, and the file exists', () => {
  const xml = fs.readFileSync(path.join(__dirname, '..', 'plugin.xml'), 'utf8');
  const android = xml.slice(xml.indexOf('<platform name="android">'), xml.indexOf('<platform name="ios"'));
  for (const type of ['after_plugin_install', 'after_platform_add', 'after_prepare'])
    assert.ok(android.includes(`<hook type="${type}" src="scripts/sbom-gradle-hook.js" />`), type);
  assert.ok(fs.existsSync(path.join(__dirname, '..', 'scripts', 'sbom-gradle-hook.js')));
});

// The switch: config.xml preference SENTOMARU_SBOM_GRADLE, default off, read by the one function all three hooks run.
const CONFIG_ON = '<widget><preference name="SENTOMARU_SBOM_GRADLE" value="true" /></widget>';
function withConfig(config) {
  const root = app();
  if (config !== null) fs.writeFileSync(path.join(root, 'config.xml'), config);
  return root;
}
const snapshot = (root) => Object.keys(FILES).map((f) => read(root, f));
function run(root, type) {
  const lines = [];
  const log = console.log;
  console.log = (line) => lines.push(line);
  try { hook({ hook: type, opts: { projectRoot: root } }); } finally { console.log = log; }
  return lines;
}
const TYPES = ['after_plugin_install', 'after_platform_add', 'after_prepare'];

test('off (no config.xml, no preference, other value): no file changes and one line saying how to turn it on', () => {
  for (const config of [null, '<widget></widget>', '<widget><preference name="SENTOMARU_SBOM_GRADLE" value="false" /></widget>',
    '<widget><preference name="SENTOMARU_SBOM_GRADLE" value="" /></widget>', '<widget><preference name="OTHER" value="true" /></widget>']) {
    for (const type of TYPES) {
      const root = withConfig(config);
      const before = snapshot(root);
      const lines = run(root, type);
      assert.deepEqual(snapshot(root), before, `${type} / ${config}`);
      assert.equal(lines.length, 1);
      assert.match(lines[0], /off; .*SENTOMARU_SBOM_GRADLE.*value="true".*config\.xml/);
    }
  }
});

test('on: the three edits are made by every hook type and a second run, of any type, changes nothing', () => {
  for (const type of TYPES) {
    const root = withConfig(CONFIG_ON);
    assert.match(run(root, type)[0], /applied to repositories\.gradle, build\.gradle, app\/build\.gradle/);
    const after = snapshot(root);
    for (const again of TYPES) {
      assert.match(run(root, again)[0], /nothing to do/);
      assert.deepEqual(snapshot(root), after);
    }
  }
});

test('the preference is found in any attribute order and inside the android platform block', () => {
  for (const config of ['<widget><preference value="true" name="SENTOMARU_SBOM_GRADLE"/></widget>',
    '<widget><platform name="android"><preference name="SENTOMARU_SBOM_GRADLE" value="true"/></platform></widget>']) {
    assert.equal(hook.enabled(withConfig(config)), true, config);
  }
});

test('on with an unknown file shape still throws (the switch does not hide it)', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sbom-hook-'));
  fs.writeFileSync(path.join(root, 'config.xml'), CONFIG_ON);
  fs.mkdirSync(path.join(root, 'platforms', 'android', 'app'), { recursive: true });
  for (const f of Object.keys(FILES)) fs.writeFileSync(path.join(root, 'platforms', 'android', f), '// unknown\n');
  assert.throws(() => hook({ opts: { projectRoot: root } }), /pattern not found/);
});
