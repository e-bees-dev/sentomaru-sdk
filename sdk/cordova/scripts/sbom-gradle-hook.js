// Cordova hook (plugin.xml, Android): puts the CycloneDX Gradle plugin back into platforms/android after `platform add`,
// `plugin add` and `prepare`, so `gradle :app:cyclonedxBom` works without hand edits that `platform rm/add` would erase.
// Opt-in: does nothing unless config.xml has <preference name="SENTOMARU_SBOM_GRADLE" value="true" />.
// Idempotent: each edit is made only when its marker is absent. Throws when the generated file has a shape it does not know.
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const PLUGIN_VERSION = '2.3.1';

function edit(file, marker, pattern, replacement) {
  const text = fs.readFileSync(file, 'utf8');
  if (text.includes(marker)) return false;
  if (!pattern.test(text)) throw new Error(`sbom-gradle-hook: pattern not found in ${file}`);
  fs.writeFileSync(file, text.replace(pattern, replacement));
  return true;
}

/** Applies the three edits under <projectRoot>/platforms/android. Returns the files changed ([] when already applied
 * or when there is no Android platform). */
function apply(projectRoot) {
  const root = path.join(projectRoot, 'platforms', 'android');
  if (!fs.existsSync(root)) return [];
  const done = [];
  if (edit(path.join(root, 'repositories.gradle'), 'gradlePluginPortal()',
      /(ext\.repos\s*=\s*\{[ \t]*\n)/, '$1    gradlePluginPortal()\n')) done.push('repositories.gradle');
  if (edit(path.join(root, 'build.gradle'), 'cyclonedx-gradle-plugin',
      /(buildscript\s*\{[\s\S]*?dependencies\s*\{[ \t]*\n)/,
      `$1        classpath "org.cyclonedx:cyclonedx-gradle-plugin:${PLUGIN_VERSION}"\n`)) done.push('build.gradle');
  if (edit(path.join(root, 'app', 'build.gradle'), 'org.cyclonedx.bom',
      /(apply plugin: 'com\.android\.application'[ \t]*\n)/,
      "$1apply plugin: 'org.cyclonedx.bom'\ncyclonedxBom {\n    includeConfigs = ['releaseRuntimeClasspath']\n    includeLicenseText = false\n}\n")) done.push('app/build.gradle');
  return done;
}

const PREFERENCE = 'SENTOMARU_SBOM_GRADLE';

/** True only when config.xml carries <preference name="SENTOMARU_SBOM_GRADLE" value="true" /> (any attribute order, also
 * inside <platform name="android">). Absent, empty or any other value is off. */
function enabled(projectRoot) {
  const file = path.join(projectRoot, 'config.xml');
  if (!fs.existsSync(file)) return false;
  const tags = fs.readFileSync(file, 'utf8').match(/<preference\b[^>]*>/g) || [];
  return tags.some((tag) => new RegExp(`\\bname\\s*=\\s*["']${PREFERENCE}["']`).test(tag) &&
    /\bvalue\s*=\s*["']true["']/i.test(tag));
}

// One function for after_plugin_install, after_platform_add and after_prepare: the switch is read the same way in all three.
module.exports = function hook(context) {
  const root = context.opts.projectRoot;
  if (!enabled(root)) {
    console.log(`sbom-gradle-hook: off; to add the CycloneDX Gradle plugin to platforms/android, set <preference name="${PREFERENCE}" value="true" /> in config.xml`); // nosemgrep: html-in-template-string -- só console.log de constante, não é HTML
    return;
  }
  const done = apply(root);
  console.log(done.length ? `sbom-gradle-hook: applied to ${done.join(', ')}` : 'sbom-gradle-hook: nothing to do');
};
module.exports.apply = apply;
module.exports.enabled = enabled;
