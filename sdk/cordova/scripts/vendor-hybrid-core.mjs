// `cordova plugin add` copies only the plugin's own folder, so plugin.xml cannot point at ../hybrid-core (it failed with
// "CanonicalBase64.kt not found"). The shared core's sources are therefore copied here, byte for byte, into android/hybrid-core/.
// The standalone Gradle module (android/build.gradle.kts) keeps reading ../../hybrid-core directly; test/plugin-xml.test.js
// fails when a copy differs or a file is missing.
//   node scripts/vendor-hybrid-core.mjs          copies
//   node scripts/vendor-hybrid-core.mjs --check  exits 1 if the copies differ (no write)
import { copyFileSync, mkdirSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const SOURCE = join(here, '../../hybrid-core/src/main/kotlin/br/com/ebees/sentomaru/hybrid');
export const TARGET = join(here, '../android/hybrid-core');

export function differences() {
  const out = [];
  for (const f of readdirSync(SOURCE).filter((n) => n.endsWith('.kt'))) {
    let same = false;
    try { same = readFileSync(join(SOURCE, f)).equals(readFileSync(join(TARGET, f))); } catch { /* ausente */ }
    if (!same) out.push(f);
  }
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  if (process.argv.includes('--check')) {
    const d = differences();
    if (d.length) { console.error('hybrid-core vendored differs: ' + d.join(', ')); process.exit(1); }
  } else {
    mkdirSync(TARGET, { recursive: true });
    for (const f of differences()) copyFileSync(join(SOURCE, f), join(TARGET, f));
  }
}
