// `cordova plugin add` copies only the plugin's own folder, and the SwiftPM package cordova-ios builds from it (Package.swift at the
// plugin root) cannot reach ../ios or ../ios-hybrid-core. Their Swift sources are therefore copied here, byte for byte, into
// ios/Sources/<Module>/. The standalone package (ios-bridge/Package.swift) keeps reading ../../ios-hybrid-core directly;
// test/plugin-xml.test.js fails when a copy differs, is missing, or is left over.
//   node scripts/vendor-ios.mjs          copies (and removes leftovers)
//   node scripts/vendor-ios.mjs --check  exits 1 if the copies differ (no write)
import { copyFileSync, mkdirSync, readFileSync, readdirSync, rmSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const MODULES = {
  SentomaruCore: '../../ios/Sources/SentomaruCore',
  Sentomaru: '../../ios/Sources/Sentomaru',
  SentomaruHybridCore: '../../ios-hybrid-core/Sources/SentomaruHybridCore',
};
export const TARGET = join(here, '../ios/Sources');

function files(dir, base = dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? files(join(dir, e.name), base) : [join(dir, e.name).slice(base.length + 1)]);
}

export function differences() {
  const out = [];
  for (const [mod, rel] of Object.entries(MODULES)) {
    const src = join(here, rel), dst = join(TARGET, mod);
    const want = files(src), have = files(dst);
    for (const f of want) {
      let same = false;
      try { same = readFileSync(join(src, f)).equals(readFileSync(join(dst, f))); } catch { /* ausente */ }
      if (!same) out.push(`${mod}/${f}`);
    }
    for (const f of have) if (!want.includes(f)) out.push(`${mod}/${f} (left over)`);
  }
  return out;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  if (process.argv.includes('--check')) {
    const d = differences();
    if (d.length) { console.error('ios vendored differs: ' + d.join(', ')); process.exit(1); }
  } else {
    for (const [mod, rel] of Object.entries(MODULES)) {
      const src = join(here, rel), dst = join(TARGET, mod);
      rmSync(dst, { recursive: true, force: true });
      for (const f of files(src)) { mkdirSync(dirname(join(dst, f)), { recursive: true }); copyFileSync(join(src, f), join(dst, f)); }
    }
  }
}
