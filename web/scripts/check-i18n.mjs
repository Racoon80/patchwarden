// Checks that every source text used with t()/tk()/tn()/plural() in src/ has a de, fr and en translation.
// Usage: node scripts/check-i18n.mjs [--list]   (--list prints all keys as JSON)
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "src");
const STR = String.raw`"((?:[^"\\]|\\.)*)"`;
const single = new RegExp(String.raw`(?<![\w.])(?:t|tk|tr)\(\s*` + STR, "g");
const double = new RegExp(String.raw`(?<![\w.])(?:tn|plural)\(\s*[^,()]+(?:\([^()]*\))?[^,()]*,\s*` + STR + String.raw`\s*,\s*` + STR, "g");

function files(dir) {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    if (statSync(p).isDirectory()) return p.endsWith("i18n") ? [] : files(p);
    return /\.(ts|tsx)$/.test(f) ? [p] : [];
  });
}
const unq = (s) => JSON.parse(`"${s}"`);
const keys = new Map();
for (const f of files(root)) {
  const src = readFileSync(f, "utf8");
  for (const m of src.matchAll(single)) keys.set(unq(m[1]), f);
  for (const m of src.matchAll(double)) {
    keys.set(unq(m[1]), f);
    keys.set(unq(m[2]), f);
  }
}
if (process.argv.includes("--list")) {
  console.log(JSON.stringify([...keys.keys()].sort(), null, 1));
  process.exit(0);
}
function dict(lang) {
  // the dictionaries are plain object literals: "key": "value",
  const src = readFileSync(join(root, "i18n", lang + ".ts"), "utf8");
  const out = new Map();
  for (const m of src.matchAll(new RegExp(STR + String.raw`\s*:\s*` + STR, "g"))) out.set(unq(m[1]), unq(m[2]));
  return out;
}
let bad = 0;
for (const lang of ["de", "fr", "en"]) {
  const d = dict(lang);
  const missing = [...keys.keys()].filter((k) => !d.has(k));
  const unused = [...d.keys()].filter((k) => !keys.has(k));
  const holes = [...keys.keys()].filter((k) => d.has(k)).filter((k) => {
    const ph = (s) => [...s.matchAll(/\{(\w+)\}/g)].map((m) => m[1]).sort().join(",");
    return ph(k) !== ph(d.get(k));
  });
  console.log(`${lang}: ${keys.size} Texter, ${missing.length} feelen, ${holes.length} mat falsche Platzhalter, ${unused.length} net benotzt`);
  for (const k of missing) console.log(`  feelt: ${JSON.stringify(k)}  (${keys.get(k).replace(root + "/", "")})`);
  for (const k of holes) console.log(`  Platzhalter: ${JSON.stringify(k)}`);
  bad += missing.length + holes.length;
}
process.exit(bad ? 1 : 0);
