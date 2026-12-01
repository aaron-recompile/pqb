// Build: resolve every .wgsl shader into a generated module, bundle the browser app with
// esbuild, copy web/ and any index/ files.
//
//   node build.ts            -> dist/

import { build as esbuild } from 'esbuild';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolveShader } from '@vgpu/wgsl/runtime';

const root = dirname(fileURLToPath(import.meta.url));
const src = join(root, 'src'), out = join(root, 'dist');

// 1. shaders -----------------------------------------------------------------------------------
const allSrc = (d: string): string[] => readdirSync(d).flatMap(n => { const p = join(d, n); return statSync(p).isDirectory() ? allSrc(p) : [p]; });
for (const f of allSrc(src).filter(f => f.endsWith('.wgsl'))) {
  const r = await resolveShader({ entry: f });
  // resolveShader tags each module with its absolute path; strip those so no local path ships
  const wgsl = r.wgsl.replace(/^\/\/ vgsl-module: .*$/gm, '').replace(/\n{3,}/g, '\n\n');
  const gen = `// GENERATED from ${relative(root, f)} by build.ts (vgpu resolveShader). Do not edit.\nexport default ${JSON.stringify(wgsl)};\n`;
  const dest = f.replace(/\.wgsl$/, '.wgsl.gen.ts');
  if (!existsSync(dest) || readFileSync(dest, 'utf8') !== gen) writeFileSync(dest, gen);
}

rmSync(out, { recursive: true, force: true });

// 2. bundle ------------------------------------------------------------------------------------
// The GPU backdrop is a dynamic import, so vgpu stays off the first paint. Every output name
// carries a content hash so the Worker can cache it as immutable; index.html names them.
const result = await esbuild({
  entryPoints: [join(src, 'app', 'main.ts')],
  outdir: join(out, 'app'),
  entryNames: '[name]-[hash]',
  bundle: true,
  splitting: true,
  format: 'esm',
  target: 'es2022',
  platform: 'browser',
  charset: 'utf8',
  metafile: true,
  logLevel: 'warning',
});
const outputs = Object.entries(result.metafile.outputs);
const bundleBytes = outputs.reduce((n, [, o]) => n + o.bytes, 0);
const modules = new Set(outputs.flatMap(([, o]) => Object.keys(o.inputs))).size;
/** The entry and the chunks it imports with a plain `import`, as site-absolute URLs. */
const entry = outputs.find(([, o]) => o.entryPoint)!;
const url = (f: string) => '/' + relative(out, join(root, f)).split(sep).join('/');
const entryUrl = url(entry[0]);
// Chunks the entry imports outright: preload them from the HTML to save a round trip.
const preloads = entry[1].imports.filter(i => i.kind === 'import-statement').map(i => url(i.path));

cpSync(join(root, 'web'), out, { recursive: true });

// Stylesheets get hashed names too.
const cssNames = new Map<string, string>();
for (const f of readdirSync(out).filter(n => n.endsWith('.css'))) {
  const body = readFileSync(join(out, f));
  const hashed = f.replace(/\.css$/, `-${createHash('sha256').update(body).digest('hex').slice(0, 8).toUpperCase()}.css`);
  writeFileSync(join(out, hashed), body);
  rmSync(join(out, f));
  cssNames.set('/' + f, '/' + hashed);
}

// 3. index.html --------------------------------------------------------------------------------
const indexPath = join(out, 'index.html');
const shell = readFileSync(indexPath, 'utf8');
// pin the inline boot guard in the CSP by the hash of exactly what ships
const bootSrc = /<script data-boot>([\s\S]*?)<\/script>/.exec(shell);
if (!bootSrc) throw new Error('web/index.html has no <script data-boot>: the boot guard is gone');
const bootHash = createHash('sha256').update(bootSrc[1]).digest('base64');
// a short build stamp, so a failure report names the code it came from
const stamp = createHash('sha256');
for (const [f] of outputs.sort()) stamp.update(readFileSync(join(root, f)));
const build = stamp.digest('hex').slice(0, 8);
let page = shell
  .replace('<html lang="en">', `<html lang="en" data-build="${build}">`)
  .replace("script-src 'self'", `script-src 'self' 'sha256-${bootHash}'`)
  .replace('/app/main.js', entryUrl);
for (const [from, to] of cssNames) page = page.replaceAll(`href="${from}"`, `href="${to}"`);
page = page.replace('<!--modulepreload-->', preloads.map(p => `<link rel="modulepreload" href="${p}">`).join('\n  '));
// every hashed file must be referenced, and no un-hashed name left behind
for (const [from, to] of [...cssNames, ['/app/main.js', entryUrl] as const]) {
  if (!page.includes(to)) throw new Error(`index.html does not reference ${to}: it would ship unused`);
  if (page.includes(`"${from}"`)) throw new Error(`index.html still names ${from}, which dist/ no longer has`);
}
writeFileSync(indexPath, page);

// public networks' indexes, for local dev (in production the Worker serves them from KV); a
// private regtest chain's never ships
if (existsSync(join(root, 'index'))) cpSync(join(root, 'index'), join(out, 'index'), { recursive: true, filter: f => !f.endsWith('regtest.json') });
// Every public network must have a valid one, or /index/<net>.json falls through to the app shell.
for (const id of ['mainnet', 'testnet4']) {
  const f = join(out, 'index', `${id}.json`);
  if (!existsSync(f)) throw new Error(`dist/index/${id}.json is missing: run \`npm run index -- --network ${id}\` first, or the deployed site will serve the app shell for it`);
  try { JSON.parse(readFileSync(f, 'utf8')); } catch { throw new Error(`index/${id}.json is not valid JSON`); }
}
mkdirSync(out, { recursive: true });
console.log(`bundled ${modules} modules into ${outputs.length} files (${Math.round(bundleBytes / 1024)} KiB) in ${relative(root, out)}/`);
