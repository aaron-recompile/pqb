// A static file server for dist/, for local use. Builds first. Binds to loopback only.
//
//   node serve.ts [--port 8080]

import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import { dirname, extname, join, normalize, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(fileURLToPath(import.meta.url));
const dist = join(root, 'dist');
const port = Number(process.argv[process.argv.indexOf('--port') + 1]) || Number(process.env.PORT) || 8080;
const TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon',
};

execFileSync(process.execPath, ['--disable-warning=ExperimentalWarning', join(root, 'build.ts')], { stdio: 'inherit' });

createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? '/', 'http://localhost');
    let p = normalize(join(dist, decodeURIComponent(url.pathname)));
    if (p !== dist && !p.startsWith(dist + sep)) { res.writeHead(403).end(); return; }
    if ((await stat(p).catch(() => null))?.isDirectory()) p = join(p, 'index.html');
    // Single-page app: any path without a file extension is a route, served by index.html.
    if (!extname(p) && !(await stat(p).catch(() => null))) p = join(dist, 'index.html');
    const body = await readFile(p);
    res.writeHead(200, {
      'Content-Type': TYPES[extname(p)] ?? 'application/octet-stream',
      'Cache-Control': 'no-cache',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(body);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain' }).end('not found');
  }
}).listen(port, '127.0.0.1', () => console.log(`PQB Explorer on http://127.0.0.1:${port}/`));
