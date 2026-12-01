// The explorer's whole backend: one Cloudflare Worker.
//
//  - Static files (dist/, from npm run build) are served by Workers static assets; unknown paths
//    fall back to index.html (wrangler.toml), so /tx/…, /address/… work as real URLs.
//  - GET /index/<network>.json is answered from KV: the post-quantum index for that network.
//  - GET /index/health.json reports what the last indexing run did, per network.
//  - The index is extended by src/pqindex/sync.ts from two triggers, so neither failing can
//    freeze it: the cron (every 10 minutes), and a visitor fetching an index that has gone quiet
//    (in the background, via ctx.waitUntil).
//
// Both write a health row per network even when the scan throws, so a stalled indexer shows up
// in /index/health.json and on the home page. The browser talks to mempool.space for everything
// else and re-checks every transaction itself; the index only says where to look.

import { Api } from '../src/app/api.ts';
import { DEFAULT_NETWORKS } from '../src/app/networks.ts';
import { parseRoute } from '../src/app/state.ts';
import { decodeLockAddress } from '../src/pq/lockaddr.ts';
import type { Found } from '../src/pq/scan.ts';
import { extend, normalise } from '../src/pqindex/sync.ts';
import { altFor, card, entryFor } from './preview.ts';

// the two bindings wrangler.toml declares (typed here so no types package is needed)
interface Env {
  INDEX: { get(key: string): Promise<string | null>; get(key: string, type: 'json'): Promise<unknown>; put(key: string, value: string): Promise<void> };
  ASSETS: { fetch(req: Request): Promise<Response> };
  /** The hostname the site is published under, and the comma-separated hostnames that 301 to it. */
  SITE_HOST?: string;
  SITE_ALIASES?: string;
}
interface Ctx { waitUntil(p: Promise<unknown>): void }

/** Networks indexed here. Regtest is local only: its bridge indexes itself. */
const NETWORKS = ['mainnet', 'testnet4'];
/**
 * 301 the alias hosts to SITE_HOST ([vars] in wrangler.toml; unset means no redirects). Aliases
 * match exactly, so a preview deployment still serves itself.
 */
function canonicalRedirect(url: URL, env: Env): Response | null {
  const host = (env.SITE_HOST ?? '').trim();
  if (!host || !(env.SITE_ALIASES ?? '').split(',').map(s => s.trim()).includes(url.hostname)) return null;
  const to = new URL(url);
  to.hostname = host;
  to.protocol = 'https:';
  to.port = '';
  return Response.redirect(to.toString(), 301);
}
/** Content-hashed build output (`main-RJYWLS5X.js`), safe to cache forever. */
const HASHED = /^\/(?:[\w./-]*\/)?[\w.-]+-[A-Z0-9]{8}\.(?:js|css)$/;

/** The KV key holding the last run's health, one row per network plus a `run` row. */
const HEALTH = 'health';
/**
 * Wall-clock budget per network per cron run. A mainnet block takes up to ~50 s to fetch from
 * here, so anything shorter can't keep up with the chain. Checked between blocks, so runs
 * overshoot by one block. Waiting on the network costs no CPU allowance.
 */
const BUDGET_MS = 120_000;
/** A visitor-driven top-up runs beside a page view, so it gets a short budget. */
const TOPUP_MS = 15_000;
/** …and only when nothing has indexed this network for this long (two missed crons). */
const QUIET_MS = 21 * 60_000;

interface HealthRow { at: number; ok: boolean; scanned: number; ms: number; top: number | null; tip: number | null; behind: number | null; by: 'cron' | 'visit'; error?: string; /** consecutive failed runs, reset by any run that completes */ fails?: number; /** the endpoint that served this run, and the one the next run starts with */ api?: string }
/** The run itself: `finished` false after a run that was cut short before its last network. */
interface RunRow { at: number; finished: boolean; by: 'cron' | 'visit'; nets: string[] }
type Health = Record<string, HealthRow | RunRow>;

/** A one-line reason, tidy enough to show a visitor: no class name, no stray whitespace. */
const why = (e: unknown) => {
  const raw = e instanceof Error ? (e.name && e.name !== 'Error' ? `${e.name}: ${e.message}` : e.message) : String(e);
  return raw.replace(/\s+/g, ' ').trim().slice(0, 200);
};
const now = () => Math.floor(Date.now() / 1e3);
const readHealth = async (env: Env): Promise<Health> => {
  try { return JSON.parse((await env.INDEX.get(HEALTH)) ?? '{}'); } catch { return {}; }
};
/** Re-read before each write so overlapping runs don't overwrite each other's rows. */
async function putRow(env: Env, key: string, row: HealthRow | RunRow): Promise<void> {
  const h = await readHealth(env);
  h[key] = row;
  await env.INDEX.put(HEALTH, JSON.stringify(h));
}

/** Extend one network's index and record the outcome, even if the scan throws. */
async function indexNetwork(env: Env, id: string, by: 'cron' | 'visit', budgetMs: number): Promise<HealthRow> {
  const net = DEFAULT_NETWORKS.find(n => n.id === id)!;
  const t0 = Date.now();
  // One failure is routine (public APIs rate-limit and time out); the site reacts to a streak.
  const before = (await readHealth(env))[id] as HealthRow | undefined;
  // Start with the endpoint that answered last run: a stalling one costs a 45 s timeout.
  const known = [net.api, ...(net.fallbacks ?? [])];
  const first = before?.api && known.includes(before.api) ? before.api : net.api;
  const api = new Api({ ...net, api: first, fallbacks: known.filter(b => b !== first) });
  const idx = normalise(id, await env.INDEX.get(id, 'json'));
  const scannedBefore = JSON.stringify(idx.scanned);
  const top = () => (idx.scanned.length ? idx.scanned[idx.scanned.length - 1].to : null);
  const row: HealthRow = { at: now(), ok: false, scanned: 0, ms: 0, top: top(), tip: null, behind: null, by };
  try {
    row.tip = await api.tipHeight();
    row.scanned = await extend(api, idx, { deadline: t0 + budgetMs });
    row.ok = true;
  } catch (e) {
    row.error = why(e);
    console.error(`${id}: stopped (${by}): ${row.error}`); // the next run retries
  } finally {
    // keep whatever was scanned, even if a request failed part-way
    if (JSON.stringify(idx.scanned) !== scannedBefore) await env.INDEX.put(id, JSON.stringify(idx));
    row.ms = Date.now() - t0;
    row.api = api.base;
    row.fails = row.ok ? 0 : (before?.fails ?? 0) + 1;
    row.top = top();
    if (row.tip !== null && row.top !== null) row.behind = Math.max(0, row.tip - row.top);
    await putRow(env, id, row);
  }
  return row;
}

/** When did anything last finish indexing `id`, by any trigger? 0 if never. */
function lastRun(health: Health, id: string): number {
  const r = health[id] as HealthRow | undefined;
  return r && typeof r.at === 'number' ? r.at : 0;
}

/**
 * In-isolate guard ahead of the KV check, which is eventually consistent: without it a burst of
 * requests could each start a scan. An occasional duplicate across isolates is harmless.
 */
const claimed = new Map<string, number>();

/** A visitor asked for an index: if nothing has indexed it recently, extend it in the background. */
async function topUpOnVisit(env: Env, id: string): Promise<void> {
  if (Date.now() - (claimed.get(id) ?? 0) < QUIET_MS) return;
  claimed.set(id, Date.now());
  const health = await readHealth(env);
  if (now() - lastRun(health, id) < QUIET_MS / 1e3) return;
  // claim the slot before any slow work, so concurrent visits do not all scan the same blocks
  await putRow(env, id, { ...(health[id] as HealthRow), at: now(), by: 'visit', ok: false, scanned: 0, ms: 0, tip: null, behind: null, top: null, error: 'in progress' });
  await putRow(env, 'run', { at: now(), finished: false, by: 'visit', nets: [id] });
  await indexNetwork(env, id, 'visit', TOPUP_MS);
  await putRow(env, 'run', { at: now(), finished: true, by: 'visit', nets: [id] });
}

/**
 * Fill in the social card per route: index.html serves every route and crawlers run no JS.
 * Only transaction and lock pages read KV.
 */
async function decorate(res: Response, env: Env, url: URL): Promise<Response> {
  const path = url.pathname;
  const { net, page, arg } = parseRoute(path);
  let entry: Found | null = null;
  if ((page === 'tx' || page === 'address') && NETWORKS.includes(net)) {
    try {
      const idx = normalise(net, await env.INDEX.get(net, 'json'));
      // a lock is reached either by its address (pqb1…) or by the script hash itself, as in the app
      const hash = page !== 'address' ? null
        : /^[0-9a-f]{64}$/i.test(arg) ? arg.toLowerCase() : decodeLockAddress(arg)?.scriptHash ?? null;
      entry = entryFor(path, idx.found, hash);
    } catch (e) {
      console.error(`card for ${path}: ${why(e)}`); // a card is not worth failing the page over
    }
  }
  const c = card(path, entry);
  const site = env.SITE_HOST ? `https://${env.SITE_HOST}` : url.origin;
  const values: Record<string, string> = {
    title: c.title, description: c.description, image: `${site}/og/${c.image}.jpg`, url: site + path,
    alt: altFor(c.image),
  };
  return new HTMLRewriter()
    .on('title', { element: e => e.setInnerContent(c.title) })
    .on('meta[data-card]', {
      element: e => { const k = e.getAttribute('data-card'); if (k && values[k]) e.setAttribute('content', values[k]); },
    })
    .transform(res);
}

export default {
  async fetch(req: Request, env: Env, ctx: Ctx): Promise<Response> {
    const url = new URL(req.url);
    const canonical = canonicalRedirect(url, env);
    if (canonical) return canonical;
    const path = url.pathname;
    const json = (body: string, maxAge: number) =>
      new Response(body, { headers: { 'content-type': 'application/json', 'cache-control': `public, max-age=${maxAge}`, 'x-content-type-options': 'nosniff' } });
    if (path === '/index/health.json') return json((await env.INDEX.get(HEALTH)) ?? '{}', 30);
    const m = /^\/index\/([a-z0-9]+)\.json$/.exec(path);
    if (m && NETWORKS.includes(m[1])) {
      const body = (await env.INDEX.get(m[1])) ?? JSON.stringify(normalise(m[1], null));
      ctx.waitUntil(topUpOnVisit(env, m[1]).catch(e => console.error(`top-up ${m[1]}: ${why(e)}`)));
      return json(body, 60);
    }
    const res = await env.ASSETS.fetch(req);
    // Unknown paths fall back to index.html, but a missing module or stylesheet must 404:
    // a script served as text/html breaks the whole import graph.
    if (/\.(?:js|css|json|wgsl)$/.test(path) && (res.headers.get('content-type') ?? '').startsWith('text/html')) {
      return new Response(`not found: ${path}\n`, { status: 404, headers: { 'content-type': 'text/plain; charset=utf-8' } });
    }
    // Hashed files are immutable; index.html keeps revalidating since it names them.
    if (HASHED.test(path) && res.ok) {
      const out = new Response(res.body, res);
      out.headers.set('cache-control', 'public, max-age=31536000, immutable');
      return out;
    }
    if (res.ok && (res.headers.get('content-type') ?? '').startsWith('text/html')) return decorate(res, env, url);
    return res;
  },

  async scheduled(_ev: unknown, env: Env): Promise<void> {
    // written first, so a run cut short is distinguishable from one that never ran
    const run: RunRow = { at: now(), finished: false, by: 'cron', nets: [] };
    await putRow(env, 'run', run);
    for (const id of NETWORKS) {
      await indexNetwork(env, id, 'cron', BUDGET_MS);
      run.nets.push(id);
      await putRow(env, 'run', run);
    }
    run.finished = true;
    await putRow(env, 'run', run);
  },
};
