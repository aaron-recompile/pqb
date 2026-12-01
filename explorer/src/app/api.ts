// A client for the mempool.space / Esplora REST API.
//
// - responses are shape-checked before use (the API is a third party; treat it as untrusted)
// - confirmed data is cached: a confirmed transaction or block never changes
// - 429 and 5xx back off exponentially with jitter; at most 4 requests are in flight

import type { Network } from './networks.ts';

export class ApiError extends Error {
  status: number;
  constructor(msg: string, status: number) { super(msg); this.status = status; }
}

// Shapes ------------------------------------------------------------------------------------

export interface ApiVout { scriptpubkey: string; scriptpubkey_asm?: string; scriptpubkey_type: string; scriptpubkey_address?: string; value: number }
export interface ApiVin { txid: string; vout: number; prevout: ApiVout | null; scriptsig: string; witness?: string[]; is_coinbase: boolean; sequence: number }
export interface ApiStatus { confirmed: boolean; block_height?: number; block_hash?: string; block_time?: number; /** regtest bridge: from its archive of a chain since reset */ archived?: boolean }
export interface ApiTx { txid: string; version: number; locktime: number; vin: ApiVin[]; vout: ApiVout[]; size: number; weight: number; fee: number; status: ApiStatus; sigops?: number }
export interface ApiBlock { id: string; height: number; version: number; timestamp: number; tx_count: number; size: number; weight: number; merkle_root: string; previousblockhash?: string; mediantime?: number; nonce: number; bits: number; difficulty?: number; extras?: { medianFee?: number; totalFees?: number; reward?: number; pool?: { name: string } } }
export interface ApiStats { funded_txo_count: number; funded_txo_sum: number; spent_txo_count: number; spent_txo_sum: number; tx_count: number }
export interface ApiScriptHash { chain_stats: ApiStats; mempool_stats: ApiStats; scripthash?: string; address?: string }
export interface ApiUtxo { txid: string; vout: number; value: number; status: ApiStatus }
export interface ApiOutspend { spent: boolean; txid?: string; vin?: number; status?: ApiStatus }
export interface ApiFees { fastestFee: number; halfHourFee: number; hourFee: number; economyFee: number; minimumFee: number }
export interface ApiPrices { USD?: number; time?: number }

type Check = (v: unknown, path: string) => void;
const fail = (path: string, want: string): never => { throw new ApiError(`unexpected API response: ${path} should be ${want}`, 0); };
const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const str: Check = (v, p) => { if (typeof v !== 'string') fail(p, 'a string'); };
const hex: Check = (v, p) => { if (typeof v !== 'string' || !/^[0-9a-f]*$/i.test(v)) fail(p, 'hex'); };
const num: Check = (v, p) => { if (typeof v !== 'number' || !Number.isFinite(v)) fail(p, 'a number'); };
const bool: Check = (v, p) => { if (typeof v !== 'boolean') fail(p, 'a boolean'); };
const opt = (c: Check): Check => (v, p) => { if (v !== undefined && v !== null) c(v, p); };
const arr = (c: Check): Check => (v, p) => { if (!Array.isArray(v)) fail(p, 'an array'); (v as unknown[]).forEach((x, i) => c(x, `${p}[${i}]`)); };
const obj = (shape: Record<string, Check>): Check => (v, p) => {
  if (!isObj(v)) fail(p, 'an object');
  for (const [k, c] of Object.entries(shape)) c((v as Record<string, unknown>)[k], `${p}.${k}`);
};

const vout = obj({ scriptpubkey: hex, scriptpubkey_type: str, scriptpubkey_address: opt(str), value: num });
const status = obj({ confirmed: bool, block_height: opt(num), block_hash: opt(hex), block_time: opt(num) });
const txShape = obj({
  txid: hex, version: num, locktime: num, size: num, weight: num, fee: num, status,
  vin: arr(obj({ txid: hex, vout: num, prevout: opt(vout), scriptsig: hex, witness: opt(arr(hex)), is_coinbase: bool, sequence: num })),
  vout: arr(vout),
});
const stats = obj({ funded_txo_count: num, funded_txo_sum: num, spent_txo_count: num, spent_txo_sum: num, tx_count: num });
const blockShape = obj({ id: hex, height: num, timestamp: num, tx_count: num, size: num, weight: num, merkle_root: hex, nonce: num, bits: num });

// Transport ---------------------------------------------------------------------------------

const cache = new Map<string, unknown>();
const CACHE_MAX = 2000;
let inflight = 0;
const queue: (() => void)[] = [];
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
/** How long one request may take before it is abandoned for the next endpoint. */
const TIMEOUT_MS = 12_000;
const BYTES_TIMEOUT_MS = 45_000;

async function slot<T>(fn: () => Promise<T>): Promise<T> {
  if (inflight >= 4) await new Promise<void>(r => queue.push(r));
  inflight++;
  try { return await fn(); } finally { inflight--; queue.shift()?.(); }
}

export class Api {
  net: Network;
  /** `net.api` first, then its stand-ins; a base that fails outright moves to the back. */
  private bases: string[];
  /** Retries per base, kept small: a refusing endpoint won't relent within one run. */
  private get tries(): number { return this.bases.length > 1 ? 1 : 2; }
  constructor(net: Network) { this.net = net; this.bases = [net.api, ...(net.fallbacks ?? [])]; }
  /** The base that answered last (fetchRaw keeps it at the front). */
  get base(): string { return this.bases[0]; }

  /** Try each base in turn; only when all of them fail does the call fail. */
  private async fetchRaw(path: string, kind: 'json' | 'text' | 'bytes'): Promise<unknown> {
    let last: unknown;
    for (const base of [...this.bases]) {
      try {
        const v = await this.fetchFrom(base, path, kind);
        // whatever answered becomes the one to ask first
        if (this.bases[0] !== base) this.bases = [base, ...this.bases.filter(b => b !== base)];
        return v;
      } catch (e) {
        last = e;
        // 404/400 mean "this chain does not have it", not "this server is unwell": do not ask
        // the next one, and do not hold it against this base
        if (e instanceof ApiError && (e.status === 404 || e.status === 400)) throw e;
      }
    }
    throw last;
  }

  private async fetchFrom(base: string, path: string, kind: 'json' | 'text' | 'bytes'): Promise<unknown> {
    const url = base + path;
    for (let attempt = 0; ; attempt++) {
      let r: Response;
      try {
        // don't wait out a dead server's own timeout (it can be over a minute); raw blocks get longer
        const signal = AbortSignal.timeout(kind === 'bytes' ? BYTES_TIMEOUT_MS : TIMEOUT_MS);
        r = await slot(() => fetch(url, { headers: kind === 'json' ? { Accept: 'application/json' } : {}, signal }));
      } catch (e) {
        // a dropped connection is as transient as a 503: retry it the same way
        if (attempt < this.tries) { await sleep(500 * 2 ** attempt + Math.random() * 250); continue; }
        throw new ApiError(`network error talking to ${base}: ${e instanceof Error ? e.message : e}`, 0);
      }
      if (r.ok) {
        // the body can still fail mid-download (a timeout on a large raw block): retry that too
        let body: Uint8Array | string;
        try { body = kind === 'bytes' ? new Uint8Array(await r.arrayBuffer()) : await r.text(); } catch (e) {
          if (attempt < this.tries) { await sleep(500 * 2 ** attempt + Math.random() * 250); continue; }
          throw new ApiError(`network error reading from ${base}: ${e instanceof Error ? e.message : e}`, 0);
        }
        if (typeof body !== 'string') return body;
        if (kind === 'text') return body.trim();
        try { return JSON.parse(body); } catch { throw new ApiError(`${path}: response is not JSON`, r.status); }
      }
      // 429 means this server wants us to stop, not to ask again sooner: when there is another
      // endpoint, go there instead of spending the retry budget being told off again.
      const retryable = (r.status === 429 ? this.bases.length === 1 : r.status >= 500);
      if (!retryable || attempt >= this.tries) {
        const body = (await r.text().catch(() => '')).slice(0, 200);
        throw new ApiError(r.status === 404 || r.status === 400 ? `not found (${body || r.status})` : `${r.status} from the API: ${body}`, r.status);
      }
      const ra = Number(r.headers.get('retry-after'));
      await sleep(ra > 0 ? ra * 1000 : 500 * 2 ** attempt + Math.random() * 250);
    }
  }

  private async get<T>(path: string, check: Check | null, opts: { kind?: 'json' | 'text' | 'bytes'; cacheIf?: (v: T) => boolean } = {}): Promise<T> {
    const key = this.net.id + '|' + this.net.api + path;
    if (cache.has(key)) return cache.get(key) as T;
    const v = (await this.fetchRaw(path, opts.kind ?? 'json')) as T;
    if (check) check(v, path);
    if (!opts.cacheIf || opts.cacheIf(v)) {
      if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value!);
      cache.set(key, v);
    }
    return v;
  }

  tipHeight = () => this.fetchRaw('/blocks/tip/height', 'text').then(t => { const n = Number(t); if (!Number.isInteger(n)) fail('tip height', 'an integer'); return n; });
  tipHash = () => this.fetchRaw('/blocks/tip/hash', 'text').then(t => { hex(t, 'tip hash'); return t as string; });
  blockHash = (h: number) => this.get<string>(`/block-height/${h}`, hex, { kind: 'text', cacheIf: () => false });
  block = (hash: string) => this.get<ApiBlock>(`/block/${hash}`, blockShape);
  blockRaw = (hash: string) => this.get<Uint8Array>(`/block/${hash}/raw`, null, { kind: 'bytes', cacheIf: () => false });
  blockTxids = (hash: string) => this.get<string[]>(`/block/${hash}/txids`, arr(hex));
  /** Recent blocks, newest first. mempool.space's /v1/blocks has extras; plain Esplora's /blocks does not. */
  async blocks(from?: number): Promise<ApiBlock[]> {
    const p = from === undefined ? '' : `/${from}`;
    try { return await this.get<ApiBlock[]>(`/v1/blocks${p}`, arr(blockShape), { cacheIf: () => false }); }
    catch (e) { if (e instanceof ApiError && e.status && e.status < 500) return this.get<ApiBlock[]>(`/blocks${p}`, arr(blockShape), { cacheIf: () => false }); throw e; }
  }
  tx = (txid: string) => this.get<ApiTx>(`/tx/${txid}`, txShape, { cacheIf: t => t.status.confirmed });
  txHex = (txid: string) => this.get<string>(`/tx/${txid}/hex`, hex, { kind: 'text' });
  outspends = (txid: string) => this.get<ApiOutspend[]>(`/tx/${txid}/outspends`, arr(obj({ spent: bool, txid: opt(hex), vin: opt(num) })), { cacheIf: () => false });
  scripthash = (h: string) => this.get<ApiScriptHash>(`/scripthash/${h}`, obj({ chain_stats: stats, mempool_stats: stats }), { cacheIf: () => false });
  scripthashTxs = (h: string, lastSeen?: string) => this.get<ApiTx[]>(`/scripthash/${h}/txs${lastSeen ? '/chain/' + lastSeen : ''}`, arr(txShape), { cacheIf: () => false });
  scripthashUtxo = (h: string) => this.get<ApiUtxo[]>(`/scripthash/${h}/utxo`, arr(obj({ txid: hex, vout: num, value: num, status })), { cacheIf: () => false });
  address = (a: string) => this.get<ApiScriptHash>(`/address/${encodeURIComponent(a)}`, obj({ chain_stats: stats, mempool_stats: stats }), { cacheIf: () => false });
  addressTxs = (a: string) => this.get<ApiTx[]>(`/address/${encodeURIComponent(a)}/txs`, arr(txShape), { cacheIf: () => false });
  fees = () => this.get<ApiFees>('/v1/fees/recommended', obj({ fastestFee: num, halfHourFee: num, hourFee: num, economyFee: num }), { cacheIf: () => false });
  prices = () => this.get<ApiPrices>('/v1/prices', obj({ USD: opt(num) }), { cacheIf: () => false });
}
