// A mempool.space-compatible (Esplora subset) API over a bitcoind, for regtest and other
// private chains where no mempool instance runs. Serves exactly the endpoints PQB Explorer uses.
// Indexes the whole chain in memory (fine for regtest; use a real mempool/electrs for mainnet).
//
//   BITCOIND_RPC_URL=http://127.0.0.1:18443 BITCOIND_RPC_USER=… BITCOIND_RPC_PASSWORD=… npm run bridge
//   BITCOIND_COOKIE=~/.bitcoin/regtest/.cookie npm run bridge
//   BITCOIND_DOCKER=pqnode BITCOIND_RPC_USER=… BITCOIND_RPC_PASSWORD=… npm run bridge   # docker exec bitcoin-cli
//
// Credentials only ever come from the environment (or the node's cookie file). Listens on
// 127.0.0.1:8999 (BRIDGE_PORT to change) and answers CORS only for loopback origins.

import { createServer } from 'node:http';
import { execFile } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { createHash } from 'node:crypto';
import type { Api } from '../app/api.ts';
import { emptyIndex, extend } from '../pqindex/sync.ts';
import { KNOWN_TXS } from '../pq/known.ts';

const env = process.env;
const PORT = Number(env.BRIDGE_PORT) || 8999;
const CHAIN = env.BITCOIND_CHAIN || 'regtest';
const DOCKER = env.BITCOIND_DOCKER || '';
const RPC_URL = env.BITCOIND_RPC_URL || 'http://127.0.0.1:18443';

function creds(): { user: string; pass: string } {
  if (env.BITCOIND_RPC_USER && env.BITCOIND_RPC_PASSWORD) return { user: env.BITCOIND_RPC_USER, pass: env.BITCOIND_RPC_PASSWORD };
  const cookie = (env.BITCOIND_COOKIE || `${homedir()}/.bitcoin/${CHAIN}/.cookie`).replace(/^~/, homedir());
  try {
    const [user, pass] = readFileSync(cookie, 'utf8').trim().split(':');
    return { user, pass };
  } catch {
    console.error('No RPC credentials: set BITCOIND_RPC_USER and BITCOIND_RPC_PASSWORD, or BITCOIND_COOKIE.');
    process.exit(2);
  }
}
const C = creds();

if (!/^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?\/?$/.test(RPC_URL) && !DOCKER) {
  console.error('warning: BITCOIND_RPC_URL is not loopback; RPC credentials travel in the clear unless it is https.');
}

let rpcId = 0;
async function rpc<T = any>(method: string, ...params: unknown[]): Promise<T> {
  if (DOCKER) {
    // bitcoin-cli reads the password from stdin (-stdinrpcpass), so it never appears in argv.
    const args = ['exec', '-i', DOCKER, 'bitcoin-cli', `-${CHAIN}`, `-rpcuser=${C.user}`, '-stdinrpcpass', method, ...params.map(p => (typeof p === 'string' ? p : JSON.stringify(p)))];
    return new Promise((resolve, reject) => {
      const child = execFile('docker', args, { maxBuffer: 256 * 1024 * 1024 }, (err, out, errOut) => {
        if (err) return reject(new Error((errOut || err.message).trim()));
        const t = out.trim();
        try { resolve(JSON.parse(t)); } catch { resolve(t as T); }
      });
      child.stdin!.end(C.pass + '\n');
    });
  }
  const r = await fetch(RPC_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Basic ' + Buffer.from(`${C.user}:${C.pass}`).toString('base64') },
    body: JSON.stringify({ jsonrpc: '1.0', id: ++rpcId, method, params }),
  });
  const j = await r.json().catch(() => null) as { result: T; error: { message: string } | null } | null;
  if (!j) throw new Error(`RPC ${method}: HTTP ${r.status}`);
  if (j.error) throw new Error(`RPC ${method}: ${j.error.message}`);
  return j.result;
}

// index -------------------------------------------------------------------------------------

const sats = (btc: number) => Math.round(btc * 1e8);
const TYPE: Record<string, string> = {
  pubkeyhash: 'p2pkh', scripthash: 'p2sh', witness_v0_keyhash: 'v0_p2wpkh', witness_v0_scripthash: 'v0_p2wsh',
  witness_v1_taproot: 'v1_p2tr', nulldata: 'op_return', pubkey: 'p2pk', multisig: 'multisig', anchor: 'anchor',
};
const scripthash = (hex: string) => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');

interface Block { hash: string; height: number; time: number; mediantime: number; nTx: number; size: number; weight: number; merkleroot: string; version: number; nonce: number; bits: string; previousblockhash?: string; difficulty: number; txids: string[] }
const blocks: Block[] = [];
const blockByHash = new Map<string, Block>();
const txs = new Map<string, any>();                    // esplora-shaped, confirmed
const hexes = new Map<string, string>();
const bySh = new Map<string, string[]>();              // scripthash -> txids (chain order)
const spentBy = new Map<string, { txid: string; vin: number }>();
let indexing: Promise<void> | null = null;

function vout(o: any) {
  const spk = o.scriptPubKey;
  return { scriptpubkey: spk.hex, scriptpubkey_asm: spk.asm, scriptpubkey_type: TYPE[spk.type] ?? 'unknown', ...(spk.address ? { scriptpubkey_address: spk.address } : {}), value: sats(o.value) };
}

function esploraTx(t: any, status: any): any {
  const vin = t.vin.map((i: any) => i.coinbase
    ? { txid: '0'.repeat(64), vout: 0xffffffff, prevout: null, scriptsig: i.coinbase, scriptsig_asm: '', witness: i.txinwitness, is_coinbase: true, sequence: i.sequence }
    : { txid: i.txid, vout: i.vout, prevout: i.prevout ? vout({ value: i.prevout.value, scriptPubKey: i.prevout.scriptPubKey }) : null, scriptsig: i.scriptSig.hex, scriptsig_asm: i.scriptSig.asm, ...(i.txinwitness ? { witness: i.txinwitness } : {}), is_coinbase: false, sequence: i.sequence });
  const inSum = vin.reduce((a: number, v: any) => a + (v.prevout?.value ?? 0), 0);
  const outs = t.vout.map(vout);
  const outSum = outs.reduce((a: number, v: any) => a + v.value, 0);
  return { txid: t.txid, version: t.version, locktime: t.locktime, vin, vout: outs, size: t.size, weight: t.weight, fee: vin[0]?.is_coinbase ? 0 : inSum - outSum, status };
}

function addToIndex(e: any): void {
  const put = (sh: string) => { const l = bySh.get(sh) ?? []; if (l[l.length - 1] !== e.txid) l.push(e.txid); bySh.set(sh, l); };
  e.vin.forEach((v: any, i: number) => {
    if (v.is_coinbase) return;
    spentBy.set(`${v.txid}:${v.vout}`, { txid: e.txid, vin: i });
    if (v.prevout) put(scripthash(v.prevout.scriptpubkey));
  });
  for (const o of e.vout) put(scripthash(o.scriptpubkey));
}

async function sync(): Promise<void> {
  const tip: number = await rpc('getblockcount');
  if (blocks.length && blocks[blocks.length - 1].height === tip) {
    const best: string = await rpc('getbestblockhash');
    if (best === blocks[blocks.length - 1].hash) return;
  }
  // (re)build from scratch on any reorg; regtest chains are small
  const best: string = await rpc('getblockhash', tip);
  if (blocks.length && blocks[blocks.length - 1].hash !== (await rpc('getblockhash', blocks[blocks.length - 1].height).catch(() => ''))) {
    blocks.length = 0; blockByHash.clear(); txs.clear(); hexes.clear(); bySh.clear(); spentBy.clear();
  }
  for (let h = blocks.length; h <= tip; h++) {
    const hash: string = h === tip ? best : await rpc('getblockhash', h);
    const b: any = await rpc('getblock', hash, 3);
    const blk: Block = { hash, height: b.height, time: b.time, mediantime: b.mediantime, nTx: b.nTx, size: b.size, weight: b.weight, merkleroot: b.merkleroot, version: b.version, nonce: b.nonce, bits: b.bits, previousblockhash: b.previousblockhash, difficulty: b.difficulty, txids: b.tx.map((t: any) => t.txid) };
    blocks.push(blk); blockByHash.set(hash, blk);
    for (const t of b.tx) {
      const e = esploraTx(t, { confirmed: true, block_height: b.height, block_hash: hash, block_time: b.time });
      txs.set(t.txid, e); hexes.set(t.txid, t.hex);
      addToIndex(e);
    }
  }
}
const ensure = () => (indexing ??= sync().finally(() => { indexing = null; }));

// the post-quantum index for this chain, built by the same extend() the Worker's cron runs,
// straight from bitcoind (no HTTP round trip); rebuilt from scratch after a reorg
let pqIndex = emptyIndex('regtest');
const self = {
  tipHeight: async () => blocks[blocks.length - 1].height,
  blockHash: async (h: number) => blocks[h].hash,
  blockRaw: async (hash: string) => Uint8Array.from(Buffer.from(await rpc<string>('getblock', hash, 0), 'hex')),
  tx: async (id: string) => txs.get(id),
} as unknown as Api;
async function pqIndexNow() {
  const top = () => pqIndex.scanned[pqIndex.scanned.length - 1]?.to ?? -1;
  if (top() >= 0 && blocks[top()]?.hash !== pqHash) pqIndex = emptyIndex('regtest');
  await extend(self, pqIndex, { confirmations: 1, paceMs: 0 });
  pqHash = blocks[top()]?.hash ?? '';
  return pqIndex;
}
let pqHash = '';

function esploraBlock(b: Block) {
  return { id: b.hash, height: b.height, version: b.version, timestamp: b.time, mediantime: b.mediantime, tx_count: b.nTx, size: b.size, weight: b.weight, merkle_root: b.merkleroot, previousblockhash: b.previousblockhash, nonce: b.nonce, bits: parseInt(b.bits, 16), difficulty: b.difficulty };
}

async function mempoolTx(txid: string): Promise<any | null> {
  try {
    const t: any = await rpc('getrawtransaction', txid, 2);
    return { json: esploraTx(t, { confirmed: false }), hex: t.hex };
  } catch { return archivedTx(txid); }
}

// ── archive ────────────────────────────────────────────────────────────────────────────────────
// Regtest chains get thrown away and recreated. The spends this explorer features are kept as
// raw transactions (test/fixtures/regtest-<txid>.hex); when the node doesn't know a txid, the
// bridge serves the archived copy, decoded by this bitcoind, with its prevouts filled from the
// archive and the block height and time it was recorded at (src/pq/known.ts). It is marked
// archived: true, and no block of the current chain claims it.
const FIXTURES = new URL('../../test/fixtures/', import.meta.url);
const archived = new Map<string, any>();
async function archivedTx(txid: string): Promise<any | null> {
  if (!HEX64.test(txid)) return null;
  if (archived.has(txid)) return archived.get(txid);
  let hex: string;
  try { hex = readFileSync(new URL(`regtest-${txid}.hex`, FIXTURES), 'utf8').trim(); } catch { archived.set(txid, null); return null; }
  const t: any = await rpc('decoderawtransaction', hex);
  const k = KNOWN_TXS.find(x => x.txid === txid);
  const status = k ? { confirmed: true, block_height: k.height, block_time: k.time, archived: true } : { confirmed: false, archived: true };
  // prevouts, from the archived funding transactions
  for (const i of t.vin) {
    if (i.coinbase) continue;
    const prev = await archivedTx(i.txid);
    const o = prev?.raw?.vout?.[i.vout];
    if (o) i.prevout = { value: o.value, scriptPubKey: o.scriptPubKey };
  }
  const e = { json: esploraTx({ ...t, hex }, status), hex, raw: t };
  archived.set(txid, e);
  return e;
}
/** For an archived transaction's outputs: which archived transaction spends each. */
function archivedSpender(txid: string, n: number): { txid: string; vin: number; status: any } | null {
  for (const [id, e] of archived) {
    if (!e) continue;
    const vin = e.json.vin.findIndex((v: any) => v.txid === txid && v.vout === n);
    if (vin >= 0) return { txid: id, vin, status: e.json.status };
  }
  return null;
}

function stats(list: string[], sh: string) {
  const s = { funded_txo_count: 0, funded_txo_sum: 0, spent_txo_count: 0, spent_txo_sum: 0, tx_count: list.length };
  for (const id of list) {
    const t = txs.get(id);
    for (const o of t.vout) if (scripthash(o.scriptpubkey) === sh) { s.funded_txo_count++; s.funded_txo_sum += o.value; }
    for (const v of t.vin) if (v.prevout && scripthash(v.prevout.scriptpubkey) === sh) { s.spent_txo_count++; s.spent_txo_sum += v.prevout.value; }
  }
  return s;
}
const empty = { funded_txo_count: 0, funded_txo_sum: 0, spent_txo_count: 0, spent_txo_sum: 0, tx_count: 0 };

function utxos(sh: string) {
  const out: any[] = [];
  for (const id of bySh.get(sh) ?? []) {
    const t = txs.get(id);
    t.vout.forEach((o: any, n: number) => { if (scripthash(o.scriptpubkey) === sh && !spentBy.has(`${id}:${n}`)) out.push({ txid: id, vout: n, value: o.value, status: t.status }); });
  }
  return out;
}

function history(sh: string, last?: string) {
  const l = [...(bySh.get(sh) ?? [])].reverse();          // newest first, like Esplora
  const start = last ? l.indexOf(last) + 1 : 0;
  return l.slice(start, start + 25).map(id => txs.get(id));
}

// http --------------------------------------------------------------------------------------

type Reply = { status: number; body: unknown; type?: string };
const ok = (body: unknown, type?: string): Reply => ({ status: 200, body, type });
const nf = (m = 'not found'): Reply => ({ status: 404, body: m, type: 'text/plain' });
const HEX64 = /^[0-9a-f]{64}$/;

async function handle(path: string): Promise<Reply> {
  await ensure();
  const p = path.replace(/^\/api/, '').split('/').filter(Boolean);
  const tip = blocks[blocks.length - 1];
  const [a, b, c, d] = p;
  if (a === 'pq-index' && !b) return ok(await pqIndexNow());
  if (a === 'blocks' && b === 'tip' && c === 'height') return ok(String(tip.height), 'text/plain');
  if (a === 'blocks' && b === 'tip' && c === 'hash') return ok(tip.hash, 'text/plain');
  if (a === 'blocks') {
    const from = b !== undefined ? Math.min(Number(b), tip.height) : tip.height;
    if (!Number.isInteger(from)) return nf();
    return ok(blocks.slice(Math.max(0, from - 9), from + 1).reverse().map(esploraBlock));
  }
  if (a === 'block-height' && /^\d+$/.test(b ?? '')) { const bl = blocks[Number(b)]; return bl ? ok(bl.hash, 'text/plain') : nf('Block not found'); }
  if (a === 'block' && HEX64.test(b ?? '')) {
    const bl = blockByHash.get(b);
    if (!bl) return nf('Block not found');
    if (!c) return ok(esploraBlock(bl));
    if (c === 'txids') return ok(bl.txids);
    if (c === 'raw') return ok(Buffer.from(await rpc<string>('getblock', b, 0), 'hex'), 'application/octet-stream');
    if (c === 'status') return ok({ in_best_chain: true, height: bl.height });
    return nf();
  }
  if (a === 'tx' && HEX64.test(b ?? '')) {
    let t = txs.get(b), hx = hexes.get(b);
    if (!t) { const m = await mempoolTx(b); if (!m) return nf('Transaction not found'); t = m.json; hx = m.hex; }
    if (!c) return ok(t);
    if (c === 'hex') return ok(hx, 'text/plain');
    if (c === 'status') return ok(t.status);
    if (c === 'outspends') {
      // load the other archived transactions too, so an archived funding knows its archived spend
      if (t.status?.archived) for (const k of KNOWN_TXS) if (k.network === 'regtest') await archivedTx(k.txid);
      return ok(t.vout.map((_: unknown, n: number) => {
        const s = spentBy.get(`${b}:${n}`);
        if (s) return { spent: true, txid: s.txid, vin: s.vin, status: txs.get(s.txid)?.status };
        const a = t.status?.archived ? archivedSpender(b, n) : null;
        return a ? { spent: true, ...a } : { spent: false };
      }));
    }
    return nf();
  }
  let sh = '';
  if (a === 'scripthash' && HEX64.test(b ?? '')) sh = b;
  if (a === 'address' && b && /^[a-zA-Z0-9]{20,90}$/.test(b)) {
    const v: any = await rpc('validateaddress', b).catch(() => null);
    if (!v?.isvalid) return { status: 400, body: 'Invalid Bitcoin address', type: 'text/plain' };
    sh = scripthash(v.scriptPubKey);
  }
  if (sh) {
    const rest = p.slice(2);
    if (!rest.length) return ok({ [a === 'address' ? 'address' : 'scripthash']: b, chain_stats: bySh.has(sh) ? stats(bySh.get(sh)!, sh) : empty, mempool_stats: empty });
    if (rest[0] === 'txs') return ok(history(sh, rest[1] === 'chain' ? rest[2] : undefined));
    if (rest[0] === 'utxo') return ok(utxos(sh));
    return nf();
  }
  if (a === 'v1' && b === 'fees' && c === 'recommended') return ok({ fastestFee: 1, halfHourFee: 1, hourFee: 1, economyFee: 1, minimumFee: 1 });
  void d;
  return nf();
}

createServer(async (req, res) => {
  const origin = req.headers.origin ?? '';
  const cors: Record<string, string> = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(:\d+)?$/.test(origin) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {};
  if (req.method !== 'GET') { res.writeHead(405, cors).end(); return; }
  try {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const r = await handle(url.pathname);
    const body = Buffer.isBuffer(r.body) ? r.body : typeof r.body === 'string' ? r.body : JSON.stringify(r.body);
    res.writeHead(r.status, { ...cors, 'Content-Type': r.type ?? 'application/json', 'X-Content-Type-Options': 'nosniff' }).end(body);
  } catch (e) {
    res.writeHead(502, { ...cors, 'Content-Type': 'text/plain' }).end(`bitcoind: ${e instanceof Error ? e.message : e}`);
  }
}).listen(PORT, '127.0.0.1', async () => {
  console.log(`PQB Explorer bridge: ${DOCKER ? `docker exec ${DOCKER} bitcoin-cli -${CHAIN}` : RPC_URL} -> http://127.0.0.1:${PORT}/api`);
  try { await ensure(); console.log(`indexed ${blocks.length} blocks, ${txs.size} transactions`); } catch (e) { console.error('initial index failed:', e instanceof Error ? e.message : e); }
});
