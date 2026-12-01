// Lock page: the explorer's "address" page. A post-quantum lock has no address (it is a bare
// scriptPubKey too big for P2SH), so it is identified by sha256(scriptPubKey), which is also the
// key mempool.space's /scripthash endpoints use. Like any address page it is the balance and the
// transaction list; the script, the secrets and the spends are shown on the transactions.

import { fromHex, isHex, toHex } from '../../lib/bytes.ts';
import { sha256 } from '../../lib/hash.ts';
import { classifyLock } from '../../pq/classify.ts';
import type { LockInfo, Verdict } from '../../pq/classify.ts';
import { DATA } from '../../pq/templates.ts';
import type { PageCtx } from '../main.ts';
import { html } from '../html.ts';
import { route, use } from '../state.ts';
import type { ApiTx } from '../api.ts';
import { addrTxList, badge, btc, copyable, familyBadge, lockAddr, stat, verdicts } from '../components.ts';
import type { AddrTx } from '../components.ts';
import { decodeLockAddress } from '../../pq/lockaddr.ts';
import { term } from '../glossary.ts';
import { SCHEME } from '../../pq/brand.ts';
import { fmtInt, plural } from '../format.ts';

interface Funding { txid: string; vout: number; value: number; height?: number; time?: number; spentBy?: string }
interface Spend { txid: string; vin: number; scriptSig: string; height?: number; time?: number; prev: string; value: number }

function usageVerdicts(lock: LockInfo, fundings: Funding[], spends: Spend[], network: string): Verdict[] {
  const v: Verdict[] = [];
  const witnesses = new Set(spends.map(s => s.scriptSig));
  const unspent = fundings.filter(f => !spends.some(s => s.prev === `${f.txid}:${f.vout}`));
  const exp = lock.template?.config.exposure;
  const cs = lock.template?.config.cosig;
  // the hybrid signature's ECDSA half outlives any number of hash-based witnesses, but only
  // against an attacker without a quantum computer: the first spend publishes its public key
  const cosigNote = cs ? ` The ECDSA co-signature is untouched by this: an attacker without a quantum computer still needs the owner’s private key (about 2^${cs.classical_bits}). An attacker with one can derive that key from the public key the first spending transaction published, and then only the hash-based half stands.` : '';
  if (witnesses.size >= 2) {
    v.push({ level: 'critical', code: 'O1', title: `${witnesses.size} different witnesses published under this locking script`,
      detail: `A one-time signature is one-time: each witness reveals another set of HORS secrets, and the forger’s reachable set grows by roughly C(2t, t) per round.${exp?.second_broadcast_grover ? ` For ${SCHEME.name}, a second witness drops the hash-based half to ${exp.second_broadcast_grover.toFixed(2)} Grover bits (from ${lock.template!.config.security?.grover_bits.toFixed(2)}).` : ''} No configuration in this family survives it.${cosigNote}` });
  }
  if (fundings.length > 1) {
    v.push({ level: spends.length && unspent.length ? 'critical' : 'warn', code: 'REUSE', title: `Locking script reused: ${fundings.length} outputs pay this same script`,
      detail: spends.length && unspent.length
        ? `${unspent.length} output(s) are still unspent after a spending transaction already published this locking script’s witness. Spending them means a different transaction, so a different transaction digest, so a second set of revealed secrets. Treat those UTXOs as protected at the post-exposure level at best.${cosigNote}`
        : `Only one of these outputs can be spent at full strength: every spending transaction after the first publishes a second witness under the same one-time key. The wallet refuses to fund a locking script twice for this reason.${cosigNote}` });
  } else if (fundings.length === 1 && spends.length === 1) {
    v.push({ level: 'ok', code: 'O1', title: 'Funded once, spent once', detail: 'Exactly the intended life of a one-time locking script: one output, one witness.' });
  } else if (fundings.length === 1 && !spends.length) {
    v.push({ level: 'ok', code: 'O1', title: 'Funded once, not yet spent', detail: 'Nothing about this locking script’s secrets has been published yet.' });
  }
  if (lock.template && !lock.template.template.real_puzzles && network !== 'regtest' && fundings.length) {
    v.push({ level: 'critical', code: 'ELIDED', title: `Elided puzzles funded on ${network}`,
      detail: 'The anti-replay puzzle stages are stubbed, so anyone who sees a spending transaction can replay its revealed secrets to their own address. The wallet will not fund this anywhere but regtest.' });
  }
  return v;
}

export async function lockPage(ctx: PageCtx): Promise<void> {
  const { net, api } = use(ctx.net);
  // accept a lock address (pqb1…) or, for links from before lock addresses, the bare script hash
  let id = ctx.arg.toLowerCase();
  if (!isHex(id, 32)) {
    let d: ReturnType<typeof decodeLockAddress> = null;
    try { d = decodeLockAddress(ctx.arg); } catch (e) { ctx.render(html`<div class="page-head"><h1>Not a valid locking script address</h1></div><section class="card"><p>${e instanceof Error ? e.message : String(e)}.</p></section>`); return; }
    if (!d) { ctx.render(html`<h1>Not a locking script address</h1>`); return; }
    if (!d.network.includes(net.id)) {
      ctx.render(html`<div class="page-head"><h1>That is a ${d.network.join(' / ')} locking script address</h1></div><section class="card"><p>You are looking at ${net.name}. Switch networks to open it: <a href="${route(d.network[0], 'address/' + ctx.arg)}">open on ${d.network[0]}</a>.</p></section>`);
      return;
    }
    id = d.scriptHash;
  }
  const [stats, first] = await Promise.all([api.scripthash(id), api.scripthashTxs(id)]);
  // page through the rest of the history (locks are meant to have two transactions)
  const txs: ApiTx[] = [...first];
  let page = first;
  while (page.length >= 25 && txs.length < 500) {
    const last = page[page.length - 1];
    if (!last.status.confirmed) break;
    page = await api.scripthashTxs(id, last.txid);
    txs.push(...page);
  }
  let script: Uint8Array | null = null;
  const fundings: Funding[] = [], spends: Spend[] = [];
  for (const t of txs) {
    t.vout.forEach((o, i) => {
      const s = fromHex(o.scriptpubkey);
      if (s.length > 100 && toHex(sha256(s)) === id) {
        script = s;
        fundings.push({ txid: t.txid, vout: i, value: o.value, height: t.status.block_height, time: t.status.block_time });
      }
    });
    t.vin.forEach((v, i) => {
      if (v.prevout && v.prevout.scriptpubkey.length > 200 && toHex(sha256(fromHex(v.prevout.scriptpubkey))) === id) {
        script = script ?? fromHex(v.prevout.scriptpubkey);
        spends.push({ txid: t.txid, vin: i, scriptSig: v.scriptsig, height: t.status.block_height, time: t.status.block_time, prev: `${v.txid}:${v.vout}`, value: v.prevout.value });
      }
    });
  }
  for (const f of fundings) f.spentBy = spends.find(s => s.prev === `${f.txid}:${f.vout}`)?.txid;

  if (!script) {
    const frozen = DATA.templates.find(t => t.frozen_sha256 === id);
    ctx.render(html`<div class="page-head"><h1>Address</h1><div class="idline">${copyable(id)}</div></div>
      <section class="card"><p>No transaction on ${net.name} pays a script with this sha256.</p>
      ${frozen ? html`<p>This is the sha256 of the published <strong>${SCHEME.name}</strong> test vector, built from a public seed. It should never appear on chain; anyone could spend it.</p>` : ''}
      <p class="muted">A locking script address is built from the sha256 of the locking script, the key mempool.space’s <code>/scripthash</code> API and Electrum servers index. Nothing on ${net.name} has paid to it yet.</p></section>`);
    return;
  }
  const s: Uint8Array = script;
  const lock = classifyLock(s);
  // show the canonical address in the URL bar (hex links from before lock addresses redirect here)
  if (lock) {
    const canonical = route(net.id, 'address/' + lockAddr(net.id, id, lock.family));
    if (location.pathname !== canonical && !ctx.stale()) history.replaceState(null, '', canonical);
  }
  const cs = stats.chain_stats, ms = stats.mempool_stats;
  const balance = cs.funded_txo_sum - cs.spent_txo_sum + ms.funded_txo_sum - ms.spent_txo_sum;
  const received = cs.funded_txo_sum + ms.funded_txo_sum;
  const sent = cs.spent_txo_sum + ms.spent_txo_sum;
  const usage = lock ? usageVerdicts(lock, fundings, spends, net.id) : [];
  const locked = balance > 0;

  // one row per transaction, newest first, with what it did to this lock
  const rows: AddrTx[] = txs.map(t => {
    const got = fundings.filter(f => f.txid === t.txid);
    const gone = spends.filter(x => x.txid === t.txid);
    return {
      txid: t.txid, confirmed: t.status.confirmed, height: t.status.block_height, time: t.status.block_time,
      received: got.reduce((a, f) => a + f.value, 0), sent: gone.reduce((a, x) => a + x.value, 0),
      fee: t.fee, vsize: Math.ceil(t.weight / 4),
      tag: html`${gone.length ? badge('spent the locking script', 'b-pq') : ''}${got.length ? badge('funded the locking script', 'b-fund') : ''}`,
    };
  });
  const open = fundings.filter(f => !f.spentBy);
  ctx.render(html`
  <div class="page-head">
    <div class="crumbs"><a href="${route(net.id)}">${net.name}</a> › Address</div>
    <h1>${term('Address', 'lock address')}</h1>
    <div class="idline">${copyable(lock ? lockAddr(net.id, id, lock.family) : id)}</div>
    <div class="badges">${lock ? familyBadge(lock) : badge('unrecognised script', 'b-muted')}
      ${badge(locked ? 'unspent' : spends.length ? 'spent' : 'empty', locked ? 'b-fund' : 'b-muted')}</div>
  </div>
  <section class="card addr-sum">
    <div class="stats stats-compact">
      ${stat('Balance', btc(balance), locked ? plural(open.length, 'unspent output') : spends.length ? 'spent' : 'never funded')}
      ${stat('Received', btc(received), plural(cs.funded_txo_count + ms.funded_txo_count, 'output'))}
      ${stat('Sent', btc(sent), plural(cs.spent_txo_count + ms.spent_txo_count, 'spent output'))}
      ${stat('Transactions', fmtInt(txs.length), lock ? 'a locking script is meant to have two' : '')}
    </div>
  </section>
  ${usage.some(v => v.level === 'critical') ? html`<section class="card callout-card">${verdicts(usage.filter(v => v.level === 'critical'))}</section>` : ''}
  <section class="card">
    <h2>Transactions <span class="count">${fmtInt(rows.length)}</span></h2>
    ${addrTxList(net.id, rows)}
  </section>
  `);
}
