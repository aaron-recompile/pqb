// Transaction page: the usual explorer view (status, fee, size, inputs → outputs), plus a full
// analysis of every post-quantum input and a card for every post-quantum output.

import { fromHex, isHex } from '../../lib/bytes.ts';
import { parseTx, describeLocktime, signalsRbf } from '../../btc/tx.ts';
import { standardness } from '../../btc/policy.ts';
import type { Tx } from '../../btc/tx.ts';
import { classifyLock, isStandardType } from '../../pq/classify.ts';
import type { LockInfo } from '../../pq/classify.ts';
import { analyzeSpend } from '../../pq/analyze.ts';
import type { SpendAnalysis } from '../../pq/analyze.ts';
import type { Found } from '../../pq/scan.ts';
import type { PageCtx } from '../main.ts';
import { html } from '../html.ts';
import type { Html } from '../html.ts';
import { route, use } from '../state.ts';
import type { ApiOutspend, ApiVout } from '../api.ts';
import { badge, blockLink, btc, copyable, familyBadge, fit, idChip, kv, lockAddr, lockBadgeText, lockHref, lockLink, stat, txRef } from '../components.ts';
import { fmtBtc, fmtInt, fmtTime, plural, timeAgo } from '../format.ts';
import { usdSpan } from '../pricing.ts';
import { lockView } from '../lockview.ts';
import type { SpentBy } from '../lockview.ts';
import { txFlow } from '../txflow.ts';
import { policyPanel } from '../policyview.ts';
import { secretsPanel } from '../secrets.ts';
import { resetTraces, spendView, traceClick, traceInput, traceKeys } from '../spendview.ts';

let keysBound = false;

function addrCell(net: string, o: ApiVout | null, lock: LockInfo | null): Html {
  if (!o) return html`<span class="muted">coinbase</span>`;
  if (lock) return html`${familyBadge(lock)} ${lockLink(net, lock.id, lock.family)}`;
  if (o.scriptpubkey_address) return html`<a class="tlink" href="${route(net, 'address/' + o.scriptpubkey_address)}">${fit(o.scriptpubkey_address)}</a>`;
  if (o.scriptpubkey_type === 'op_return') return html`<span class="muted">OP_RETURN</span>`;
  return html`<span class="muted">${o.scriptpubkey_type} script (${fmtInt(o.scriptpubkey.length / 2)} B)</span>`;
}

/** One output's outspend, as the lock view wants it. */
function spentBy(o: ApiOutspend | undefined): SpentBy | undefined {
  if (!o?.spent || !o.txid) return undefined;
  return { txid: o.txid, height: o.status?.block_height, time: o.status?.block_time };
}

export async function txPage(ctx: PageCtx): Promise<void> {
  const txid = ctx.arg.toLowerCase();
  if (!isHex(txid, 32)) { ctx.render(html`<h1>Not a transaction id</h1>`); return; }
  const { net, api } = use(ctx.net);
  // fetched together: none depends on another
  const [j, hex, outs] = await Promise.all([
    api.tx(txid), api.txHex(txid), api.outspends(txid).catch(() => [] as ApiOutspend[]),
  ]);
  const tx: Tx = parseTx(hex);
  if (tx.txid !== txid) throw new Error('the API returned a transaction with a different txid');

  const inLocks = j.vin.map(v => (v.prevout ? classifyLock(fromHex(v.prevout.scriptpubkey)) : null));
  const outLocks = j.vout.map(v => classifyLock(fromHex(v.scriptpubkey)));
  const analyses = new Map<number, SpendAnalysis>();
  inLocks.forEach((l, i) => {
    if (!l || !j.vin[i].prevout) return;
    const a = analyzeSpend(tx, i, fromHex(j.vin[i].prevout!.scriptpubkey), l, j.vin.map(v => (v.prevout ? fromHex(v.prevout.scriptpubkey) : null)));
    if (a) analyses.set(i, a);
  });
  // For each spent post-quantum output, the spend that published its secrets.
  const outSpends = new Map<number, { txid: string; a: SpendAnalysis }>();
  await Promise.all(outLocks.map(async (l, i) => {
    const o = outs[i];
    if (!l || !o?.spent || !o.txid || o.vin === undefined) return;
    try {
      const [sj, shex] = await Promise.all([api.tx(o.txid), api.txHex(o.txid)]);
      const a = analyzeSpend(parseTx(shex), o.vin, fromHex(j.vout[i].scriptpubkey), l, sj.vin.map(v => (v.prevout ? fromHex(v.prevout.scriptpubkey) : null)));
      if (a) outSpends.set(i, { txid: o.txid, a });
    } catch { /* the map then shows the output as never spent */ }
  }));
  const found: Found[] = [];
  const h = j.status.block_height ?? 0, t = j.status.block_time ?? 0;
  inLocks.forEach((l, i) => { if (l) found.push({ txid, role: 'spend', vin: i, lockId: l.id, label: l.label, value: j.vin[i].prevout?.value, height: h, time: t }); });
  outLocks.forEach((l, i) => { if (l) found.push({ txid, role: 'funding', vout: i, lockId: l.id, label: l.label, value: j.vout[i].value, height: h, time: t }); });

  const pq = found.length > 0;
  // Relay policy rules for the whole transaction: a funding tx breaks them too (bare script output).
  const std = standardness(tx, isStandardType);
  const inSum = j.vin.reduce((a, v) => a + (v.prevout?.value ?? 0), 0), outSum = j.vout.reduce((a, v) => a + v.value, 0);
  const vsize = Math.ceil(j.weight / 4);
  resetTraces();

  const feeRate = j.fee / Math.max(1, vsize);
  const pastTimeLock = analyses.size > 0 && tx.locktime > 500_000_000 && tx.locktime < 1_500_000_000;
  const srcTxids = [...new Set(j.vin.filter(v => !v.is_coinbase).map(v => v.txid))];
  const oneSource = srcTxids.length === 1;
  const inSource = j.vin[0]?.is_coinbase
    ? html`newly mined bitcoin: a coinbase has no earlier transaction`
    : oneSource
      ? html`spent from transaction ${txRef(net.id, srcTxids[0])}`
      : html`spent from ${fmtInt(srcTxids.length)} earlier transactions`;
  const thisTx = txRef(net.id, txid);
  ctx.render(html`
  <div class="page-head">
    <div class="crumbs"><a href="${route(net.id)}">${net.name}</a> › Transaction</div>
    <h1>Transaction ${idChip(txid)}</h1>
    <div class="badges">
      ${j.status.archived ? badge(`archived · was block ${fmtInt(h)}`, 'b-info') : j.status.confirmed ? badge(`✔ confirmed · block ${fmtInt(h)}`, 'b-ok') : badge('unconfirmed', 'b-warn')}
      ${[...analyses.values()].map(a => badge('post-quantum spending transaction · ' + lockBadgeText(a.lock), 'b-pq'))}
      ${outLocks.filter(Boolean).map(l => badge('funds a ' + l!.label + ' locking script', 'b-fund'))}
      ${!pq ? badge('ordinary transaction', 'b-muted') : ''}
    </div>
  </div>
  <section class="card tx-summary">
    <div class="stats stats-compact">
      ${stat('Timestamp', j.status.confirmed ? `${timeAgo(t)}` : 'unconfirmed', j.status.archived ? html`${fmtTime(t)}<div>block ${fmtInt(h)} of an earlier chain</div>` : j.status.confirmed ? html`${fmtTime(t)}<div>block ${blockLink(net.id, h)}</div>` : 'not yet in a block')}
      ${stat('Fee', j.vin[0]?.is_coinbase ? 'coinbase' : `${fmtInt(j.fee)} sat`, j.vin[0]?.is_coinbase ? '' : btc(j.fee))}
      ${stat('Fee rate', j.vin[0]?.is_coinbase ? '-' : `${feeRate.toFixed(2)} sat/vB`)}
      ${stat('Virtual size', `${fmtInt(vsize)} vB`, `${fmtInt(j.size)} B${j.size === vsize ? ' · no witness discount' : ''}`)}
      ${stat('Inputs & Outputs', `${j.vin.length} → ${j.vout.length}`, `${plural(j.vin.length, 'input')}, ${plural(j.vout.length, 'output')}`)}
    </div>
  </section>
  ${j.status.archived ? html`<section class="card callout-card"><p class="small"><strong>Archived.</strong> Mined at block ${fmtInt(h)} of an earlier regtest chain that has since been reset; the explorer re-checks its own copy.</p></section>` : ''}
  <section class="card tx-flow">
    <h2>Flow</h2>
    ${txFlow(
      j.vin.map((v, i) => ({
        label: v.is_coinbase ? 'coinbase' : inLocks[i] ? lockAddr(net.id, inLocks[i]!.id, inLocks[i]!.family) : v.prevout?.scriptpubkey_address ?? v.prevout?.scriptpubkey_type ?? 'input',
        value: v.prevout?.value ?? 0, kind: inLocks[i] ? 'pq' as const : 'plain' as const,
        // the band links to the lock; the chip beside it to the transaction it came from
        href: inLocks[i] ? lockHref(net.id, inLocks[i]!.id, inLocks[i]!.family)
          : v.prevout?.scriptpubkey_address ? route(net.id, 'address/' + v.prevout.scriptpubkey_address) : undefined,
        hop: v.is_coinbase ? undefined : {
          title: `Came from transaction\n${v.txid}\noutput ${v.vout}`,
          href: route(net.id, 'tx/' + v.txid),
        },
      })),
      [...j.vout.map((v, i) => ({
        label: outLocks[i] ? lockAddr(net.id, outLocks[i]!.id, outLocks[i]!.family) : v.scriptpubkey_address ?? (v.scriptpubkey_type === 'op_return' ? 'OP_RETURN' : v.scriptpubkey_type),
        value: v.value, kind: outLocks[i] ? 'pq' as const : 'plain' as const,
        href: outLocks[i] ? lockHref(net.id, outLocks[i]!.id, outLocks[i]!.family) : v.scriptpubkey_address ? route(net.id, 'address/' + v.scriptpubkey_address) : undefined,
        // unspent outputs get no stub
        hop: outs[i]?.spent && outs[i].txid
          ? { title: `Later spent by transaction\n${outs[i].txid}${outs[i].vin !== undefined ? `\nas its input ${outs[i].vin}` : ''}`, href: route(net.id, 'tx/' + outs[i].txid) }
          : undefined,
      })), ...(j.fee > 0 ? [{ label: 'fee', value: j.fee, kind: 'fee' as const, sub: `${(j.fee / vsize).toFixed(2)} sat/vB` }] : [])],
    )}
  </section>
  <section class="card">
    <h2>Inputs &amp; Outputs</h2>
    <div class="io">
      <div class="io-col">
        <div class="io-head"><span class="io-kicker">Inputs</span><span class="io-n">${fmtInt(j.vin.length)}</span></div>
        <div class="io-src">${inSource}</div>
        <table class="tbl compact"><tbody>
        ${j.vin.map((v, i) => html`<tr class="${inLocks[i] ? 'pqrow' : ''}"><td class="num">${i}</td><td>${addrCell(net.id, v.prevout, inLocks[i])}${!v.is_coinbase ? html`<div class="sub">${oneSource ? html`its output ${v.vout}` : html`from ${txRef(net.id, v.txid)}:${v.vout}`}${inLocks[i] ? html` · <button class="link" data-jump="spend-${i}">how it was spent ↓</button>` : ''}</div>` : ''}</td><td class="num">${v.prevout ? btc(v.prevout.value) : ''}</td></tr>`)}
      </tbody></table></div>
      <div class="io-arrow" aria-hidden="true">→</div>
      <div class="io-col">
        <div class="io-head"><span class="io-kicker">Outputs</span><span class="io-n">${fmtInt(j.vout.length)}</span></div>
        <div class="io-src">created by this transaction ${thisTx}</div>
        <table class="tbl compact"><tbody>
        ${j.vout.map((v, i) => html`<tr class="${outLocks[i] ? 'pqrow' : ''}"><td class="num">${i}</td><td>${addrCell(net.id, v, outLocks[i])}${outs[i]?.spent && outs[i].txid ? html`<div class="sub">spent in ${txRef(net.id, outs[i].txid!)}</div>` : html`<div class="sub">unspent</div>`}</td><td class="num">${btc(v.value)}</td></tr>`)}
      </tbody></table></div>
    </div>
    ${(() => {
      // phones: the same inputs and outputs as rows, in the flow's style
      const tot = Math.max(1, inSum, outSum);
      const bar = (v: number, pq: boolean) => html`<i class="tfm-bar${pq ? ' tfm-pq' : ''}" style="width:${Math.max(2, Math.round((v / tot) * 100))}%"></i>`;
      const rowM = (n: number, who: Html, sub: Html | string, value: number | undefined, pq: boolean) => html`<div class="tfm-row${pq ? ' tfm-row-pq' : ''}">
        <span class="tfm-top"><span class="tfm-label"><span class="tfm-n">${n}</span>${who}</span><span class="tfm-amt">${value !== undefined ? html`${fmtBtc(value)} BTC ${usdSpan(value)}` : ''}</span></span>
        <span class="tfm-subline">${sub}</span>${value !== undefined ? bar(value, pq) : ''}</div>`;
      return html`<div class="iom">
        <div class="tfm-head">Inputs <span class="io-n">${fmtInt(j.vin.length)}</span></div>
        <div class="io-src">${inSource}</div>
        ${j.vin.map((v, i) => rowM(i, addrCell(net.id, v.prevout, inLocks[i]), v.is_coinbase ? 'coinbase' : html`${oneSource ? html`its output ${v.vout}` : html`from ${txRef(net.id, v.txid)}:${v.vout}`}${inLocks[i] ? html` · <button class="link" data-jump="spend-${i}">how it was spent ↓</button>` : ''}`, v.prevout?.value, !!inLocks[i]))}
        <div class="tfm-mid"><i></i><span>this transaction ${thisTx}</span><i></i></div>
        <div class="tfm-head">Outputs <span class="io-n">${fmtInt(j.vout.length)}</span></div>
        ${j.vout.map((v, i) => rowM(i, addrCell(net.id, v, outLocks[i]), outs[i]?.spent && outs[i].txid ? html`spent in ${txRef(net.id, outs[i].txid!)}` : 'unspent', v.value, !!outLocks[i]))}
      </div>`;
    })()}
  </section>
  ${[...analyses.entries()].map(([i, a]) => spendView(net.id, i, a))}
  ${outLocks.map((l, i) => (l ? lockView({
    net: net.id, lock: l, script: fromHex(j.vout[i].scriptpubkey),
    context: { kind: 'tx', vout: i, value: j.vout[i].value, spentBy: spentBy(outs[i]) },
    // what a later spend of this output has published (nothing, while it is unspent)
    secrets: secretsPanel({ net: net.id, lock: l, script: fromHex(j.vout[i].scriptpubkey), spends: outSpends.has(i) ? [outSpends.get(i)!] : [] }),
    extraTabs: [{ key: 'policy', label: 'Relay policy', content: policyPanel(std, 'funding') }],
  }) : ''))}
  <section class="card">
    <div class="details-grid">${kv([
      ['Version', String(tx.version)],
      ['Locktime', html`${describeLocktime(tx.locktime, fmtTime)}${pastTimeLock ? html` <span class="muted">(in the past, so final: the spender used this field as search space for the pinning puzzle)</span>` : ''}`],
      ['Features', signalsRbf(tx) ? 'RBF' : 'none'],
      ['Transaction ID', copyable(txid)],
    ])}</div>
  </section>
  ${!pq ? html`<section class="card"><p class="muted small">No post-quantum input or output: every input here was authorised by an ECDSA or Schnorr signature.${j.vin.some(v => v.prevout?.scriptpubkey_type === 'v1_p2tr' || v.prevout?.scriptpubkey_type === 'p2pk') ? ' Some spent outputs whose public key was on chain from the start (Taproot or P2PK).' : ''}</p></section>` : ''}
  `);

  ctx.onClick((e, tg) => {
    if (traceClick(tg)) return;
    const j2 = tg.closest('[data-jump]') as HTMLElement | null;
    if (j2) { e.preventDefault(); document.getElementById(j2.dataset.jump!)?.scrollIntoView({ behavior: 'smooth' }); }
  });
  ctx.onInput((_e, tg) => { traceInput(tg); });
  if (!keysBound) { document.addEventListener('keydown', traceKeys); keysBound = true; }
}
