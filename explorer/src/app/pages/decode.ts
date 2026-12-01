// Decode: paste a scriptPubKey or a raw transaction, no network needed. A pasted locking
// script is classified and disassembled; a pasted spend is re-executed against a pasted (or
// fetched) prevout script. Useful for a lock you are about to fund, before it is on any chain.

import { fromHex, isHex } from '../../lib/bytes.ts';
import { parseTx } from '../../btc/tx.ts';
import { toAsm } from '../../btc/script.ts';
import { classifyLock } from '../../pq/classify.ts';
import { analyzeSpend } from '../../pq/analyze.ts';
import type { PageCtx } from '../main.ts';
import { html } from '../html.ts';
import type { Html } from '../html.ts';
import { route, use } from '../state.ts';
import { disasm, errorBox, familyBadge, hexBlob, lockBadgeText, kv, lockLink, sectionBar, verdicts } from '../components.ts';
import { fmtInt } from '../format.ts';
import { resetTraces, spendView, traceClick, traceInput } from '../spendview.ts';

export async function decodePage(ctx: PageCtx): Promise<void> {
  const { net, api } = use(ctx.net);
  const pre = sessionStorage.getItem('pqb-explorer.decode') ?? '';
  sessionStorage.removeItem('pqb-explorer.decode');
  let out: Html = html``;
  const analyses = new Map<string, ReturnType<typeof analyzeSpend>>();

  const draw = (hexIn: string, prevIn: string) => ctx.render(html`
    <div class="page-head"><div class="crumbs"><a href="${route(net.id)}">${net.name}</a> › Decode</div><h1>Decode</h1><p class="lede small">Paste a locking script (for example the funding script your wallet prints) or a raw transaction. Everything runs in this browser.</p></div>
    <section class="card"><form id="dec">
      <label>scriptPubKey or raw transaction (hex)<textarea id="hex" class="mono" rows="6" spellcheck="false">${hexIn}</textarea></label>
      <label>Prevout scriptPubKey <span class="muted">(only for a raw spending transaction whose prevout is not on ${net.name}; otherwise it is fetched)</span><textarea id="prev" class="mono" rows="2" spellcheck="false">${prevIn}</textarea></label>
      <button type="submit" class="primary">Decode</button></form></section>
    ${out}`);

  const run = async (hexIn: string, prevIn: string) => {
    resetTraces();
    analyses.clear();
    const h = hexIn.replace(/\s+/g, '').toLowerCase();
    const p = prevIn.replace(/\s+/g, '').toLowerCase();
    if (!h) { out = html``; return; }
    if (!isHex(h)) { out = errorBox(new Error('not hex')); return; }
    if (p && !isHex(p)) { out = errorBox(new Error('the prevout scriptPubKey is not hex')); return; }
    const b = fromHex(h);
    let tx = null;
    try { tx = parseTx(b); } catch { /* not a transaction: treat as a script */ }
    if (!tx) {
      const lock = classifyLock(b);
      out = lock ? html`<section class="card pq-card"><div class="card-head"><h2>Locking script</h2>${familyBadge(lock)}</div>
          ${kv([['Address', html`${lockLink(net.id, lock.id, lock.family)} <span class="muted">(opens its on-chain history, if any)</span>`], ['Size', `${fmtInt(lock.bytes)} bytes`], ['Scheme', lockBadgeText(lock)]])}
          ${verdicts(lock.verdicts)}${sectionBar(lock, b)}<h3>Disassembly</h3>${disasm(lock, b)}</section>`
        : html`<section class="card"><h2>Not a post-quantum locking script</h2><p class="mono small wrap">${toAsm(b).slice(0, 4000)}</p></section>`;
      return;
    }
    const parts: Html[] = [html`<section class="card"><h2>Transaction ${hexBlob(tx.txid, 32)}</h2>${kv([['Size', `${fmtInt(tx.size)} B · ${fmtInt(tx.vsize)} vB`], ['Inputs / outputs', `${tx.vin.length} / ${tx.vout.length}`]])}</section>`];
    for (let i = 0; i < tx.vin.length; i++) {
      let prev: Uint8Array | null = p ? fromHex(p) : null;
      if (!prev) {
        try { const pt = await api.tx(tx.vin[i].txid); prev = fromHex(pt.vout[tx.vin[i].vout].scriptpubkey); } catch { prev = null; }
      }
      if (!prev) continue;
      const lock = classifyLock(prev);
      if (!lock) continue;
      const a = analyzeSpend(tx, i, prev, lock);
      if (a) { analyses.set(String(i), a); parts.push(spendView(net.id, i, a)); }
    }
    tx.vout.forEach((o, i) => { const l = classifyLock(o.script); if (l) parts.push(html`<section class="card pq-card"><h2>Output ${i} funds ${familyBadge(l)}</h2>${kv([['Address', lockLink(net.id, l.id, l.family)]])}${verdicts(l.verdicts)}</section>`); });
    if (parts.length === 1) parts.push(html`<section class="card"><p>No post-quantum inputs (with a findable prevout) or outputs.</p></section>`);
    out = html`${parts}`;
  };

  await run(pre, '');
  draw(pre, '');
  const wire = () => {
    document.getElementById('dec')?.addEventListener('submit', async e => {
      e.preventDefault();
      const hx = (document.getElementById('hex') as HTMLTextAreaElement).value;
      const pv = (document.getElementById('prev') as HTMLTextAreaElement).value;
      await run(hx, pv);
      draw(hx, pv);
      wire();
    });
  };
  wire();
  ctx.onClick((_e, t) => { traceClick(t); });
  ctx.onInput((_e, t) => { traceInput(t); });
}
