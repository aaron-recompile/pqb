// Block page: header facts, the block's post-quantum activity from the index, then the
// transaction list.

import { isHex } from '../../lib/bytes.ts';
import type { PageCtx } from '../main.ts';
import { html } from '../html.ts';
import { route, use } from '../state.ts';
import { loadIndex } from '../store.ts';
import { familyOfLabel } from '../../pq/lockaddr.ts';
import { blockLink, copyable, kv, loading, lockLink, txLink } from '../components.ts';
import { fmtInt, fmtTime, timeAgo } from '../format.ts';

export async function blockPage(ctx: PageCtx): Promise<void> {
  const { net, api } = use(ctx.net);
  let hash = ctx.arg.toLowerCase();
  if (/^\d+$/.test(hash)) hash = await api.blockHash(Number(hash));
  if (!isHex(hash, 32)) { ctx.render(html`<h1>Not a block</h1>`); return; }
  const b = await api.block(hash);
  const pageSize = 50;
  let pageNo = 0;
  let txids: string[] | null = null;
  const idx = await loadIndex(net);
  const here = idx.entries.filter(e => e.height === b.height);

  const draw = () => ctx.render(html`
  <div class="page-head"><div class="crumbs"><a href="${route(net.id)}">${net.name}</a> › Block</div><h1>Block ${fmtInt(b.height)}</h1><div class="idline">${copyable(b.id)}</div></div>
  <section class="card">${kv([
    ['Mined', `${fmtTime(b.timestamp)} (${timeAgo(b.timestamp)})`],
    ['Transactions', fmtInt(b.tx_count)],
    ['Size', `${(b.size / 1e6).toFixed(2)} MB`],
    ['Pool', b.extras?.pool?.name ?? null],
    ['Median fee', b.extras?.medianFee ? `~${Math.round(b.extras.medianFee)} sat/vB` : null],
    ['Neighbours', html`${b.height > 0 ? blockLink(net.id, b.height - 1, '← ' + fmtInt(b.height - 1)) : ''} · ${blockLink(net.id, b.height + 1, fmtInt(b.height + 1) + ' →')}`],
  ])}</section>
  <section class="card pq-card">
    <h2>Post-quantum activity in this block</h2>
    ${here.length === 0
      ? html`<p>${b.height < idx.start ? `None known. The index starts at block ${fmtInt(idx.start)}, the first known post-quantum transaction.`
        : !idx.scanned(b.height) ? (idx.top !== null && b.height > idx.top ? `Not indexed yet: a block is scanned within minutes of being mined (the index is at block ${fmtInt(idx.top)}).`
          : idx.backfilling ? `Not indexed yet: the index is still working back through older blocks (it has every block from ${fmtInt(idx.from ?? 0)} on).`
          : `Not indexed yet: the indexer takes the newest block first, so a few below it wait for a later run. This one is usually scanned within half an hour.`)
        : `None. Every transaction in this block was checked: no output is a post-quantum locking script and no input spends one.`}</p>`
      : html`<table class="tbl"><thead><tr><th>Transaction</th><th>What</th><th>Address</th></tr></thead><tbody>${here.map(f => html`<tr><td>${txLink(net.id, f.txid)}</td><td><span class="badge ${f.role === 'spend' ? 'b-spend' : 'b-fund'}">${f.role === 'spend' ? `spent (input ${f.vin})` : `funded (output ${f.vout})`}</span> ${f.label ?? ''}</td><td>${f.lockId ? lockLink(net.id, f.lockId, familyOfLabel(f.label)) : ''}</td></tr>`)}</tbody></table>`}
  </section>
  <section class="card">
    <h2>Transactions</h2>
    ${!txids ? loading() : html`<ol class="txids" start="${pageNo * pageSize}">${txids.slice(pageNo * pageSize, (pageNo + 1) * pageSize).map(t => html`<li><a class="mono" href="${route(net.id, 'tx/' + t)}">${t}</a></li>`)}</ol>
      <div class="pager">${pageNo > 0 ? html`<button data-page="${pageNo - 1}">← previous</button>` : ''} <span class="muted">${fmtInt(pageNo * pageSize + 1)}–${fmtInt(Math.min(txids.length, (pageNo + 1) * pageSize))} of ${fmtInt(txids.length)}</span> ${(pageNo + 1) * pageSize < txids.length ? html`<button data-page="${pageNo + 1}">next →</button>` : ''}</div>`}
  </section>`);

  draw();
  ctx.onClick((_e, t) => { const p = t.closest('[data-page]') as HTMLElement | null; if (p) { pageNo = Number(p.dataset.page); draw(); } });
  api.blockTxids(hash).then(t => { txids = t; if (!ctx.stale()) draw(); }).catch(() => { txids = []; });
}
