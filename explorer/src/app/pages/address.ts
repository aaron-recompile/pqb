// Address page: balance and transactions, the way any block explorer shows them, plus the one
// question this explorer exists to answer: whether the address's public key is already on
// chain, and so already reachable by Shor's algorithm.

import type { PageCtx } from '../main.ts';
import { extLink, html } from '../html.ts';
import { use } from '../state.ts';
import { addressExposure } from '../../pq/exposure.ts';
import type { ApiTx } from '../api.ts';
import { addrTxList, badge, btc, copyable, stat, verdicts } from '../components.ts';
import type { AddrTx } from '../components.ts';
import { fmtInt, plural } from '../format.ts';

const LEVEL_BADGE = { critical: 'b-bad', warn: 'b-warn', info: 'b-info', ok: 'b-ok' } as const;

export async function addressPage(ctx: PageCtx): Promise<void> {
  const addr = ctx.arg;
  if (!/^[a-zA-Z0-9]{25,90}$/.test(addr)) { ctx.render(html`<h1>Not an address</h1>`); return; }
  const { net, api } = use(ctx.net);
  const [st, txs] = await Promise.all([api.address(addr), api.addressTxs(addr).catch(() => [] as ApiTx[])]);
  const cs = st.chain_stats, ms = st.mempool_stats;
  const balance = cs.funded_txo_sum - cs.spent_txo_sum + ms.funded_txo_sum - ms.spent_txo_sum;
  const type = txs.flatMap(t => t.vout).find(o => o.scriptpubkey_address === addr)?.scriptpubkey_type
    ?? txs.flatMap(t => t.vin).find(v => v.prevout?.scriptpubkey_address === addr)?.prevout?.scriptpubkey_type ?? 'unknown';
  const ex = addressExposure(type, cs.spent_txo_count + ms.spent_txo_count, balance);
  // what each transaction did to this address: paid into it, or spent out of it
  const rows: AddrTx[] = txs.map(t => ({
    txid: t.txid, confirmed: t.status.confirmed, height: t.status.block_height, time: t.status.block_time,
    received: t.vout.filter(o => o.scriptpubkey_address === addr).reduce((a, o) => a + o.value, 0),
    sent: t.vin.filter(v => v.prevout?.scriptpubkey_address === addr).reduce((a, v) => a + (v.prevout?.value ?? 0), 0),
    fee: t.fee, vsize: Math.ceil(t.weight / 4),
  }));
  const total = cs.tx_count + ms.tx_count;
  ctx.render(html`
  <div class="page-head">
    <h1>Address</h1>
    <div class="idline">${copyable(addr)}</div>
    <div class="badges">${badge(ex.type, 'b-muted')} ${badge(ex.title, LEVEL_BADGE[ex.level])}</div>
  </div>
  <section class="card addr-sum">
    <div class="stats stats-compact">
      ${stat('Balance', btc(balance), cs.tx_count ? plural(cs.funded_txo_count - cs.spent_txo_count, 'unspent output') : 'never used')}
      ${stat('Received', btc(cs.funded_txo_sum + ms.funded_txo_sum), plural(cs.funded_txo_count + ms.funded_txo_count, 'output'))}
      ${stat('Sent', btc(cs.spent_txo_sum + ms.spent_txo_sum), plural(cs.spent_txo_count + ms.spent_txo_count, 'spent output'))}
      ${stat('Transactions', fmtInt(total), rows.length < total ? `${fmtInt(rows.length)} shown below` : '')}
    </div>
  </section>
  <section class="card">
    <h2>Quantum exposure</h2>
    ${verdicts([{ level: ex.level, code: ex.type, title: ex.title, detail: ex.detail }])}
  </section>
  <section class="card">
    <h2>Transactions <span class="count">${fmtInt(total)}</span></h2>
    ${addrTxList(net.id, rows)}
    ${rows.length < total ? html`<p class="muted small">The ${fmtInt(rows.length)} most recent of ${fmtInt(total)}.${net.web ? html` ${extLink(`${net.web}/address/${encodeURIComponent(addr)}`, 'See them all on mempool.space')}` : ''}</p>` : ''}
  </section>`);
}
