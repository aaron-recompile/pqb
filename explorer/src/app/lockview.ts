// One view of a post-quantum lock: security and size, what became of it, its anatomy, and every
// instruction.

import type { Bytes } from '../lib/bytes.ts';
import { qsbSecurity } from '../pq/qsb.ts';
import { toHex } from '../lib/bytes.ts';
import { tokenize } from '../btc/script.ts';
import type { LockInfo } from '../pq/classify.ts';
import { scriptStructure } from '../pq/structure.ts';
import { SCHEME } from '../pq/brand.ts';
import { DATA, versionLabel } from '../pq/templates.ts';
import type { Html } from './html.ts';
import { html } from './html.ts';
import { disasm, familyBadge, fit, lockLink, lockAddr, reviewTab, sectionBar, stat, tabs, type Tab } from './components.ts';
import { flowchart } from './flowchart.ts';
import { term } from './glossary.ts';
import { icon } from './fx/icons.ts';
import { grindMarkup, mountGrinds } from './fx/grind.ts';
import { enhancers } from './fx/effects.ts';

enhancers.push(root => mountGrinds(root));
import { fmtBtc, fmtInt, timeAgo } from './format.ts';
import { route } from './state.ts';
import { usdSpan } from './pricing.ts';

/** How to look the lock up elsewhere: its address, and the hashes indexers use. */
function lookup(net: string, lock: LockInfo): Html {
  const addr = lockAddr(net, lock.id, lock.family);
  const electrum = lock.id.match(/../g)!.reverse().join('');
  const row = (k: string, v: string, note: string) => html`<div class="lk-row"><div class="lk-k">${k}</div><div class="lk-v mono">${v} <button class="copybtn" data-copy="${v}" aria-label="Copy">${icon.copy()}</button></div><div class="lk-n">${note}</div></div>`;
  return html`<div class="lookup">
    ${row('Locking script address', addr, 'Search for it here. Ordinary wallets can’t pay to it: pay to the full script instead.')}
    ${row('Script hash', lock.id, 'sha256 of the script: mempool.space and Esplora index it at /api/scripthash/<hash> (/txs, /utxo).')}
    ${row('Electrum script hash', electrum, 'The same hash byte-reversed: blockchain.scripthash.get_history / listunspent on any Electrum server.')}
  </div>`;
}

/** The transaction that opened this output, and where it landed, when there is one. */
export interface SpentBy { txid: string; height?: number; time?: number }

/** What became of this output. When spent, the whole block links to the spend (so no nested links). */
function outcome(net: string, lock: LockInfo, spent?: SpentBy): Html {
  if (!spent) return html`<div class="outcome outcome-open">
    <span class="outcome-icon" aria-hidden="true">${icon.lock(false, 20)}</span>
    <div class="outcome-body">
      <div class="outcome-title">This output is unspent</div>
      <p class="outcome-detail">Nothing has spent it, so none of its one-time secrets are public. The locking script itself, and anything later paid to it, is at ${lockLink(net, lock.id, lock.family)}.</p>
    </div>
    <span class="outcome-tag">Unspent</span>
  </div>`;
  const where = spent.height !== undefined
    ? html` in block ${fmtInt(spent.height)}${spent.time ? html` <span class="muted">· ${timeAgo(spent.time)}</span>` : ''}`
    : html``;
  return html`<a class="outcome outcome-spent" href="${route(net, 'tx/' + spent.txid)}">
    <span class="outcome-icon" aria-hidden="true">${icon.lock(true, 20)}</span>
    <div class="outcome-body">
      <div class="outcome-title">This output has been spent</div>
      <p class="outcome-detail">Transaction ${fit(spent.txid)} spent it${where}, publishing the one-time secrets these hashes commit to.</p>
    </div>
    <span class="pill-link outcome-go">Watch the spending transaction ${icon.arrow()}</span>
  </a>`;
}

export interface LockViewOpts {
  net: string;
  lock: LockInfo;
  script: Bytes;
  /** where it is shown: on its funding transaction (with the output index) or on its own page */
  context: { kind: 'tx'; vout: number; value: number; spentBy?: SpentBy } | { kind: 'page'; title: Html | string; sub?: Html | string; icon: 'open' | 'closed' };
  extraTabs?: Tab[];
  /** the one-time secrets map, shown above the tabs */
  secrets?: Html;
}

/** The tabs about the locking script itself, shared by the lock view and the spend view. */
export function scriptTabs(net: string, lock: LockInfo, script: Bytes): { key: string; label: string; count?: string | number; content: Html }[] {
  const toks = tokenize(script);
  return [
    { key: 'disasm', label: 'Disassembly', content: html`<p class="muted small panel-lede">Every instruction, grouped by stage. Long groups start folded.</p>${disasm(lock, script)}` },
    { key: 'raw', label: 'Raw script', content: html`${lookup(net, lock)}<div class="raw-head"><span class="muted small">scriptPubKey, ${fmtInt(script.length)} bytes of hex</span><button class="copybtn copybtn-lg" data-copy="${toHex(script)}">${icon.copy()} Copy</button></div><pre class="rawhex mono">${toHex(script)}</pre>` },
    { key: 'grind', label: 'Try the grind', content: grindMarkup() },
  ];
}

export function lockView(o: LockViewOpts): Html {
  const { lock, script, net } = o;
  const c = lock.template?.config;
  const toks = tokenize(script);
  const nodes = scriptStructure(lock, toks);
  const secrets = c ? c.t.reduce((a, b) => a + b, 0) + c.stages.length : lock.qsb ? lock.qsb.rounds.reduce((a, r) => a + r.signed, 0) : 0;
  const puzzles = c ? c.stages.length : lock.qsb ? lock.qsb.rounds.length + 1 : 0;
  const [secVal, secSub] = c?.security ? [`${c.security.grover_bits.toFixed(0)} bits`, (c.security.nist_category_1 ? 'Grover · NIST Category 1' : 'Grover') + (c.cosig ? ' · plus ECDSA' : '')] : lock.qsb ? (({ value, sub }) => [value, sub])(qsbSecurity(lock.qsb)) : ['unknown', ''];
  const what = lock.family === 'pqb' ? SCHEME.tagline
    : lock.qsb ? 'StarkWare’s construction: two rounds over two tables of 150 hash commitments.'
    : 'A hash-based locking script the explorer does not recognise.';
  const ctx = o.context;
  const head = ctx.kind === 'tx'
    ? html`<div class="pq-hero-kicker">Output ${ctx.vout} · ${familyBadge(lock)} · ${lockLink(net, lock.id, lock.family)}</div>
        <h2>Locks ${fmtBtc(ctx.value)} BTC behind hash secrets</h2><div class="hero-usd">${usdSpan(ctx.value)} at today’s price</div>`
    : html`<h2>${ctx.title}</h2>${ctx.sub ? html`<div class="pq-hero-kicker">${ctx.sub}</div>` : ''}`;
  const openIcon = ctx.kind === 'tx' ? !!ctx.spentBy : ctx.icon === 'open';
  return html`<section class="pq-hero lock-hero">
    <div class="pq-hero-head">
      <div class="pq-hero-icon">${icon.lock(openIcon, 52)}</div>
      <div>${head}${ctx.kind === 'tx' ? html`<p>${what}</p>` : ''}</div>
    </div>
    <div class="stats">
      ${stat(term('Security', 'Grover bits'), secVal, secSub)}
      ${stat('Locking script', `${fmtInt(script.length)} B`, lock.template ? `${lock.template.template.model_ops} / 201 opcodes${lock.template.version === DATA.latest ? '' : ` · ${versionLabel(lock.template.version)}`}` : `${lock.staticOps} opcodes`)}
      ${stat(term('Spending reveals', 'one-time secrets'), `${secrets} secrets`, 'one-time: spend each locking script once')}
      ${stat(term('Puzzles to solve', 'puzzle'), `${puzzles} × 2⁴⁶`, 'solved on GPUs before spending')}
    </div>
    ${ctx.kind === 'tx' ? outcome(net, lock, ctx.spentBy) : ''}
    <h3 class="sect">Script breakdown</h3>
    ${sectionBar(lock, script)}
    ${o.secrets?.s ? html`<div class="pq-box"><h3 class="sect">One-time secrets</h3>${o.secrets}</div>` : ''}
    ${tabs(`lock-${lock.id.slice(0, 8)}-${ctx.kind === 'tx' ? ctx.vout : 'p'}`, [
      { key: 'flow', label: 'Stage map', content: html`<p class="muted small panel-lede">The locking script as stages, in the order they run. Open a transaction that spends this locking script to see each step run.</p>${flowchart(nodes, toks)}` },
      ...scriptTabs(net, lock, script),
      ...(o.extraTabs ?? []),
      reviewTab(lock.verdicts),
    ])}
  </section>`;
}
