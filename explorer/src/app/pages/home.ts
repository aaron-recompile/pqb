// Home: the hero, one card per post-quantum UTXO (funded, held, spent), and the blocks they were
// mined in.

import type { PageCtx } from '../main.ts';
import { html } from '../html.ts';
import type { Html } from '../html.ts';
import { use, route } from '../state.ts';
import { indexTrouble, loadIndex } from '../store.ts';
import type { Entry, PqIndex } from '../store.ts';
import { blockLink, btc, fit, lockHref, stat } from '../components.ts';
import { familyOfLabel } from '../../pq/lockaddr.ts';
import { term } from '../glossary.ts';
import { icon } from '../fx/icons.ts';
import { fmtInt, plural, timeAgo } from '../format.ts';
import { SCHEME } from '../../pq/brand.ts';
import { PQB_GRIND_4090_HOURS, PQB_GRIND_STARTUP_USD, USD_PER_4090_HOUR } from '../pricing.ts';

/** Rows per page: UTXO cards are tall, block cubes are small. */
export const LOCKS_PER_PAGE = 10;
export const BLOCKS_PER_PAGE = 24;

/** Previous / "11–20 of 37" / next, only when there is more than one page. */
export function pager(kind: string, page: number, total: number, size: number): Html {
  if (total <= size) return html``;
  const last = Math.ceil(total / size) - 1;
  return html`<nav class="pager pager-home" aria-label="Pages">
    <button type="button" data-${kind}-page="${page - 1}"${page <= 0 ? html` disabled` : ''}>← Newer</button>
    <span class="pager-pos">${fmtInt(page * size + 1)}–${fmtInt(Math.min(total, (page + 1) * size))} of ${fmtInt(total)}</span>
    <button type="button" data-${kind}-page="${page + 1}"${page >= last ? html` disabled` : ''}>Older →</button>
  </nav>`;
}

interface Lock { lockId: string; label: string; value?: number; funded?: Entry; spent?: Entry }

/**
 * One row per lock, newest activity first: a lock moves to the top when it is spent, however long
 * ago it was funded. Unconfirmed goes above everything, and in a shared block a spend goes first.
 */
function locks(list: Entry[]): Lock[] {
  const m = new Map<string, Lock>();
  for (const e of list) {
    const id = e.lockId ?? e.txid;
    const c = m.get(id) ?? { lockId: id, label: e.label ?? 'post-quantum locking script' };
    if (e.role === 'funding') { c.funded = e; c.value = e.value ?? c.value; }
    else { c.spent = e; c.value = c.value ?? e.value; }
    m.set(id, c);
  }
  const last = (c: Lock) => c.spent ? c.spent.height || Infinity : c.funded?.height || Infinity;
  return [...m.values()].sort((a, b) => last(b) - last(a) || Number(!!b.spent) - Number(!!a.spent));
}

const schemeCls = (label: string): string =>
  label === SCHEME.name ? 'b-pq' : label.startsWith('QSB') ? 'b-qsb' : 'b-heur';

function overview(cs: Lock[]): Html {
  const unspent = cs.filter(c => !c.spent), spent = cs.filter(c => c.spent);
  const sats = (xs: Lock[]) => xs.reduce((a, c) => a + (c.value ?? 0), 0);
  // PQB first, the rest alphabetically so the order is stable.
  const kinds = [...new Set(cs.map(c => c.label))]
    .sort((a, b) => (a === SCHEME.name ? -1 : b === SCHEME.name ? 1 : a.localeCompare(b)))
    .map(l => [l, cs.filter(c => c.label === l).length] as const);
  return html`<div class="stats stats-compact qs-sum">
    ${stat('Post-quantum UTXOs', fmtInt(cs.length),
      html`<span class="qs-kinds">${kinds.map(([l, n]) => html`<span class="badge ${schemeCls(l)}">${fmtInt(n)} ${l}</span>`)}</span>`)}
    ${stat('Unspent', unspent.length ? btc(sats(unspent)) : '-',
      unspent.length ? plural(unspent.length, 'UTXO') : 'all of them have been spent')}
    ${stat('Spent', spent.length ? btc(sats(spent)) : '-',
      spent.length ? `${plural(spent.length, 'spending transaction')} on chain` : 'no spending transaction yet')}
  </div>`;
}

/** How long something lasted, in the largest unit that still reads plainly. */
function lasted(sec: number): string {
  if (sec < 5_400) return `about ${Math.max(1, Math.round(sec / 60))} minutes`;
  if (sec < 172_800) return `about ${Math.round(sec / 3_600)} hours`;
  return `about ${fmtInt(Math.round(sec / 86_400))} days`;
}

/** One UTXO: the funding transaction, how long it was held, and the spend (or that there is none). */
function lockCard(net: string, c: Lock): Html {
  const href = lockHref(net, c.lockId, familyOfLabel(c.label));
  const fd = c.funded, sp = c.spent;
  const when = (e: Entry) => html`${e.height ? html`block ${fmtInt(e.height)}` : html`<span class="muted">unconfirmed</span>`}${e.time ? html` · ${timeAgo(e.time)}` : ''}`;
  const parts: string[] = [];
  if (fd?.height && sp?.height) parts.push(plural(sp.height - fd.height, 'block'));
  if (fd?.time && sp?.time) parts.push(lasted(sp.time - fd.time));
  // An unspent UTXO's age uses timeAgo, matching the "N days ago" beside it. timeAgo returns a
  // date instead when the block clock runs ahead of ours (testnet4), so only use a real age.
  const age = fd?.time ? timeAgo(fd.time) : '';
  const held = sp
    ? (parts.length ? `held ${parts.join(' · ')}` : 'held until spent')
    : / ago$/.test(age) ? `locked ${age.replace(/ ago$/, '')} and counting`
    : fd?.time ? 'locked and counting' : 'locked';
  return html`<li class="qs-card ${sp ? 'qs-open' : 'qs-shut'}">
    <div class="qs-head">
      <a class="qs-amt" href="${href}">${c.value !== undefined ? btc(c.value) : html`<span class="muted">amount not indexed</span>`}</a>
      <span class="badge ${schemeCls(c.label)}">${c.label}</span>
      <span class="qs-state">${sp ? 'Spent' : 'Unspent'}</span>
    </div>
    <div class="qs-life">
      ${fd ? html`<a class="qs-ev" href="${route(net, 'tx/' + fd.txid)}">
        <div class="qs-ev-k">Funded</div>
        <div class="qs-ev-w">${when(fd)}</div>
        <span class="qs-ev-tx">${fit(fd.txid)}</span>
      </a>` : html`<div class="qs-ev qs-ev-off">
        <div class="qs-ev-k">Funded</div>
        <div class="qs-ev-w">before the indexed range</div>
        <span class="qs-ev-tx">its funding transaction is not in the index</span>
      </div>`}
      <div class="qs-link"><span class="qs-line" aria-hidden="true"></span><span class="qs-dur">${held}</span></div>
      ${sp ? html`<a class="qs-ev qs-ev-spent" href="${route(net, 'tx/' + sp.txid)}">
        <div class="qs-ev-k">Spent</div>
        <div class="qs-ev-w">${when(sp)}</div>
        <span class="qs-ev-tx">${fit(sp.txid)}</span>
      </a>` : html`<div class="qs-ev qs-ev-off">
        <div class="qs-ev-k">Not spent</div>
        <div class="qs-ev-w">no spending transaction yet</div>
        <span class="qs-ev-tx">every ${term('secret', 'one-time secrets')} behind it is still private</span>
      </div>`}
    </div>
  </li>`;
}

function lockList(net: string, idx: PqIndex, cs: Lock[], page: number): Html {
  if (!cs.length) return searchedNothing(net, idx, 'post-quantum UTXOs');
  const shown = cs.slice(page * LOCKS_PER_PAGE, (page + 1) * LOCKS_PER_PAGE);
  return html`<ol class="qs-list">${shown.map(c => lockCard(net, c))}</ol>${pager('utxo', page, cs.length, LOCKS_PER_PAGE)}`;
}

/** "None" means little without saying what was searched. */
function searchedNothing(net: string, idx: PqIndex, noun: string): Html {
  if (!idx.available) return html`<div class="empty">No ${noun} to show: the index could not be read, so only transactions this explorer knows by name are listed.</div>`;
  if (idx.top === null) return html`<div class="empty">No ${noun} yet: this network's index is still being built.</div>`;
  return html`<div class="empty">No ${noun} on this network. Every block from ${blockLink(net, idx.start)} to ${blockLink(net, idx.top)} has been searched${idx.complete ? '' : ' (the newest blocks first; the backfill is still running)'}. </div>`;
}

/**
 * Is the index current or stuck? "Updated N ago" is the indexer's last run, not a block time
 * (block clocks drift too far). A small gap under the tip is routine, since the indexer takes the
 * newest block first, so it goes in the tooltip; a stuck one shows as trouble.
 */
function indexStatus(net: string, idx: PqIndex): Html {
  if (!idx.available) return html`<span class="small idx-stale" title="The list above is the explorer's built-in registry. Each transaction is still checked against the chain when you open it.">⚠ the index could not be read${idx.reason ? ` (${idx.reason})` : ''}: showing only transactions known by name</span>`;
  const trouble = indexTrouble(idx.health, idx.missing);
  if (trouble) return html`<span class="small idx-stale" title="Everything scanned so far is shown; only the newest blocks are missing. The indexer runs every 10 minutes and picks up where it stopped.">⚠ ${trouble}${idx.top !== null ? html` · scanned up to ${blockLink(net, idx.top)}` : ''}</span>`;
  if (idx.top === null) return html`<span class="muted small">the index for this network is still being built</span>`;
  const when = idx.updated ? html` · updated ${timeAgo(idx.updated)}` : '';
  const behind = idx.health?.behind;
  const tip = `The indexer runs every 10 minutes and takes each block as soon as it is mined${typeof behind === 'number' ? `; at its last run it was ${plural(behind, 'block')} behind the chain` : ''}.`;
  const head = html`indexed up to block ${blockLink(net, idx.top)}${when}`;
  if (idx.backfilling) return html`<span class="muted small idx-partial" title="${tip} The backfill is still working down towards block ${fmtInt(idx.start)}, the first known post-quantum transaction; everything from ${fmtInt(idx.from ?? idx.top)} up is scanned.">${head} · still backfilling older blocks (${Math.floor(idx.share * 100)}%)</span>`;
  const title = idx.complete
    ? `${tip} Every block from ${fmtInt(idx.start)}, the first known post-quantum transaction, up to this one is scanned.`
    : `${tip} ${plural(idx.missing, 'block')} just under it will be picked up on the next run; everything older is scanned.`;
  return html`<span class="muted small" title="${title}">${head}</span>`;
}

/** Blocks with post-quantum activity, newest first. */
function pqBlocks(net: string, idx: PqIndex, list: Entry[], page: number): Html {
  const by = new Map<number, Entry[]>();
  for (const e of list) if (e.height) by.set(e.height, [...(by.get(e.height) ?? []), e]);
  if (!by.size) return searchedNothing(net, idx, 'post-quantum transactions');
  const all = [...by.entries()].sort((a, b) => b[0] - a[0]);
  const shown = all.slice(page * BLOCKS_PER_PAGE, (page + 1) * BLOCKS_PER_PAGE);
  return html`<div class="blocks">${shown.map(([h, es]) => {
    const f = es.filter(e => e.role === 'funding').length, sp = es.filter(e => e.role === 'spend').length;
    return html`<a class="cube cube-hit" href="${route(net, 'block/' + h)}">
      <div class="c-h">${fmtInt(h)}</div>
      <div class="c-n">${[f ? `${f} funded` : '', sp ? `${sp} spent` : ''].filter(Boolean).join(' · ')}</div>
      <div class="c-t">${es[0].time ? timeAgo(es[0].time) : ''}</div>
    </a>`;
  })}</div>${pager('block', page, all.length, BLOCKS_PER_PAGE)}`;
}

export async function homePage(ctx: PageCtx): Promise<void> {
  const { net } = use(ctx.net);
  const idx = await loadIndex(net);
  const list = idx.entries;

  let lockPage = 0, blockPage = 0;
  const draw = () => {
    const cs = locks(list);
    ctx.render(html`
    <section class="hero2">
      <div class="hero2-text">
        <div class="kicker">${term('Post-Quantum')} Bitcoin Explorer · ${net.name}</div>
        <h1 class="display">Bitcoin a <span class="shine">quantum computer</span> can’t steal</h1>
        <p class="lede">UTXOs secured by a <strong>hash-based signature scheme</strong></p>
      </div>
      <div class="how3">
        <div class="how"><div class="how-n">${icon.cube()}</div><div><strong>Fund</strong><p>Bitcoin is sent to a ${term('script', 'lock')} that holds 109 hashes, one for each secret only the owner knows, and the hash of the owner’s ECDSA key: a ${term('hybrid signature')}. No public key appears on chain until the spending transaction.</p></div></div>
        <div class="how"><div class="how-n">${icon.grind()}</div><div><strong>Grind</strong><p>To spend, the owner first solves three hash ${term('puzzles', 'puzzle')} on GPUs, each about a 2⁴⁶ search: about $${Math.round(PQB_GRIND_4090_HOURS * USD_PER_4090_HOUR + PQB_GRIND_STARTUP_USD)} (${PQB_GRIND_4090_HOURS.toFixed(0)} RTX 4090-hours), typically 10 to 30 minutes on a rented fleet. The search holds no secrets, so it can run on rented hardware.</p></div></div>
        <div class="how"><div class="how-n">${icon.key()}</div><div><strong>Spend</strong><p>Spending reveals 17 of those ${term('secrets', 'one-time secrets')}, and anyone can check that each one hashes to its commitment. The owner also signs with their ECDSA key, so even published secrets can’t move the bitcoin without it. The other 92 stay closed, which is why a locking script is spent once and never again.</p></div></div>
        <a class="how-more" href="${route(net.id, 'learn')}">Learn how it works →</a>
      </div>
    </section>

    <section class="card home-list" id="pq-utxos">
      <div class="section-head"><h2>Post-quantum UTXOs${cs.length ? html` <span class="count">${fmtInt(cs.length)}</span>` : ''}</h2></div>
      ${cs.length ? overview(cs) : ''}
      ${lockList(net.id, idx, cs, lockPage)}
    </section>

    <section class="card home-list" id="pq-blocks">
      <div class="section-head"><h2>Blocks with post-quantum transactions</h2>${indexStatus(net.id, idx)}</div>
      ${pqBlocks(net.id, idx, list, blockPage)}
    </section>`);
  };

  draw();
  // Paging redraws the page without its fade-in; the scroll position stays where it is.
  ctx.onClick((_e, t) => {
    const b = t.closest('[data-utxo-page],[data-block-page]') as HTMLButtonElement | null;
    if (!b || b.disabled) return;
    const utxo = b.dataset.utxoPage !== undefined;
    if (utxo) lockPage = Number(b.dataset.utxoPage); else blockPage = Number(b.dataset.blockPage);
    const page = document.getElementById('page');
    page?.classList.add('no-fade');
    draw();
  });
}
