// The secrets map: every one-time secret a lock commits to, drawn as a grid, with the ones a
// spend has already published marked. A lock's remaining security is "how much of the table is
// still closed", which is a picture rather than a number.

import type { Bytes } from '../lib/bytes.ts';
import { toHex } from '../lib/bytes.ts';
import type { LockInfo } from '../pq/classify.ts';
import type { SpendAnalysis } from '../pq/analyze.ts';
import { secretGroups, secretTally } from '../pq/secrets.ts';
import type { SecretGroup } from '../pq/secrets.ts';
import type { Html } from './html.ts';
import { html, mount } from './html.ts';
import { fit } from './components.ts';
import { fmtInt, short } from './format.ts';
import { route } from './state.ts';
import { icon } from './fx/icons.ts';
import { enhancers } from './fx/effects.ts';

/** Stage → colour class, in the order the script runs them (pinning, then each round). */
function stageClasses(gs: SecretGroup[]): Map<string, string> {
  const seen: string[] = [];
  for (const g of gs) for (const r of g.open.values()) if (!seen.includes(r.stage)) seen.push(r.stage);
  const rank = (x: string) => (x.startsWith('pin') ? 0 : 1);
  seen.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  // a stage keeps its colour across schemes: pinning teal, round 1 blue, round 2 lilac
  const fixed = (x: string) => (x.startsWith('pin') ? 0 : Number(/^round (\d)$/i.exec(x)?.[1] ?? NaN));
  const out = new Map<string, string>(), used = new Set<number>();
  for (const st of seen) { const f = fixed(st); if (f >= 0 && f < 4 && !used.has(f)) { out.set(st, `sc-s${f}`); used.add(f); } }
  let next = 0;
  for (const st of seen) if (!out.has(st)) { while (used.has(next % 4) && used.size < 4) next++; out.set(st, `sc-s${next % 4}`); used.add(next % 4); }
  return out;
}

const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** True when this stage only ever opened entries above the deepest level of their chain. */
function shallow(gs: SecretGroup[], stage: string): boolean {
  let seen = false;
  for (const g of gs) {
    if (g.depths.length < 2) continue;
    for (const r of g.open.values()) if (r.stage === stage) { if (r.steps === g.depths[0]) return false; seen = true; }
  }
  return seen;
}
/** Cells per line for a menu (tables fill the row instead; see viz.css). */
const cols = (n: number) => (n <= 24 ? n : n <= 40 ? 20 : n <= 120 ? 19 : 25);

/** One entry, carrying its commitment and (once opened) the published preimage for the hover card. */
function cell(g: SecretGroup, k: number, cls: Map<string, string>): Html {
  const r = g.open.get(k);
  const c = g.commit.get(k);
  const what = g.kind === 'menu' ? 'menu entry' : 'entry';
  const data = html`data-sc="${g.label}" data-sck="${k}" data-scw="${what}"${c ? html` data-scc="${toHex(c.hash)}" data-sco="${c.off}"` : ''}`;
  if (!r) return html`<i class="sc" ${data} aria-label="${what} ${k}, still secret"></i>`;
  const deep = g.depths.length > 1 && r.steps < g.depths[0] ? ' sc-up' : '';
  const level = g.depths.length > 1 ? (r.steps === g.depths[0] ? 'deepest level' : 'one level up') : '';
  return html`<button type="button" class="sc sc-open ${cls.get(r.stage) ?? 'sc-s0'}${deep}" ${data}
    data-scp="${toHex(r.preimage)}" data-scs="${r.stage}" data-scl="${level}" data-sch="${r.hashes.join(' → ')}"
    data-sct="${r.txids[0]}" data-scn="${r.txids.length - 1}"
    aria-label="${what} ${k}, opened in ${r.stage}"></button>`;
}

/** One shared hover card for all cells: pointer, focus and tap open it, and it stays to copy from. */
function mountSecretCards(root: Element): void {
  root.querySelectorAll<HTMLElement>('.smap:not([data-sc-bound])').forEach(map => {
    map.dataset.scBound = '1';
    let pop: HTMLElement | null = null;
    let cur: Element | null = null;
    let hideAt = 0;

    const card = (): HTMLElement => {
      if (pop) return pop;
      pop = document.createElement('div');
      pop.className = 'scpop';
      pop.addEventListener('pointerenter', () => { hideAt = 0; });
      pop.addEventListener('pointerleave', () => hide());
      document.body.appendChild(pop);
      return pop;
    };
    const hide = () => { cur = null; pop?.classList.remove('on'); };

    const net = map.dataset.net ?? 'mainnet';
    const show = (el: HTMLElement) => {
      const d = el.dataset;
      if (!d.sck) return;
      cur = el;
      hideAt = 0;
      const p = card();
      const open = !!d.scp;
      mount(p, html`
        <div class="scpop-head"><strong>${d.sc}</strong> <span class="muted">${d.scw} ${d.sck}</span></div>
        <div class="scpop-grid">
          ${d.scc ? html`<div class="scpop-k">Commitment</div><div class="scpop-v mono">${d.scc}<span class="scpop-at">script byte ${fmtInt(Number(d.sco))}</span></div>` : ''}
          <div class="scpop-k">Secret</div>
          ${open
            ? html`<div class="scpop-v mono scpop-secret">${d.scp}<button class="copybtn" data-copy="${d.scp}" aria-label="Copy the secret">${icon.copy()}</button></div>`
            : html`<div class="scpop-v muted">never published, still secret</div>`}
        </div>
        ${open ? html`<div class="scpop-foot">Published in <strong>${d.scs}</strong>${d.scl ? `, ${d.scl}` : ''} by <a class="tlink" href="${route(net, 'tx/' + d.sct)}">${fit(d.sct ?? '')}</a>${Number(d.scn) > 0 ? ` and ${fmtInt(Number(d.scn))} more` : ''}${d.sch ? html`<span class="scpop-chain">${d.scp ? fit(d.scp) : ''} → ${d.sch} → ${d.scc ? fit(d.scc) : ''}</span>` : ''}</div>` : ''}`);
      p.classList.add('on');
      const r = el.getBoundingClientRect();
      const w = Math.min(p.offsetWidth, innerWidth - 20), hgt = p.offsetHeight;
      let x = r.left + r.width / 2 - w / 2;
      x = Math.max(10, Math.min(x, innerWidth - w - 10));
      const above = r.top - hgt - 10 > 8;
      p.style.left = `${x + scrollX}px`;
      p.style.top = `${(above ? r.top - hgt - 10 : r.bottom + 10) + scrollY}px`;
    };

    const at = (e: Event) => (e.target as Element).closest<HTMLElement>('.sc[data-sck]');
    map.addEventListener('pointerover', e => { const el = at(e); if (el && el !== cur) show(el); });
    map.addEventListener('pointerleave', () => {
      // leaving the grid only arms the hide: the pointer may be on its way into the card
      hideAt = Date.now();
      setTimeout(() => { if (hideAt) hide(); }, 180);
    });
    map.addEventListener('focusin', e => { const el = at(e); if (el) show(el); });
    map.addEventListener('click', e => { const el = at(e); if (el) { e.preventDefault(); if (cur === el) hide(); else show(el); } });
    addEventListener('scroll', hide, { passive: true });
    document.addEventListener('click', e => { if (cur && !at(e) && !pop?.contains(e.target as Node)) hide(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') hide(); });
  });
}
enhancers.push(root => mountSecretCards(root));

/** A figure that is read off this lock rather than part of the wording: set apart from the prose. */
const val = (x: string | number): Html => html`<span class="val">${typeof x === 'number' ? fmtInt(x) : x}</span>`;

/** What is left of the lock, in one or two short lines. */
function note(lock: LockInfo, gs: SecretGroup[], spends: number): Html {
  const table = gs.find(g => g.kind === 'table' && g.depths.length > 1);
  const t = secretTally(gs);
  if (!spends) {
    const c = lock.template?.config;
    const per = c ? c.t.reduce((a, b) => a + b, 0) + c.stages.length : lock.qsb ? lock.qsb.rounds.reduce((a, r) => a + r.signed, 0) : 0;
    return html`<p class="smap-note">All ${val(t.n)} still closed. A spending transaction opens ${per ? val(per) : 'a few'} of them, once.</p>`;
  }
  return html`<p class="smap-note">
    ${val(t.n - t.open)} of ${val(t.n)} never published.
    ${table ? 'One table at two depths: an entry’s upper secret is SHA-256 of its deeper one. ' : ''}
    ${t.reused ? html`<strong>Two spending transactions opened the same entries: these one-time secrets have been used twice.</strong>` : ''}
  </p>`;
}

export interface SecretsPanelOpts {
  net: string;
  lock: LockInfo;
  script: Bytes;
  /** every spend of this lock, in chain order */
  spends: { txid: string; a: SpendAnalysis }[];
}

/**
 * The whole panel, or nothing at all when the lock commits to no table the explorer can read
 * (an unrecognised hash lock).
 */
export function secretsPanel(o: SecretsPanelOpts): Html {
  const gs = secretGroups(o.lock, o.script, o.spends);
  if (!gs.length) return html``;
  const t = secretTally(gs);
  const cls = stageClasses(gs);
  // --cols rides on the group, not the grid: the menus row is shared out by it too, so a cell
  // is the same size in a 12-entry menu as in a 16-entry one.
  const grid = (g: SecretGroup) => html`<div class="smap-g${g.kind === 'menu' ? ' smap-menu' : ''}" style="--cols:${cols(g.n)}">
    <div class="smap-head"><strong>${g.label}</strong><span class="muted">${g.open.size ? html`${val(g.open.size)} of ${val(g.n)} opened` : html`${val(g.n)} closed`}</span></div>
    <div class="smap-grid">${Array.from({ length: g.n }, (_, k) => cell(g, k, cls))}</div>
  </div>`;
  // the table (or tables) first and full width: it holds the secrets that matter. The per-stage
  // menus are a handful of entries each, so they sit together on one row underneath.
  const tables = gs.filter(g => g.kind === 'table');
  const menus = gs.filter(g => g.kind === 'menu');
  // header bar, grids, caption: one column, legend beside the count
  return html`<div class="smap" data-net="${o.net}">
    <div class="smap-bar">
      <div class="smap-sum"><span class="smap-big">${fmtInt(t.open)}</span> of ${val(t.n)} one-time secrets published${o.spends.length ? '' : ': this locking script has never been spent'}</div>
      <div class="smap-legend">
        ${[...cls].map(([stage, c]) => html`<span class="smap-key"><i class="sc sc-open ${c}${shallow(gs, stage) ? ' sc-up' : ''}"></i>${cap(stage)}${shallow(gs, stage) ? ' (one level up)' : ''}</span>`)}
        <span class="smap-key"><i class="sc"></i>still secret</span>
      </div>
    </div>
    <div class="smap-grids">
      ${tables.length ? html`<div class="smap-tables">${tables.map(grid)}</div>` : ''}
      ${menus.length ? html`<div class="smap-menus">${menus.map(grid)}</div>` : ''}
    </div>
    ${note(o.lock, gs, o.spends.length)}
  </div>`;
}
