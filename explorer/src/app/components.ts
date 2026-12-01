// Shared view pieces.

import type { Bytes } from '../lib/bytes.ts';
import { toHex } from '../lib/bytes.ts';
import { opName, tokenize } from '../btc/script.ts';
import type { Level, LockInfo, Verdict } from '../pq/classify.ts';
import { tokenRoles } from '../pq/analyze.ts';
import { sectionName, sectionNote, versionLabel } from '../pq/templates.ts';
import type { Html } from './html.ts';
import { html } from './html.ts';
import { fmtBtc, fmtInt, short, timeAgo } from './format.ts';
import { usdSpan } from './pricing.ts';
import { route } from './state.ts';
import { encodeLockAddress } from '../pq/lockaddr.ts';
import type { LockFamily } from '../pq/lockaddr.ts';

const LEVEL_ICON: Record<Level, string> = { critical: '✖', warn: '▲', info: 'ℹ', ok: '✔' };

export const badge = (text: string, cls = ''): Html => html`<span class="badge ${cls}">${text}</span>`;

/** The lock's scheme: 'PQB'. A lock built with an earlier PQB script says so, nothing more. */
export function lockBadgeText(lock: LockInfo): string {
  return lock.template ? versionLabel(lock.template.version) : lock.label;
}

export function familyBadge(lock: LockInfo): Html {
  const cls = lock.family === 'pqb' ? 'b-pq' : lock.family === 'qsb' ? 'b-qsb' : 'b-heur';
  return badge(lockBadgeText(lock), cls);
}

export function verdicts(vs: Verdict[]): Html {
  const order: Level[] = ['critical', 'warn', 'ok', 'info'];
  const sorted = [...vs].sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  return html`<ul class="verdicts">${sorted.map(v => html`
    <li class="v-${v.level}"><span class="v-icon" aria-hidden="true">${LEVEL_ICON[v.level]}</span>
      <div><div class="v-title">${v.title}</div><div class="v-detail">${v.detail}</div></div></li>`)}</ul>`;
}

export function copyable(text: string, shown?: string): Html {
  return html`<span class="copyable mono" data-copy="${text}" title="Click to copy">${shown ?? text}</span>`;
}

/**
 * A value printed whole, wrapping rather than cut short (`overflow-wrap: anywhere`; an ellipsis
 * needs nowrap, which makes the box overflow its card).
 */
export function fit(v: string): Html {
  return html`<span class="idv mono">${v}</span>`;
}

/** A hash that copies its full value on click or tap. */
export const hx = (full: string): Html => html`<span class="copyable" data-copy="${full}" title="${full} (click to copy)">${fit(full)}</span>`;

export const txLink = (net: string, txid: string): Html => html`<a class="tlink" href="${route(net, 'tx/' + txid)}">${fit(txid)}</a>`;
/** A shortened txid for dense lists (full on hover); `txLink` is for where the id is the subject. */
export const txRef = (net: string, txid: string): Html => html`<a class="tlink idref" href="${route(net, 'tx/' + txid)}" title="${txid}">${short(txid, 10)}</a>`;
/** A lock's address (pqb1… for PQB, qsb1… for QSB). `family` picks the prefix and type character. */
export const lockAddr = (net: string, id: string, family: LockFamily | string = 'pqb'): string => encodeLockAddress(id, net, (['pqb', 'qsb', 'hashlock'].includes(family) ? family : 'hashlock') as LockFamily);
export const lockHref = (net: string, id: string, family: LockFamily | string = 'pqb'): string => route(net, 'address/' + lockAddr(net, id, family));
export const lockLink = (net: string, id: string, family: LockFamily | string = 'pqb'): Html => html`<a class="tlink" href="${lockHref(net, id, family)}">${fit(lockAddr(net, id, family))}</a>`;
export const blockLink = (net: string, h: number | string, label?: string): Html => html`<a href="${route(net, 'block/' + h)}">${label ?? (typeof h === 'number' ? fmtInt(h) : fit(h))}</a>`;

/** Hex that folds: short by default, click to expand. */
export function hexBlob(b: Bytes | string, keep = 32): Html {
  const h = typeof b === 'string' ? b : toHex(b);
  if (h.length <= keep * 2) return html`<span class="mono hex">${h}</span>`;
  return html`<details class="hexfold"><summary class="mono hex">${h.slice(0, keep)}…${h.slice(-16)} <span class="muted">(${fmtInt(h.length / 2)} bytes)</span></summary><div class="mono hex wrap">${h}</div></details>`;
}

/** A DER-shaped digest, with its structural bytes coloured: 30 len 02 lenR R 02 lenS S hashtype. */
export function derView(d: Bytes): Html {
  const h = (i: number, j: number) => toHex(d.subarray(i, j));
  if (d.length < 9 || d[0] !== 0x30) return html`<span class="mono">${toHex(d)}</span>`;
  const lenR = d[3];
  const sPos = 4 + lenR;
  if (sPos + 2 > d.length) return html`<span class="mono">${toHex(d)}</span>`;
  const lenS = d[sPos + 1];
  return html`<span class="mono der"><span class="d-tag" title="SEQUENCE">${h(0, 1)}</span><span class="d-len" title="total length">${h(1, 2)}</span><span class="d-tag" title="INTEGER">${h(2, 3)}</span><span class="d-len" title="length of r">${h(3, 4)}</span><span class="d-r" title="r">${h(4, sPos)}</span><span class="d-tag" title="INTEGER">${h(sPos, sPos + 1)}</span><span class="d-len" title="length of s">${h(sPos + 1, sPos + 2)}</span><span class="d-s" title="s">${h(sPos + 2, sPos + 2 + lenS)}</span><span class="d-ht" title="sighash flag">${h(sPos + 2 + lenS, d.length)}</span></span>`;
}

export function kv(rows: [string, Html | string | number | null | undefined][]): Html {
  return html`<dl class="kv">${rows.filter(r => r[1] !== null && r[1] !== undefined && r[1] !== '').map(([k, v]) => html`<dt>${k}</dt><dd data-k="${k}">${v}</dd>`)}</dl>`;
}

/** A skeleton of the page to come; `what` is for screen readers. */
export const loading = (what = 'Loading'): Html => html`<div class="skel" role="status" aria-live="polite" aria-label="${what}">
  <div class="skel-head"><span class="skel-l" style="width:min(18rem,55%);height:1.5rem"></span><span class="skel-l" style="width:min(26rem,80%)"></span></div>
  <div class="skel-stats">${[0, 1, 2, 3].map(() => html`<span class="skel-box"></span>`)}</div>
  <div class="skel-rows">${[0, 1, 2, 3, 4].map(i => html`<span class="skel-l" style="width:${[92, 74, 86, 61, 80][i]}%"></span>`)}</div>
</div>`;
export const errorBox = (e: unknown): Html => html`<div class="error-box"><strong>Could not load this.</strong> ${e instanceof Error ? e.message : String(e)}</div>`;

/** Section map: one bar, segments proportional to bytes, labelled. */
export function sectionBar(lock: LockInfo, script: Bytes): Html {
  const tm = lock.template;
  let secs: { name: string; start: number; bytes: number; note: string }[] = [];
  if (tm) secs = tm.template.sections.map(s => ({ name: sectionName(s), start: s.start, bytes: s.bytes, note: sectionNote(s, tm.template) }));
  else if (lock.qsb) {
    const t = tokenize(script);
    const q = lock.qsb;
    const at = (i: number) => (i < t.length ? t[i].off : script.length);
    secs.push({ name: 'pinning', start: 0, bytes: at(6), note: `A hard-coded signature checked against a key the spender supplies, so the key is the one recovered from this transaction’s digest. Its ${q.pinHash} is then the pinning puzzle: it must parse as a DER signature.` });
    for (const r of q.rounds) {
      secs.push({ name: `round ${r.r} table`, start: at(r.commitStart), bytes: at(r.sigNonceIndex) - at(r.commitStart), note: `${r.n} HASH160 commitments and ${r.n} 9-byte dummy signatures. Checking a dummy makes FindAndDelete remove it from the hashed script, so the choice of entries changes the transaction digest.` });
      secs.push({ name: `round ${r.r}`, start: at(r.sigNonceIndex), bytes: at(r.endIndex + 1) - at(r.sigNonceIndex), note: `${r.signed} signed selections (open a commitment) + ${r.bonus} bonus (FindAndDelete only), a puzzle, and ${r.endsVerify ? 'OP_CHECKMULTISIGVERIFY' : 'OP_CHECKMULTISIG, whose result is left on the stack'}.` });
    }
  }
  if (!secs.length) return html``;
  const total = lock.bytes;
  const pct = (b: number) => { const v = (b / total) * 100; return v < 1 ? '<1%' : `${Math.round(v)}%`; };
  const name = (x: string) => x.charAt(0).toUpperCase() + x.slice(1);
  // one thin bar to show proportions, then a card per section saying what it is
  return html`<div class="sb">
    <div class="sb-bar" role="button" tabindex="0" aria-expanded="false" aria-label="Locking script sections by size. Activate to explain each part." title="Click to explain each part">${secs.map((x, i) => html`<i class="sb-seg sb-c${i % 6}" data-sb="${i}" style="flex:${Math.max(x.bytes, total / 120)}" title="${name(x.name)} · ${fmtInt(x.bytes)} B"></i>`)}</div>
    <div class="sb-scale"><span>byte 0</span><span>${fmtInt(total)} bytes</span></div>
    <p class="sb-hint small muted"><span class="sb-hint-show">Click the bar to see what each part does</span><span class="sb-hint-hide">Click the bar again to hide the explanations</span></p>
    <div class="sb-cards" hidden>${secs.map((x, i) => html`<div class="sb-card" data-sb="${i}" tabindex="0">
      <div class="sb-head"><i class="sb-dot sb-c${i % 6}"></i><strong>${name(x.name)}</strong><span class="sb-share">${pct(x.bytes)}</span></div>
      <div class="sb-meta mono">${fmtInt(x.bytes)} B · bytes ${fmtInt(x.start)}–${fmtInt(x.start + x.bytes - 1)}</div>
      <p class="sb-note">${x.note}</p>
    </div>`)}</div>
  </div>`;
}

/** Disassembly of a lock with the role of every token, grouped by section. */
export function disasm(lock: LockInfo, script: Bytes): Html {
  const toks = tokenize(script);
  const { role, ctx, slot } = tokenRoles(lock, toks);
  const groups: { ctx: string; rows: Html[] }[] = [];
  toks.forEach((t, i) => {
    const c = ctx[i] || 'script';
    if (!groups.length || groups[groups.length - 1].ctx !== c) groups.push({ ctx: c, rows: [] });
    const data = t.data && t.op !== 0 ? toHex(t.data) : '';
    groups[groups.length - 1].rows.push(html`<tr><td class="num">${t.off}</td><td class="mono op">${opName(t.op)}</td><td class="mono hex">${data.length > 48 ? data.slice(0, 44) + '…' : data}</td><td class="role">${role[i]}${slot[i] && !role[i].includes(slot[i]) ? html` <span class="muted">${slot[i]}</span>` : ''}</td></tr>`);
  });
  return html`<div class="disasm">${groups.map((g, gi) => html`<details ${g.rows.length <= 60 ? 'open' : ''}><summary>${g.ctx} <span class="muted">${g.rows.length} instruction${g.rows.length === 1 ? '' : 's'}</span></summary><table class="tbl compact"><thead><tr><th>byte</th><th>instruction</th><th>data</th><th>role</th></tr></thead><tbody>${g.rows}</tbody></table></details>`)}</div>`;
}

// ── UX building blocks ─────────────────────────────────────────────────────────────────────

/** The security review: a folded summary line that opens to the full list, problems first. */
export function health(vs: Verdict[], opts: { openAll?: boolean } = {}): Html {
  const bad = vs.filter(v => v.level === 'critical' || v.level === 'warn');
  const good = vs.filter(v => v.level === 'ok');
  const item = (v: Verdict) => html`<li class="v-${v.level}"><span class="v-icon" aria-hidden="true">${LEVEL_ICON[v.level]}</span>
    <div><div class="v-title">${v.title}</div><div class="v-detail">${v.detail}</div></div></li>`;
  return html`<details class="health" ${opts.openAll ? 'open' : ''}><summary class="health-bar">
      ${bad.length ? html`<span class="hb hb-bad">${bad.length} issue${bad.length === 1 ? '' : 's'}</span>` : html`<span class="hb hb-ok">no issues</span>`}
      <span class="hb hb-pass">✔ ${good.length} checks passed</span>
      <span class="health-open">details</span>
    </summary>
    <ul class="verdicts">${[...bad, ...good].map(item)}</ul></details>`;
}

/** The security review as a tab of its own, opened, with the number of issues on the tab. */
export function reviewTab(vs: Verdict[]): Tab {
  const bad = vs.filter(v => v.level === 'critical' || v.level === 'warn').length;
  return { key: 'review', label: 'Security review', content: health(vs, { openAll: true }) };
}

export interface Tab { key: string; label: string; content: Html }

/** Tabs; switching is handled globally in main.ts (data-tab-group / data-tab). */
export function tabs(group: string, items: Tab[], active = items[0]?.key): Html {
  return html`<div class="tabs" data-tabs="${group}">
    <div class="tab-bar" role="tablist">${items.map(t => html`<button class="tab ${t.key === active ? 'active' : ''}" role="tab" aria-selected="${t.key === active ? 'true' : 'false'}" data-tab-group="${group}" data-tab="${t.key}">${t.label}</button>`)}</div>
    ${items.map(t => html`<div class="tab-panel" role="tabpanel" data-panel-group="${group}" data-panel="${t.key}" ${t.key === active ? '' : 'hidden'}>${t.content}</div>`)}
  </div>`;
}

/** Switch a tab group programmatically (e.g. "open the debugger at step n"). */
export function showTab(group: string, key: string): void {
  document.querySelectorAll(`[data-tab-group="${CSS.escape(group)}"]`).forEach(b => {
    const on = (b as HTMLElement).dataset.tab === key;
    b.classList.toggle('active', on);
    b.setAttribute('aria-selected', on ? 'true' : 'false');
    // on a phone the bar scrolls sideways: bring the chosen tab into view
    if (on && b.parentElement && b.parentElement.scrollWidth > b.parentElement.clientWidth) (b as HTMLElement).scrollIntoView({ block: 'nearest', inline: 'nearest' });
  });
  document.querySelectorAll(`[data-panel-group="${CSS.escape(group)}"]`).forEach(p => {
    (p as HTMLElement).hidden = (p as HTMLElement).dataset.panel !== key;
  });
  document.dispatchEvent(new CustomEvent('pq:tab', { detail: { group, key } }));
}

export const stat = (label: Html | string, value: Html | string, sub?: Html | string, cls = ''): Html =>
  html`<div class="stat ${cls}"><div class="stat-label">${label}</div><div class="stat-value">${value}</div>${sub ? html`<div class="stat-sub">${sub}</div>` : ''}</div>`;

export interface StepItem { title: string; sub: string; state: 'ok' | 'warn' | 'bad' | 'idle'; detail?: string; href?: string }

/** A horizontal sequence of stages with a status each. */
export function steps(items: StepItem[]): Html {
  const icon = { ok: '✔', warn: '!', bad: '✖', idle: '•' };
  // the arrows are items of their own between the cards, so the layout centres them in the gap
  return html`<ol class="steps">${items.map((s, i) => html`${i ? html`<li class="step-arrow" aria-hidden="true">→</li>` : ''}<li class="step step-${s.state}">
    ${s.state === 'warn' && s.detail ? html`<button type="button" class="step-dot has-tip" data-tip="${s.detail}" aria-label="Why">${icon[s.state]}</button>` : html`<div class="step-dot">${icon[s.state]}</div>`}
    <div class="step-body"><div class="step-title">${s.href ? html`<a href="${s.href}">${s.title}</a>` : s.title}</div><div class="step-sub">${s.sub}</div></div></li>`)}</ol>`;
}

/** "0.00010000 BTC $8.43": every bitcoin amount shows its dollar value too. */
export function btc(sats: number, opts: { unit?: boolean } = {}): Html {
  return html`<span class="amt">${fmtBtc(sats)}${opts.unit === false ? '' : html` <span class="amt-unit">BTC</span>`} ${usdSpan(sats)}</span>`;
}

/** An address page's transaction list: newest first, with the net change to this address. */
export interface AddrTx {
  txid: string;
  confirmed: boolean;
  height?: number;
  time?: number;
  /** paid to this address or lock, and spent from it, in this transaction */
  received: number;
  sent: number;
  fee?: number;
  vsize?: number;
  tag?: Html;
}

export function addrTxList(net: string, rows: AddrTx[]): Html {
  if (!rows.length) return html`<p class="muted">No transactions.</p>`;
  return html`<ol class="atx">${rows.map(r => {
    const delta = r.received - r.sent;
    const rate = r.fee !== undefined && r.vsize ? `${(r.fee / r.vsize).toFixed(2)} sat/vB` : '';
    return html`<li class="atx-row">
      <div class="atx-main"><a class="tlink atx-id" href="${route(net, 'tx/' + r.txid)}">${fit(r.txid)}</a>${r.tag ?? ''}</div>
      <div class="atx-amt ${delta < 0 ? 'neg' : 'pos'}">${delta < 0 ? '−' : '+'}${btc(Math.abs(delta))}</div>
      <div class="atx-when">${r.confirmed && r.height !== undefined
        ? html`${blockLink(net, r.height)}${r.time ? html` <span class="muted">· ${timeAgo(r.time)}</span>` : ''}`
        : html`<span class="badge b-warn">unconfirmed</span>`}</div>
      <div class="atx-meta">${r.vsize ? html`${fmtInt(r.vsize)} vB` : ''}${rate ? html` · ${rate}` : ''}</div>
    </li>`;
  })}</ol>`;
}

/** Short id with a copy button. */
export function idChip(full: string): Html {
  return html`<span class="idchip">${fit(full)}<button class="copybtn" data-copy="${full}" title="Copy" aria-label="Copy ${full}">⧉</button></span>`;
}
