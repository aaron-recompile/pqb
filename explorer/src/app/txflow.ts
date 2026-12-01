// The transaction as a flow diagram, like mempool.space's: every input on the left, every
// output (and the fee) on the right, band widths proportional to value, all passing through the
// transaction in the middle. Post-quantum locks are highlighted; every band links somewhere.
//
// Dim stubs at the edges stand for the neighbouring transactions (where an input came from, what
// later spent an output); unspent outputs get none. Every piece is a chevron slab, and both sides
// of the middle are cut from one chevron so they interlock.

import type { Html } from './html.ts';
import { html } from './html.ts';
import { fmtBtc, short } from './format.ts';
import { usdOf } from './pricing.ts';

/** The transaction one hop out: where this output came from, or where it went. */
export interface FlowHop {
  title: string;          // the whole of it, for the tooltip: this stub carries no text
  href?: string;
}

export interface FlowItem {
  label: string;          // address, lock label, "coinbase", "fee"
  value: number;          // sats
  href?: string;
  kind: 'pq' | 'plain' | 'fee' | 'more';
  sub?: string;
  hop?: FlowHop;          // omitted for a coinbase input, the fee, an unspent output, a collapsed row
}

const PAD = 8, GAP = 6, MAXROWS = 12;
// the connector stub: how long it is, how wide the seam is where its point sits inside the
// band's notch, and how far the caption keeps clear of it
const CONN = 54, SEAM = 3, CONNPAD = 12;
/** How far the outputs reach back over the inputs, so no hairline shows along the joint. */
const MIDOVER = 1.5;
/** The stub sits at the frame edge; the caption goes between it and the band it describes. */
const STUBPAD = 8, CAPPAD = 14;
/** The colour of each kind of band, for the flat fill the connector stubs use. */
const COLOR: Record<FlowItem['kind'], string> = { pq: '#678BFF', plain: '#AEB8E6', fee: '#f5b041', more: '#AEB8E6' };
/** Chevron depth: at most 45 degrees and at most `max`, so a stub keeps a flat middle. */
const chev = (thickness: number, max = 12) => Math.min(max, Math.max(1.5, thickness / 2));

function collapse(items: FlowItem[]): FlowItem[] {
  if (items.length <= MAXROWS) return items;
  const keep = items.slice(0, MAXROWS - 1);
  const rest = items.slice(MAXROWS - 1);
  return [...keep, { label: `${rest.length} more`, value: rest.reduce((a, x) => a + x.value, 0), kind: 'more' }];
}

/** Nudge captions apart (never the bands) when small rows sit too close, keeping their order. */
function spread(ys: number[], gap: number, lo: number, hi: number): number[] {
  const out = ys.slice();
  for (let i = 0; i < out.length; i++) out[i] = Math.max(out[i], i ? out[i - 1] + gap : lo);
  for (let i = out.length - 1; i >= 0; i--) out[i] = Math.min(out[i], i + 1 < out.length ? out[i + 1] - gap : hi);
  return out;
}

/** Heights proportional to value, with a floor so tiny amounts stay visible. */
function heights(items: FlowItem[], total: number, avail: number): number[] {
  const min = 3;
  let h = items.map(i => Math.max(min, (i.value / Math.max(1, total)) * avail));
  const sum = h.reduce((a, b) => a + b, 0);
  if (sum > avail) h = h.map(x => Math.max(min, x * (avail / sum)));
  return h;
}

export function txFlow(ins: FlowItem[], outs: FlowItem[]): Html {
  // Wide with captions; narrow without (the addresses are in the list underneath anyway).
  const hops = [...ins, ...outs].some(i => i.hop);
  return html`${diagram(ins, outs, { W: 1160, LABEL: hops ? 320 : 270, labels: true, hops, id: 'tf', cls: 'txflow-wrap' })}${diagram(ins, outs, { W: 360, LABEL: hops ? 44 : 14, labels: false, hops, id: 'tfc', cls: 'txflow-wrap txflow-c' })}`;
}

function diagram(ins: FlowItem[], outs: FlowItem[], o: { W: number; LABEL: number; labels: boolean; hops: boolean; id: string; cls: string }): Html {
  const { W, LABEL } = o;
  const L = collapse(ins), R = collapse(outs);
  const rows = Math.max(L.length, R.length);
  // Measure the caption gutter before the height: a long address goes on two lines, a point
  // smaller, rather than being cut short.
  const connsOn0 = o.hops && [...L, ...R].some(i => i.hop);
  const conn0 = o.labels ? CONN : 30, pad0 = o.labels ? STUBPAD : 4;
  const gutter = Math.max(40, Math.min(LABEL - CAPPAD - (connsOn0 ? pad0 + conn0 + CAPPAD : 0),
    (W - LABEL - CAPPAD) - (connsOn0 ? pad0 + conn0 + CAPPAD : 0)));
  const oneLine = Math.floor(gutter / 7.4), twoLine = Math.floor(gutter / 6.55);
  /** One line if it fits, otherwise two halves at the smaller size. */
  const capLines = (t: string, sub?: string): string[] => {
    // leave room on the last line for its trailing tag
    const extra = sub ? sub.length + 2 : 0;
    if (t.length + extra <= oneLine) return [t];
    const h = Math.min(t.length, Math.ceil((t.length + extra) / 2));
    return [clip(t.slice(0, h), twoLine), clip(t.slice(h), Math.max(8, twoLine - extra))];
  };
  const linesL = L.map(i => capLines(i.label, i.sub).length), linesR = R.map(i => capLines(i.label, i.sub).length);
  const tall = o.labels && Math.max(...linesL, ...linesR) > 1;
  const pitch = o.labels ? (tall ? 52 : 34) : 26;
  const H = o.labels ? Math.min(tall ? 680 : 560, Math.max(170, rows * pitch)) : Math.min(260, Math.max(120, rows * pitch));
  const total = Math.max(L.reduce((a, x) => a + x.value, 0), R.reduce((a, x) => a + x.value, 0), 1);
  const band = H - PAD * 2 - GAP * (rows - 1);
  const hL = heights(L, total, band), hR = heights(R, total, band);
  // left/right stacks, spread over the full height with gaps; the middle column has no gaps
  const place = (hs: number[]) => {
    const used = hs.reduce((a, b) => a + b, 0) + GAP * (hs.length - 1);
    let y = (H - used) / 2;
    return hs.map(h => { const r = [y, y + h]; y += h + GAP; return r; });
  };
  const pl = place(hL), pr = place(hR);
  const midH = Math.max(hL.reduce((a, b) => a + b, 0), hR.reduce((a, b) => a + b, 0));
  const my0 = (H - midH) / 2;
  const xL = LABEL, xR = W - LABEL, xM = W / 2;
  const cmax = o.labels ? 12 : 7;        // chevron depth cap: the narrow cut has less room for it
  // The joint. One chevron is cut across the whole middle column: widest at the half-height,
  // back to nothing at the top and bottom. Every input's inner edge and every output's inner
  // edge is its own slice of that same line, which is what makes the two halves interlock
  // however differently the two sides happen to be divided up.
  const yc = my0 + midH / 2, half = Math.max(1, midH / 2);
  const cutD = Math.min(30, Math.max(8, midH * 0.1));
  const baseIn = xM - cutD / 2, baseOut = baseIn - MIDOVER;
  const cutAt = (y: number, base: number) => base + cutD * (1 - Math.min(1, Math.abs(y - yc) / half));
  /** The vertex, when this band is the one the chevron's tip falls inside. */
  const apex = (y0: number, y1: number, base: number) => (y0 < yc && yc < y1 ? ` L${base + cutD},${yc}` : '');
  /** A straight-sided chevron slab: notch on the left edge, point of the same cut on the right. */
  const slab = (x0: number, x1: number, y0: number, y1: number) => {
    const pt = chev(y1 - y0, cmax), m = (y0 + y1) / 2;
    return `M${x0},${y0} L${x1 - pt},${y0} L${x1},${m} L${x1 - pt},${y1} L${x0},${y1} L${x0 + pt},${m} Z`;
  };
  // stubs at the frame edge, then captions, then bands
  const connsOn = connsOn0, conn = conn0, pad = pad0;
  const stubL0 = pad, stubL1 = pad + conn;
  const stubR1 = W - pad, stubR0 = stubR1 - conn;
  const labelL = xL - CAPPAD, labelR = xR + CAPPAD;
  // in the middle the bands stack edge to edge, with a hairline between them
  const stackMid = (hs: number[], sum: number) => {
    const gaps = 1.5 * Math.max(0, hs.length - 1), k = (midH - gaps) / Math.max(1, sum);
    let y = my0;
    return hs.map(h => { const r = [y, y + h * k]; y += h * k + 1.5; return r; });
  };
  const mL = stackMid(hL, hL.reduce((a, b) => a + b, 0)), mR = stackMid(hR, hR.reduce((a, b) => a + b, 0));
  /** An input: notch at its outer edge, and its slice of the middle chevron at the inner one. */
  const inBand = (a0: number, a1: number, b0: number, b1: number) => {
    const c = (xL + xM) / 2, pt = chev(a1 - a0, cmax), am = (a0 + a1) / 2;
    return `M${xL},${a0} C${c},${a0} ${c},${b0} ${cutAt(b0, baseIn)},${b0}${apex(b0, b1, baseIn)}`
      + ` L${cutAt(b1, baseIn)},${b1} C${c},${b1} ${c},${a1} ${xL},${a1} L${xL + pt},${am} Z`;
  };
  /** An output: its slice of the same chevron at the inner edge, a point at the outer one. */
  const outBand = (a0: number, a1: number, b0: number, b1: number) => {
    const c = (xM + xR) / 2, pt = chev(b1 - b0, cmax), bm = (b0 + b1) / 2;
    return `M${cutAt(a0, baseOut)},${a0} C${c},${a0} ${c},${b0} ${xR - pt},${b0} L${xR},${bm} L${xR - pt},${b1}`
      + ` C${c},${b1} ${c},${a1} ${cutAt(a1, baseOut)},${a1}${apex(a0, a1, baseOut)} Z`;
  };
  // `y` is the band, `ly` its caption (the same unless rows are too tight)
  const capGap = (n: number[]) => 16 + 14 * Math.max(1, ...n, 1);
  const lyL = spread(L.map((_, i) => (pl[i][0] + pl[i][1]) / 2), capGap(linesL), 17 + (Math.max(...linesL, 1) - 1) * 14, H - 17);
  const lyR = spread(R.map((_, i) => (pr[i][0] + pr[i][1]) / 2), capGap(linesR), 17 + (Math.max(...linesR, 1) - 1) * 14, H - 17);
  const inBands = L.map((it, i) => ({ it, p: inBand(pl[i][0], pl[i][1], mL[i][0], mL[i][1]), ly: lyL[i], r: pl[i] }));
  const outBands = R.map((it, i) => ({ it, p: outBand(mR[i][0], mR[i][1], pr[i][0], pr[i][1]), ly: lyR[i], r: pr[i] }));
  const amount = (it: FlowItem) => (it.kind === 'more' ? '' : `${fmtBtc(it.value)} BTC${usdOf(it.value) ? '  ·  ' + usdOf(it.value) : ''}`);
  const text = (it: FlowItem, x: number, y: number, anchor: 'start' | 'end') => {
    const ls = capLines(it.label, it.sub), two = ls.length > 1, top = y - 3 - (ls.length - 1) * 14;
    // One <text> with a <tspan> per line, so a double-click selects the whole address (main.ts).
    // No whitespace between the tspans: it would render.
    const lines = ls.map((l, k) => html`<tspan x="${x}"${k ? html` dy="14"` : ''}>${l}${k === ls.length - 1 && it.sub ? html`<tspan class="tf-sub">  ${it.sub}</tspan>` : ''}</tspan>`);
    return html`
    <text class="tf-label${two ? ' tf-label-sm' : ''}" y="${top}" text-anchor="${anchor}">${lines}</text>
    <text class="tf-value" x="${x}" y="${y + 13}" text-anchor="${anchor}"${it.kind === 'more' ? '' : html` data-usd-sats="${String(it.value)}" data-usd-pre="${fmtBtc(it.value)} BTC" data-usd-sep="  ·  "`}>${amount(it)}</text>`;
  };
  const fillOf = (it: FlowItem, side: 'in' | 'out') =>
    `url(#${o.id}-${it.kind === 'more' ? 'plain' : it.kind === 'fee' ? 'fee' : it.kind}-${it.kind === 'fee' ? 'out' : side})`;
  // The site's own `data-tip` hover card rather than an SVG <title>; newlines survive (pre-line).
  const tipOf = (it: FlowItem) => [it.label, it.sub, it.kind === 'more' ? '' : `${fmtBtc(it.value)} BTC`].filter(Boolean).join('\n');
  const tipAttrs = (it: FlowItem) => (it.kind === 'more' ? html`` : html` data-usd-sats="${String(it.value)}" data-usd-attr="tip" data-usd-pre="${tipOf(it)}" data-usd-sep="  ·  "`);
  const tipNow = (it: FlowItem) => (it.kind === 'more' || !usdOf(it.value) ? tipOf(it) : `${tipOf(it)}  ·  ${usdOf(it.value)}`);
  /** The neighbouring transaction, at the frame edge: cut like everything else, same thickness. */
  const hopEl = (b: { it: FlowItem; r: number[] }, side: 'in' | 'out') => {
    const hp = b.it.hop;
    if (!connsOn || !hp) return '';
    const d = side === 'in' ? slab(stubL0, stubL1, b.r[0], b.r[1]) : slab(stubR0, stubR1, b.r[0], b.r[1]);
    const body = html`<g class="tf-conn tf-${b.it.kind}" data-tip="${hp.title}"><path class="tf-connband" d="${d}" fill="${COLOR[b.it.kind]}"></path></g>`;
    return hp.href ? html`<a href="${hp.href}">${body}</a>` : body;
  };
  const bandEl = (b: { it: FlowItem; p: string; r: number[] }, side: 'in' | 'out') => {
    const body = html`<g class="tf-item tf-${b.it.kind}" data-tip="${tipNow(b.it)}"${tipAttrs(b.it)}><path class="tf-band tf-${side}" d="${b.p}" fill="${fillOf(b.it, side)}"></path></g>`;
    return b.it.href ? html`<a href="${b.it.href}">${body}</a>` : body;
  };
  // bands fade toward the middle but stay visible where they meet
  const grad = (id: string, color: string, flip: boolean, o = 0.62) => html`<linearGradient id="${id}" x1="${flip ? 1 : 0}" x2="${flip ? 0 : 1}"><stop offset="0" stop-color="${color}" stop-opacity="${o}"/><stop offset=".5" stop-color="${color}" stop-opacity="${o * 0.56}"/><stop offset="1" stop-color="${color}" stop-opacity="${o * 0.44}"/></linearGradient>`;
  const I = o.id;
  return html`<div class="${o.cls}"><svg class="txflow" viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Value flowing left to right: the transactions this value came from, this transaction's inputs, this transaction, its outputs, and the transactions that spent them">
    <defs>
      ${grad(`${I}-pq-in`, '#678BFF', false)}${grad(`${I}-pq-out`, '#678BFF', true)}
      ${grad(`${I}-plain-in`, '#AEB8E6', false, 0.38)}${grad(`${I}-plain-out`, '#AEB8E6', true, 0.38)}
      ${grad(`${I}-fee-out`, '#f5b041', true)}
    </defs>
    ${inBands.map(b => hopEl(b, 'in'))}
    ${outBands.map(b => hopEl(b, 'out'))}
    ${inBands.map(b => bandEl(b, 'in'))}
    ${outBands.map(b => bandEl(b, 'out'))}
    ${o.labels ? inBands.map(b => text(b.it, labelL, b.ly, 'end')) : ''}
    ${o.labels ? outBands.map(b => text(b.it, labelR, b.ly, 'start')) : ''}
  </svg></div>`;
}

const clip = (s: string, n: number) => (s.length > n ? short(s, Math.floor((n - 1) / 2)) : s);
