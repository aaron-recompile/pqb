// The debugger tab: a step-through over the whole execution of one spend.
//
// The page is built once and then painted in place. The slider, the buttons and the go-to box are
// never replaced, so dragging the slider works and stepping costs a few dozen nodes however long
// the spend is; only the step's own panels (the opcode, the stack, the window of script) are
// rewritten. What the panels say comes from tracelogic.ts, which reads the interpreter's trace.

import type { Bytes } from '../lib/bytes.ts';
import { toHex } from '../lib/bytes.ts';
import { opName } from '../btc/script.ts';
import type { SpendAnalysis } from '../pq/analyze.ts';
import type { Html } from './html.ts';
import { html, mount } from './html.ts';
import { fit, hx, showTab } from './components.ts';
import { fmtInt } from './format.ts';
import type { Go, SigInfo, StackView, StepInfo, TraceModel } from './tracelogic.ts';
import { altAt, buildModel, depthCurve, itemLabel, resolveGoto, scriptName, stackAt, stepInfo, target, words } from './tracelogic.ts';

export interface TraceState { key: string; m: TraceModel; i: number; hist: number[]; all: boolean; raf: number }
const traces = new Map<string, TraceState>();
const registry = new Map<string, SpendAnalysis>();

const GOS = new Set<string>(['first', 'prev', 'next', 'last', 'prev10', 'next10', 'sig', 'sigprev', 'open', 'openprev', 'stage', 'stageprev', 'spk', 'fail']);
const isGo = (s: string | undefined): s is Go => !!s && GOS.has(s);
const cap = (s: string): string => s.charAt(0).toUpperCase() + s.slice(1);
/** how many stack rows to show before "show all", and the most that "show all" draws */
const STACK_ROWS = 24, STACK_MAX = 500;
/** the lines of the locking script shown around the current one */
const WINDOW = 16, WINDOW_BEFORE = 5;

export function registerTrace(key: string, a: SpendAnalysis): void { registry.set(key, a); }

export const newTraceState = (key: string, a: SpendAnalysis): TraceState => ({ key, m: buildModel(a), i: 0, hist: [], all: false, raf: 0 });

function stateFor(key: string): TraceState | undefined {
  let st = traces.get(key);
  if (!st) {
    const a = registry.get(key);
    if (!a) return undefined;
    st = newTraceState(key, a);
    traces.set(key, st);
  }
  return st;
}

// The page ----------------------------------------------------------------------------------

const phaseClass = (name: string, k: number): string => (name === 'unlocking script' ? 'tr-cu' : `tr-c${k % 6}`);

/** The strip: the stages along the step axis, the stack's height as a curve over them, and the steps worth jumping to. */
function strip(m: TraceModel): Html {
  const last = Math.max(1, m.n - 1);
  const x = (i: number) => `${((i / last) * 100).toFixed(3)}%`;
  const pts = depthCurve(m.depth);
  const path = pts.length ? `M0,100 ${pts.map(([px, py]) => `L${(px * 1000).toFixed(1)},${(100 - py * 96).toFixed(1)}`).join(' ')} L1000,100 Z` : '';
  const peak = m.depth.reduce((p, d) => (d > p ? d : p), 0);
  return html`<div class="tr-strip" aria-hidden="true">
    ${m.phases.map((p, k) => {
      const l = Math.max(0, p.from - 0.5), r = Math.min(last, p.to + 0.5);
      return html`<i class="tr-seg ${phaseClass(p.name, k)}" style="left:${((l / last) * 100).toFixed(3)}%;width:${(((r - l) / last) * 100).toFixed(3)}%" title="${p.title}: steps ${fmtInt(p.from + 1)} to ${fmtInt(p.to + 1)}"></i>`;
    })}
    <svg class="tr-spark" viewBox="0 0 1000 100" preserveAspectRatio="none"><title>Stack height along the run, peaking at ${fmtInt(peak)} items</title><path d="${path}"/></svg>
    ${m.sig.map(i => html`<i class="tr-mk mk-sig" style="left:${x(i)}"></i>`)}
    ${m.openAt.map(i => html`<i class="tr-mk mk-open" style="left:${x(i)}"></i>`)}
    ${m.fail >= 0 ? html`<i class="tr-mk mk-fail" style="left:${x(m.fail)}"></i>` : ''}
  </div>`;
}

const jump = (key: string, go: string, label: string, title: string): Html =>
  html`<button type="button" data-tr="${key}" data-go="${go}" title="${title}" aria-label="${title}">${label}</button>`;

export function shell(key: string, m: TraceModel): Html {
  return html`<div class="tr-shell">
    <div class="tr-tl">
      ${strip(m)}
      <input type="range" class="tr-range" min="0" max="${m.n - 1}" value="0" data-trs="${key}" aria-label="Step">
    </div>
    <div class="tr-legend">
      ${m.phases.map((p, k) => html`<button type="button" class="tr-chip" data-tr="${key}" data-go="step" data-step="${p.from}" title="Go to the start of this stage (steps ${fmtInt(p.from + 1)} to ${fmtInt(p.to + 1)})"><i class="tr-dot ${phaseClass(p.name, k)}"></i>${p.title}</button>`)}
    </div>
    <p class="tr-key"><i class="tr-mk-i mk-sig"></i> signature check <i class="tr-mk-i mk-open"></i> secret opened ${m.fail >= 0 ? html`<i class="tr-mk-i mk-fail"></i> where it fails ` : ''}<span class="tr-fill"></span> stack height. Click or drag the strip to move.</p>
    <p class="tr-phase" data-trp="phase"></p>
    <div class="tr-controls">
      <div class="tr-step">
        <button type="button" data-tr="${key}" data-go="first" title="First step (Home)" aria-label="First step">⏮</button>
        <button type="button" data-tr="${key}" data-go="prev" title="Previous step (←)" aria-label="Previous step">◀</button>
        <button type="button" data-tr="${key}" data-go="next" title="Next step (→)" aria-label="Next step">▶</button>
        <button type="button" data-tr="${key}" data-go="last" title="Last step (End)" aria-label="Last step">⏭</button>
        <span class="tr-count mono" data-trp="count" aria-live="off"></span>
      </div>
      <div class="tr-goto">
        <label class="tr-gl">Go to <select data-trg-kind aria-label="What to go to"><option value="step">step</option><option value="lock">locking script byte</option><option value="unlock">unlocking script byte</option></select></label>
        <input type="text" inputmode="numeric" autocomplete="off" data-trg-n placeholder="number" aria-label="Number to go to" size="7">
        <button type="button" data-tr="${key}" data-go="goto">Go</button>
        <span class="tr-gomsg small muted" data-trp="gomsg" role="status"></span>
      </div>
    </div>
    <div class="tr-jumps">
      <span class="tr-jg"><span class="tr-jl">Signature check</span>${jump(key, 'sigprev', '‹', 'Previous signature check (Shift+S)')}${jump(key, 'sig', '›', 'Next signature check (S)')}</span>
      <span class="tr-jg"><span class="tr-jl">Secret opened</span>${jump(key, 'openprev', '‹', 'Previous secret opened (Shift+O)')}${jump(key, 'open', '›', 'Next secret opened (O)')}</span>
      <span class="tr-jg"><span class="tr-jl">Stage</span>${jump(key, 'stageprev', '‹', 'Start of this stage, then the one before (Shift+N)')}${jump(key, 'stage', '›', 'Start of the next stage (N)')}</span>
      <span class="tr-jg">${jump(key, 'spk', 'Locking script', 'First step of the locking script (L)')}${m.fail >= 0 ? jump(key, 'fail', 'Where it fails', 'The step where the spending transaction fails (F)') : ''}${jump(key, 'back', 'Back', 'Return to where you were before the last jump (B)')}</span>
    </div>
    <p class="tr-keys small muted"><kbd>←</kbd> <kbd>→</kbd> step · <kbd>Shift</kbd>+arrow 10 steps · <kbd>S</kbd> signature check · <kbd>O</kbd> secret opened · <kbd>N</kbd> stage · <kbd>L</kbd> locking script · <kbd>B</kbd> back · <kbd>G</kbd> go to (add <kbd>Shift</kbd> for the previous one)</p>
    <div class="tr-grid">
      <div class="tr-op" data-trp="op"></div>
      <div class="tr-stackbox">
        <div class="tr-sh" data-trp="stackhead"></div>
        <div class="tr-gone" data-trp="gone"></div>
        <ol class="stack" data-trp="stack"></ol>
        <div class="tr-more" data-trp="more"></div>
        <div class="tr-alt" data-trp="alt"></div>
      </div>
      <div class="tr-win" data-trp="win"></div>
    </div>
  </div>`;
}

// The step's panels --------------------------------------------------------------------------

function sigBox(si: SigInfo): Html {
  const shown = si.checks.slice(0, 12);
  return html`<div class="tr-sig tr-lv-${si.level}">
    <div class="tr-sig-title">Signature check <span class="muted">· ${si.title}</span></div>
    <ul class="tr-lines">${si.lines.map(l => html`<li>${l}</li>`)}</ul>
    ${si.digest ? html`<div class="tr-digest"><span class="muted">Transaction digest</span> ${fit(toHex(si.digest))}</div>` : ''}
    ${si.checks.length > 1 ? html`<div class="tr-checks"><div class="tr-ch">Each check, in order</div>${shown.map((c, n) => html`<div class="tr-check ${c.ok ? 'ok' : 'bad'}"><span class="tr-cn">${n + 1}</span><span class="tr-cm">${c.ok ? '✔' : '✖'}</span><span class="tr-ct">${c.sigLabel} <span class="muted">against</span> ${c.keyLabel}<span class="muted"> · ${c.hashType}</span></span></div>`)}${si.checks.length > shown.length ? html`<div class="muted small">… and ${si.checks.length - shown.length} more</div>` : ''}</div>` : ''}
    <div class="tr-verdict">${si.level === 'bad' ? '✖' : si.level === 'warn' ? '▲' : si.level === 'ok' ? '✔' : 'ℹ'} ${si.verdict}</div>
  </div>`;
}

export function opCard(st: TraceState, info: StepInfo): Html {
  const a = st.m.a, s = a.exec.steps[st.i];
  const toks = a.exec.tokens[s.script];
  return html`<div class="tr-head"><span class="pill">${cap(scriptName(s.script))}</span>${info.phase.name === scriptName(s.script) ? '' : html` <span class="pill">${info.phase.title}</span>`}</div>
    <div class="tr-where muted small">byte ${fmtInt(s.off)} · instruction ${fmtInt(s.index + 1)} of ${fmtInt(toks.length)}${s.script === 'scriptPubKey' ? html` · opcode count ${s.opCount}/201` : ''}</div>
    <div class="tr-opname mono">${info.op}${info.data ? html` <span class="hex">${hx(toHex(info.data))}</span>` : ''}</div>
    <div class="tr-role">${info.role}</div>
    ${info.doc && !info.roleIsGeneric ? html`<div class="tr-doc muted small">${info.op.startsWith('OP_PUSHBYTES') || info.op === 'OP_0' ? '' : `${info.op}: `}${info.doc}</div>` : ''}
    ${info.skipped ? html`<div class="tr-note">Skipped: it is in a conditional block that did not run.</div>` : ''}
    ${info.effect.length ? html`<ul class="tr-lines tr-effect">${info.effect.map(l => html`<li>${l}</li>`)}</ul>` : ''}
    ${info.opens ? html`<div class="tr-opens">${info.opensOk
      ? html`Opens <strong>${info.opens.target}</strong>: witness item #${info.opens.itemPos}, hashed with ${info.opens.hashes.join(' then ')}, equals the commitment at byte ${fmtInt(info.opens.commitmentOff)} of the locking script. The secret is public now.`
      : html`Tries to open <strong>${info.opens.target}</strong>: witness item #${info.opens.itemPos}, hashed with ${info.opens.hashes.join(' then ')}, does not equal the commitment at byte ${fmtInt(info.opens.commitmentOff)} of the locking script, so the spending transaction is rejected here.`}</div>` : ''}
    ${info.sig ? sigBox(info.sig) : ''}
    ${info.failure ? html`<div class="tr-fail">✖ ${info.failure}</div>` : ''}`;
}

const row = (m: TraceModel, x: Bytes, d: number | null, mark: string): Html => html`<li class="${mark}">${d !== null ? html`<span class="dp" title="Depth: 0 is the top of the stack">${d}</span>` : ''}<span class="rv">${x.length ? hx(toHex(x)) : html`<span class="mono">(empty)</span>`} <span class="muted">${x.length} B</span> <span class="lbl">${itemLabel(m, x)}</span>${mark ? html` <span class="tag">${mark}</span>` : ''}</span></li>`;

export function stackParts(st: TraceState, sv: StackView): { head: Html; gone: Html; rows: Html; more: Html } {
  const m = st.m;
  const delta = sv.total - sv.was;
  const bits = [sv.consumed.length ? `${sv.consumed.length} removed` : '', sv.added ? `${sv.added} added` : '', sv.moved ? `${sv.moved} moved` : ''].filter(Boolean);
  const gone = sv.consumed.slice(0, 6);
  return {
    head: html`Stack after this step <span class="muted">(${fmtInt(sv.total)} item${sv.total === 1 ? '' : 's'}${delta ? `, ${delta > 0 ? '+' : '−'}${Math.abs(delta)}` : ''}; top first)</span>${bits.length ? html` <span class="tr-delta">${bits.join(' · ')}</span>` : ''}`,
    gone: gone.length ? html`<div class="tr-gh">Removed by this step</div><ul class="stack stack-gone">${gone.map(x => row(m, x, null, ''))}</ul>${sv.consumed.length > gone.length ? html`<div class="muted small">… and ${sv.consumed.length - gone.length} more</div>` : ''}` : html``,
    rows: html`${sv.rows.map(r => row(m, r.item, r.depth, r.mark))}`,
    more: !st.all && sv.total > sv.rows.length
      ? html`<button type="button" class="link" data-tr="${st.key}" data-go="stackall">Show ${sv.total > STACK_MAX ? `the top ${fmtInt(STACK_MAX)} of ${fmtInt(sv.total)}` : `all ${fmtInt(sv.total)}`}</button>`
      : st.all && sv.total > STACK_ROWS
        ? html`<button type="button" class="link" data-tr="${st.key}" data-go="stackall">Show fewer</button>${sv.total > sv.rows.length ? html` <span class="muted small">${fmtInt(sv.total - sv.rows.length)} deeper items are not drawn</span>` : ''}`
        : html``,
  };
}

export function windowHtml(st: TraceState): Html {
  const m = st.m, a = m.a, s = a.exec.steps[st.i];
  const toks = a.exec.tokens[s.script];
  const len = s.script === 'scriptPubKey' ? a.script.length : a.tx.vin[a.nIn].scriptSig.length;
  const start = Math.max(0, Math.min(s.index - WINDOW_BEFORE, toks.length - WINDOW)), end = Math.min(toks.length, start + WINDOW);
  const lines: Html[] = [];
  const opened = new Set(m.openAt);
  for (let k = start; k < end; k++) {
    const t = toks[k], at = m.stepOf[s.script][k];
    const step = at >= 0 ? a.exec.steps[at] : null;
    const role = words(a.roleOf(s.script, k).role);
    const data = t.data && t.op !== 0 ? toHex(t.data.subarray(0, 8)) + (t.data.length > 8 ? '…' : '') : '';
    const cls = ['tw-l', k === s.index ? 'cur' : k < s.index ? 'past' : '', step?.sig ? 'sig' : '', at >= 0 && opened.has(at) ? 'open' : '', at < 0 ? 'never' : ''].filter(Boolean).join(' ');
    lines.push(html`<li><button type="button" class="${cls}" ${at >= 0 ? html`data-tr="${st.key}" data-go="step" data-step="${at}"` : html`disabled`} ${k === s.index ? html`aria-current="step"` : ''}><span class="tw-off">${fmtInt(t.off)}</span><span class="tw-op mono">${opName(t.op)}${data ? html` <span class="hex">${data}</span>` : ''}</span><span class="tw-role">${role}</span></button></li>`);
  }
  return html`<div class="tr-wh">${cap(scriptName(s.script))} <span class="muted">· ${fmtInt(len)} bytes · instructions ${fmtInt(start + 1)} to ${fmtInt(end)} of ${fmtInt(toks.length)}</span></div>
    <ol class="tw">${lines}</ol>`;
}

// Painting ---------------------------------------------------------------------------------

/** Rewrite the step's panels for the current step. Keeps every control where it is. */
function paint(key: string): void {
  const st = stateFor(key);
  const el = typeof document !== 'undefined' ? document.getElementById('trace-' + key) : null;
  if (!st || !el) return;
  if (st.raf && typeof cancelAnimationFrame !== 'undefined') { cancelAnimationFrame(st.raf); }
  st.raf = 0;
  const m = st.m;
  if (!m.n) { mount(el, html`<p class="muted">No steps recorded.</p>`); return; }
  if (!el.querySelector('.tr-shell')) mount(el, shell(key, m));
  const q = (n: string) => el.querySelector(`[data-trp="${n}"]`) as HTMLElement | null;
  const info = stepInfo(m, st.i);
  const sv = stackAt(m, st.i, st.all ? STACK_MAX : STACK_ROWS);

  const range = el.querySelector('.tr-range') as HTMLInputElement | null;
  if (range) {
    if (Number(range.value) !== st.i) range.value = String(st.i);
    range.setAttribute('aria-valuetext', `Step ${st.i + 1} of ${m.n}: ${info.op}, ${scriptName(info.script)}`);
  }
  const count = q('count');
  if (count) count.textContent = `Step ${fmtInt(st.i + 1)} of ${fmtInt(m.n)}`;
  el.querySelectorAll<HTMLButtonElement>('.tr-shell [data-go]').forEach(b => {
    const go = b.dataset.go;
    if (go === 'back') b.disabled = !st.hist.length;
    else if (isGo(go)) b.disabled = target(m, st.i, go) < 0;
  });
  const ph = m.phaseOf[st.i];
  el.querySelectorAll('.tr-chip').forEach((c, k) => { c.classList.toggle('on', k === ph); if (k === ph) c.setAttribute('aria-current', 'true'); else c.removeAttribute('aria-current'); });
  const phase = q('phase');
  if (phase && phase.dataset.ph !== String(ph)) {
    phase.dataset.ph = String(ph);
    const p = m.phases[ph];
    mount(phase, html`<strong>${p.title}</strong> <span class="muted">· steps ${fmtInt(p.from + 1)} to ${fmtInt(p.to + 1)}</span>${p.note ? html` ${p.note}` : ''}`);
  }
  const op = q('op');
  if (op) { mount(op, opCard(st, info)); op.classList.toggle('failed', st.i === m.fail); }
  const parts = stackParts(st, sv);
  const put = (n: string, h: Html) => { const e = q(n); if (e) mount(e, h); };
  put('stackhead', parts.head); put('gone', parts.gone); put('stack', parts.rows); put('more', parts.more);
  put('alt', altPanel(st));
  put('win', windowHtml(st));
}

function altPanel(st: TraceState): Html {
  const s = st.m.a.exec.steps[st.i];
  if (!s.alt) return html``;
  const items = altAt(st.m.a.exec.steps, st.i);
  return html`<div class="tr-gh">Alternate stack <span class="muted">(${s.alt} item${s.alt === 1 ? '' : 's'}, top first)</span></div>${items.length ? html`<ul class="stack stack-alt">${[...items].reverse().map((x, d) => row(st.m, x, d, ''))}</ul>` : html`<div class="muted small">Its contents were not recorded.</div>`}`;
}

function schedule(key: string): void {
  const st = traces.get(key);
  if (!st) return;
  if (typeof requestAnimationFrame === 'undefined') { paint(key); return; }
  if (!st.raf) st.raf = requestAnimationFrame(() => { st.raf = 0; paint(key); });
}

/** Move to step `to` (ignored if there is nowhere to go). A jump of more than one step is remembered for Back. */
function move(key: string, to: number): void {
  const st = traces.get(key);
  if (!st || !Number.isFinite(to) || to < 0 || to >= st.m.n || to === st.i) return;
  if (Math.abs(to - st.i) > 1) { st.hist.push(st.i); if (st.hist.length > 100) st.hist.shift(); }
  st.i = to;
  paint(key);
}

function back(key: string): void {
  const st = traces.get(key);
  const to = st?.hist.pop();
  if (st && to !== undefined) { st.i = to; paint(key); }
}

function goToInputs(key: string): void {
  const st = traces.get(key), el = document.getElementById('trace-' + key);
  if (!st || !el) return;
  const kind = (el.querySelector('[data-trg-kind]') as HTMLSelectElement).value as 'step' | 'lock' | 'unlock';
  const raw = (el.querySelector('[data-trg-n]') as HTMLInputElement).value.replace(/[,\s]/g, '');
  const msg = el.querySelector('[data-trp="gomsg"]') as HTMLElement;
  const r = resolveGoto(st.m, kind, raw === '' ? NaN : Number(raw));
  msg.textContent = r.note;
  if (r.step >= 0) move(key, r.step);
}

// Entry points (tx.ts, decode.ts and the other panels import these) --------------------------------

/** Open the debugger for `key` at step `step` and bring it into view. */
export function traceGoto(key: string, step: number): void {
  const st = stateFor(key);
  if (!st) return;
  if (Number.isFinite(step) && st.m.n) {
    const to = Math.max(0, Math.min(step, st.m.n - 1));
    if (Math.abs(to - st.i) > 1) st.hist.push(st.i);
    st.i = to;
  }
  showTab(`spend-${key}`, 'debugger');
  paint(key);
  document.getElementById('trace-' + key)?.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

export function traceClick(t: HTMLElement): boolean {
  const fc = t.closest('[data-fc]') as HTMLElement | null;
  if (fc) { traceGoto(fc.dataset.fc!, Number(fc.dataset.step)); return true; }
  const b = t.closest('[data-tr]') as HTMLElement | null;
  if (!b) return false;
  const key = b.dataset.tr!;
  const st = traces.get(key);
  if (!st) return true;
  const go = b.dataset.go;
  if (go === 'step') move(key, Number(b.dataset.step));
  else if (go === 'back') back(key);
  else if (go === 'goto') goToInputs(key);
  else if (go === 'stackall') { st.all = !st.all; paint(key); }
  else if (isGo(go)) move(key, target(st.m, st.i, go));
  return true;
}

export function traceInput(t: HTMLElement): boolean {
  const key = (t as HTMLElement).dataset?.trs;
  if (!key) return false;
  const st = traces.get(key);
  if (!st) return true;
  st.i = Number((t as HTMLInputElement).value);
  schedule(key);
  return true;
}

/** The debugger on screen, if exactly one is: the one with the most of itself in view. Off screen, the keys are the page's. */
function visibleTrace(): string | null {
  const open = [...document.querySelectorAll('.tab-panel[data-panel="debugger"]:not([hidden]) .trace')] as HTMLElement[];
  let best: string | null = null, seen = 0;
  for (const e of open) {
    const r = e.getBoundingClientRect();
    const h = Math.min(r.bottom, innerHeight) - Math.max(r.top, 0);
    if (h > seen) { seen = h; best = e.id.replace(/^trace-/, ''); }
  }
  return best;
}

const KEY_GO: Record<string, [Go, Go]> = { s: ['sig', 'sigprev'], o: ['open', 'openprev'], n: ['stage', 'stageprev'] };

export function traceKeys(e: KeyboardEvent): void {
  if (e.defaultPrevented || e.metaKey || e.ctrlKey || e.altKey) return;
  const t = e.target as HTMLElement | null;
  const typing = !!t && (t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable || (t.tagName === 'INPUT' && (t as HTMLInputElement).type !== 'range'));
  if (typing) {
    if (e.key === 'Enter' && t?.hasAttribute('data-trg-n')) { e.preventDefault(); goToInputs(t.closest('.trace')!.id.replace(/^trace-/, '')); }
    return;
  }
  const key = visibleTrace();
  const st = key ? traces.get(key) : undefined;
  if (!key || !st) return;
  const k = e.key.length === 1 ? e.key.toLowerCase() : e.key;
  let to = -1, handled = true;
  if (k === 'ArrowLeft' || k === 'ArrowRight') to = target(st.m, st.i, (k === 'ArrowLeft' ? 'prev' : 'next') + (e.shiftKey ? '10' : '') as Go);
  else if (k === 'Home') to = target(st.m, st.i, 'first');
  else if (k === 'End') to = target(st.m, st.i, 'last');
  else if (k in KEY_GO) to = target(st.m, st.i, KEY_GO[k][e.shiftKey ? 1 : 0]);
  else if (k === 'l') to = target(st.m, st.i, 'spk');
  else if (k === 'f') to = target(st.m, st.i, 'fail');
  else if (k === 'b') back(key);
  else if (k === 'g') (document.querySelector(`#trace-${CSS.escape(key)} [data-trg-n]`) as HTMLElement | null)?.focus();
  else handled = false;
  if (!handled) return;
  e.preventDefault();
  if (to >= 0) move(key, to);
}

export function resetTraces(): void {
  for (const st of traces.values()) if (st.raf && typeof cancelAnimationFrame !== 'undefined') cancelAnimationFrame(st.raf);
  traces.clear();
  registry.clear();
}

// Mount the debugger when its tab is first shown, and let the keys work wherever it is shown.
if (typeof document !== 'undefined') {
  document.addEventListener('pq:tab', e => {
    const { group, key } = (e as CustomEvent<{ group: string; key: string }>).detail;
    const m = /^spend-(.+)$/.exec(group);
    if (m && key === 'debugger') paint(m[1]);
  });
  document.addEventListener('keydown', traceKeys);
}
