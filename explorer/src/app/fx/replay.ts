// "Watch the spend": an animated replay of one real post-quantum spend.
//
// Every value shown is real. The recorded ones come from the spend's own execution trace: which
// table entries the revealed secrets opened, which dummy signatures FindAndDelete removed, the
// transaction hash and recovered key of each stage, the solved puzzle digests, and the nLockTime
// and nSequence the pinning grind settled on. While pinning grinds, the candidates on screen are
// computed live (src/pq/candidate.ts): this transaction with other nLockTime / nSequence values,
// hashed, key-recovered and SHA-256'd exactly as the script does it.
//
// The picture is a pure function of time, so pausing, scrubbing and replaying are the same thing.

import { toHex } from '../../lib/bytes.ts';
import { sha256 } from '../../lib/hash.ts';
import { sigParts } from '../../btc/der.ts';
import type { SpendAnalysis } from '../../pq/analyze.ts';
import { pinningGrind, roundGrind } from '../../pq/candidate.ts';
import type { PinningGrind, RoundGrind } from '../../pq/candidate.ts';
import { secretGroups } from '../../pq/secrets.ts';
import type { Html } from '../html.ts';
import { html } from '../html.ts';
import { icon } from './icons.ts';
import { enhancers } from './effects.ts';

type PhaseKind = 'intro' | 'grind' | 'cut' | 'found' | 'reveal';
interface Phase { kind: PhaseKind; t: number; d: number }

interface RStage {
  label: string;
  round: number | null;   // null for pinning
  table: number;          // which grid this stage opens entries in (-1 for none)
  opens: { k: number; hashes: string }[];
  /** every secret this stage publishes, in reveal order: its table entries, then its menu entry */
  reveals: { t: string; k: number; hashes: string; menu: boolean }[];
  cut: number[];          // dummy signatures FindAndDelete removed (by entry index)
  sighash: string | null;
  key: string | null;
  digest: string | null;
  derBytes: number;       // leading bytes that make it signature-shaped
  valid: boolean;
  phases: Phase[];
  t0: number;             // start, seconds
  dur: number;
}

const REVEAL_EACH = 0.7;          // one secret
const SHOW_RATE = 3.5;            // candidates shown per second: slow enough to follow each through the chain

function build(a: SpendAnalysis): { stages: RStage[]; tables: { n: number; label: string }[]; menus: { n: number; label: string }[]; total: number } {
  // the stages a grind ties to the transaction; the ECDSA co-signature is signed, not ground
  const names = [...new Set(a.stages.filter(s => !s.cosig).map(s => s.name))];
  const qsb = a.lock.qsb;
  // the same groups, labels and sizes the one-time secrets map draws, so the two read alike
  const groups = (() => { try { return secretGroups(a.lock, a.script, [{ txid: a.tx.txid, a }]); } catch { return []; } })();
  const gTables = groups.filter(g => g.kind === 'table'), gMenus = groups.filter(g => g.kind === 'menu');
  const tables = gTables.length ? gTables.map(g => ({ n: g.n, label: g.label }))
    : qsb ? qsb.rounds.map(r => ({ n: r.n, label: `Round ${r.r} table` }))
    : [{ n: a.lock.template?.config.n ?? 100, label: 'One-time table' }];
  const menus = gMenus.map(g => ({ n: g.n, label: g.label }));
  let t = 0;
  const out: RStage[] = [];
  for (const name of names) {
    const st = a.stages.filter(s => s.name === name);
    const m = /^round (\d+)$/.exec(name);
    const round = m ? Number(m[1]) : null;
    const opens = a.openings.filter(o => o.stage === name && /table entry/.test(o.target))
      .map(o => ({ k: Number(/table entry (\d+)/.exec(o.target)![1]), hashes: o.hashes.join(' → ').replace(/OP_/g, '') }));
    const cms = st.find(s => s.kind === 'CHECKMULTISIG');
    const cut = (cms?.deleted ?? []).map(d => /(?:dummy signature|table entry) (\d+)/.exec(d)).filter(Boolean).map(x => Number(x![1]));
    const puz = st.find(s => s.puzzle);
    // The hash and key that matter are the ones the puzzle digest comes from: SHA-256 of that key
    // is the digest. In a round that is the one real check inside the CHECKMULTISIG, made over
    // the script after FindAndDelete (its other checks are dummies; in QSB they sign the constant 1).
    const digestHex = puz?.puzzle ? toHex(puz.puzzle.digest) : null;
    const checks = st.flatMap(s => s.checks ?? []).filter(c => c.sighash);
    const src = checks.find(c => digestHex !== null && toHex(sha256(c.key)) === digestHex)
      ?? checks.find(c => !toHex(c.sighash!).startsWith('0100000000000000'));
    const table = round === null ? -1 : qsb ? Math.max(0, qsb.rounds.findIndex(r => r.r === round)) : 0;
    // the menu entries this stage opens (PQB keeps a small menu per stage, pinning included)
    const menuOpens = gMenus.flatMap((g, gi) => [...g.open].filter(([, r]) => r.stage === name).map(([k, r]) => ({ gi, k, hashes: r.hashes.join(' → ').replace(/OP_/g, '') })))
      .sort((x, y) => x.gi - y.gi || x.k - y.k);
    const reveals = [...opens.map(o => ({ t: String(table), k: o.k, hashes: o.hashes, menu: false })), ...menuOpens.map(m => ({ t: `m${m.gi}`, k: m.k, hashes: m.hashes, menu: true }))];
    const plan: [PhaseKind, number][] = round === null
      // search first; every value of the winning try appears together once it is found, then the
      // pinning menu's entry is revealed, if the lock has one
      ? [['intro', 3.5], ['grind', 9], ['found', 4.5], ...(reveals.length ? [['reveal', reveals.length * REVEAL_EACH + 0.8] as [PhaseKind, number]] : [])]
      // the spender's order: search for a choice of entries that works, then show why it works,
      // then reveal the secrets behind those entries
      : [['intro', 3.5], ['grind', 9], ['cut', 4], ['found', 3.5], ['reveal', reveals.length * REVEAL_EACH + 0.8]];
    let lt = 0;
    const phases = plan.map(([kind, d]) => { const p = { kind, t: lt, d }; lt += d; return p; });
    out.push({
      label: round === null ? 'Pinning' : `Round ${round}`, round,
      table, opens, reveals, cut,
      sighash: src?.sighash ? toHex(src.sighash) : null,
      key: src ? toHex(src.key) : null,
      digest: digestHex,
      derBytes: puz?.puzzle?.prefix ?? 0, valid: !!puz?.puzzle?.valid,
      phases, t0: t, dur: lt,
    });
    t += lt;
  }
  return { stages: out, tables, menus, total: t + 2 };
}

export function replayMarkup(key: string, a: SpendAnalysis): Html {
  registry.set(key, a);
  const { stages, tables, menus } = build(a);
  if (!stages.length) return html``;
  const cols = (n: number) => (tables.length > 1 ? (n > 120 ? 15 : 12) : n > 120 ? 25 : 19);
  // a menu keeps every entry on one line, the way the one-time secrets map draws it
  const menuCols = (n: number) => (n <= 24 ? n : n <= 40 ? 20 : 19);
  const rounds = stages.filter(s => s.round !== null);
  const legend = stages.filter(s => s.reveals.length);
  const row = (k: string, f: string, cls = '', ground = false) => html`<div class="rp-row${ground ? ' rp-ground' : ''}" data-row="${f}"><span class="rp-k">${k}</span><code class="rp-v ${cls}" data-f="${f}">·</code></div>`;
  return html`<div class="replay" data-replay="${key}" data-table="0">
    <ol class="rp-chips" aria-hidden="true">${stages.map((s, i) => html`<li data-c="${i}">${s.label}</li>`)}<li data-c="end">Valid</li></ol>
    <div class="rp-caption" aria-live="polite"><strong class="rp-cap-title">Watch the spending transaction</strong><span class="rp-cap-text">Press play to watch this UTXO being spent, stage by stage.</span></div>
    <div class="rp-body">
      <div class="rp-left">
        ${pipeMarkup()}
        <div class="rp-grids rp-grids-${tables.length}">${tables.map((tb, ti) => html`<div class="rp-gridbox" data-ti="${ti}">
          <div class="rp-grid-label">${tb.label} <span class="muted"><span class="val">${tb.n}</span> hashed secrets</span></div>
          <div class="rp-grid" style="--cols:${cols(tb.n)}">${Array.from({ length: tb.n }, (_, i) => html`<i class="rp-cell" data-t="${ti}" data-k="${i}" title="table entry ${i}"></i>`)}</div>
        </div>`)}</div>
        ${menus.length ? html`<div class="rp-menus">${menus.map((mn, mi) => html`<div class="rp-menubox" title="${mn.label}: ${mn.n} hashed secrets">
          <span class="rp-menu-label">${mn.label}</span>
          <div class="rp-grid" style="--cols:${menuCols(mn.n)};--mc:${menuCols(mn.n)}">${Array.from({ length: mn.n }, (_, i) => html`<i class="rp-cell" data-t="m${mi}" data-k="${i}" title="menu entry ${i}"></i>`)}</div>
        </div>`)}</div>` : ''}
        <details class="rp-keys" open><summary>What the colours mean</summary>
        <div class="rp-legend">${legend.map(s => html`<span><i class="rp-cell sw-open ${s.round === null ? 'is-r2' : `is-r${rounds.indexOf(s) % 3}`}"></i> ${legend.length > 1 ? `${s.label}: ` : ''}secret revealed</span>`)}<span><i class="rp-cell sw-cut"></i> cut by FindAndDelete</span></div>
        <div class="rp-digest-key small"><span>In the SHA-256 of the key, highlighted bytes are the ones a signature must get exactly right:</span>
          <span class="sigtpl"><i class="p">30</i><i class="p">1d</i><i class="p">02</i><i class="p">R’s length</i><i class="p">R₀</i><i>R …</i><i class="p">02</i><i class="p">S’s length</i><i class="p">S₀</i><i>S …</i><i>sighash flag</i></span>
          <span>R₀ and S₀ must be below 80, so neither number is negative. S’s part starts right after R, so it moves with R’s length.</span></div>
        </details>
      </div>
      <div class="rp-side">${stages.map((s, i) => html`<div class="rp-stage future" data-i="${i}">
          <div class="rp-stage-head"><span class="rp-stage-dot"></span><strong>${s.label}</strong><span class="rp-stage-status"></span></div>
          ${s.round === null
            ? html`${row('nLockTime', 'lock', '', true)}${row('nSequence', 'seq', '', true)}${row('Transaction digest', 'hash')}${row('Recovered key', 'key')}`
            : html`${row('Secrets chosen', 'picks', '', true)}${row('Transaction digest', 'hash')}${row('Recovered key', 'key')}`}
          ${row('SHA-256 of the key', 'digest', 'rp-digest')}
        </div>`)}
        <div class="rp-final future"><span class="rp-stage-dot"></span><strong>Valid</strong><span class="muted">every check passed</span></div>
      </div>
    </div>
    <div class="rp-controls">
      <button class="rp-btn rp-play" aria-label="Play">${icon.play()}</button>
      <button class="rp-btn rp-restart" aria-label="Replay from the start">${icon.restart()}</button>
      <div class="rp-track" role="slider" aria-label="Position" tabindex="0"><i class="rp-fill"></i></div>
      <span class="rp-time mono">0:00</span>
    </div>
  </div>`;
}

/** The chain every stage runs, lit up step by step for whichever stage is running. */
function pipeMarkup(values: Record<string, string> = {}): Html {
  const node = (n: string, label: string) => html`<div class="rp-node" data-n="${n}"><b data-l="${n}">${label}</b><code data-p="${n}">${values[n] ?? '·'}</code></div>`;
  return html`<div class="rp-pipe">
    <div class="rp-pipe-head"><strong class="rp-pipe-stage">Pinning</strong><span class="muted small">every stage runs this chain</span></div>
    <div class="rp-pipe-row">${node('in', 'transaction')}<i class="rp-arr">→</i>${node('hash', 'its digest')}<i class="rp-arr">→</i>${node('key', 'recovered key')}<i class="rp-arr">→</i>${node('sha', 'SHA-256')}<i class="rp-arr">→</i>${node('sig', 'signature?')}</div>
  </div>`;
}

/** A digest with every byte the signature rules pin lit, where it fits. */
function hexParts(e: HTMLElement, hex: string): void {
  if (e.dataset.shown === hex) return;
  e.dataset.shown = hex;
  e.dataset.copy = hex; e.title = `${hex} (tap to copy)`;
  e.textContent = '';
  const d = Uint8Array.from((hex.match(/../g) ?? []).map(b => parseInt(b, 16)));
  const ps = sigParts(d), lenR = d[3];
  const name = (i: number) => i === 0 ? '30: a sequence' : i === 1 ? `${d.length - 3}: its length` : i === 2 ? '02: an integer, R' : i === 3 ? `R’s length: ${lenR} bytes` : i === 4 ? 'R’s first byte: not negative'
    : i === 4 + lenR ? '02: an integer, S, right where R ends' : i === 5 + lenR ? 'S’s length' : i === 6 + lenR ? 'S’s first byte: not negative' : '';
  (hex.match(/../g) ?? []).forEach((b, i) => { const sp = document.createElement('span'); sp.textContent = b; if (ps[i].pinned && ps[i].ok) { sp.className = 'der-pin'; sp.title = `byte ${i}: ${name(i)}`; } e.appendChild(sp); });
}
function keyInto(e: HTMLElement, hex: string): void {
  if (e.dataset.shown === 'k' + hex) return;
  e.dataset.shown = 'k' + hex;
  e.dataset.copy = hex; e.title = `${hex} (tap to copy)`;
  e.textContent = '';
  (hex.match(/../g) ?? []).forEach((b, i) => {
    const sp = document.createElement('span'); sp.textContent = b;
    if (i === 0) { sp.className = 'der-pin'; sp.title = b === '04' ? 'byte 0: 04, an uncompressed key' : `byte 0: ${b}, a compressed key (y is ${b === '02' ? 'even' : 'odd'})`; }
    e.appendChild(sp);
  });
}
const pinnedFit = (hex: string) => { const d = Uint8Array.from((hex.match(/../g) ?? []).map(b => parseInt(b, 16))); const ps = sigParts(d).filter(p => p.pinned); return [ps.filter(p => p.ok).length, 8] as const; };

const clock = (s: number) => `${Math.floor(s / 60)}:${String(Math.floor(s % 60)).padStart(2, '0')}`;
const seqHex = (n: number) => (n >>> 0).toLocaleString('en-US');
/** A deterministic spread of 32-bit values, so scrubbing back shows the same candidates. */
const mix = (j: number, salt: number) => { let x = Math.imul(j + 1, 0x9e3779b1) ^ salt; x = Math.imul(x ^ (x >>> 16), 0x85ebca6b); x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35); return (x ^ (x >>> 16)) >>> 0; };

const live = new Map<string, { stop: () => void }>();
/** Analyses behind the replays on the page, by key: replayMarkup() registers, mounting reads. */
const registry = new Map<string, SpendAnalysis>();
enhancers.push(root => mountReplays(root));

export function mountReplays(root: ParentNode, get: (key: string) => SpendAnalysis | undefined = k => registry.get(k)): void {
  root.querySelectorAll('[data-replay]:not([data-mounted])').forEach(el => {
    const key = (el as HTMLElement).dataset.replay!;
    const a = get(key) ?? registry.get(key);
    if (!a) return;
    (el as HTMLElement).dataset.mounted = '1';
    live.get(key)?.stop();
    live.set(key, run(el as HTMLElement, a));
  });
}

function run(el: HTMLElement, a: SpendAnalysis): { stop: () => void } {
  const { stages, total } = build(a);
  const pin: PinningGrind | null = (() => { try { return pinningGrind(a); } catch { return null; } })();
  const cands = new Map<number, { lock: number; seq: number; sighash: string; key: string; digest: string }>();
  const candidate = (j: number) => {
    let c = cands.get(j);
    if (!c && pin && !measuring) {
      // other values the grinder could have tried: a past nLockTime, and nSequence keeping its top bit
      const L = pin.locktime, floor = L >= 500_000_000 ? 500_000_000 : 0;
      const lock = floor + (mix(j, 1) % Math.max(1, L - floor));
      const seq = ((pin.sequence & 0x80000000) | (mix(j, 2) & 0x7fffffff)) >>> 0;
      const tr = pin.trial(lock, seq);
      c = { lock, seq, sighash: toHex(tr.sighash), key: toHex(tr.key), digest: toHex(tr.digest) };
      cands.set(j, c);
    }
    return c;
  };

  // rounds: the same transaction with other entries chosen, computed on demand
  const rounds = new Map<RStage, RoundGrind | null>();
  const rcands = new Map<string, { choice: number[]; sighash: string; key: string; digest: string }>();
  const roundCandidate = (S: RStage, j: number) => {
    if (measuring) return undefined;
    if (!rounds.has(S)) { try { rounds.set(S, roundGrind(a, `round ${S.round}`)); } catch { rounds.set(S, null); } }
    const g = rounds.get(S);
    if (!g) return undefined;
    const key = `${S.round}:${j}`;
    let c = rcands.get(key);
    if (!c) {
      const pool = [...g.entries], choice: number[] = [];
      for (let x = 0; x < g.chosen.length && pool.length; x++) choice.push(pool.splice(mix(j * 97 + x, 11 + S.round!) % pool.length, 1)[0]);
      const tr = g.trial(choice);
      c = { choice, sighash: toHex(tr.sighash), key: toHex(tr.key), digest: toHex(tr.digest) };
      rcands.set(key, c);
    }
    return c;
  };

  if (matchMedia('(max-width: 760px)').matches) el.querySelector('.rp-keys')?.removeAttribute('open');
  const cells = [...el.querySelectorAll<HTMLElement>('.rp-grid .rp-cell')];
  const cellAt = new Map(cells.map(c => [`${c.dataset.t}:${c.dataset.k}`, c]));
  const tableSize = (ti: number) => cells.filter(c => c.dataset.t === String(ti)).length;
  const cards = [...el.querySelectorAll<HTMLElement>('.rp-stage')];
  const q = (s: string) => el.querySelector(s) as HTMLElement;
  const pipe = { stage: q('.rp-pipe-stage'), row: q('.rp-pipe-row') };
  const pv = (n: string) => el.querySelector(`[data-p="${n}"]`) as HTMLElement;
  const pl = (n: string) => el.querySelector(`[data-l="${n}"]`) as HTMLElement;
  const [finalCard, capTitle, capText, fill, time, playBtn] = ['.rp-final', '.rp-cap-title', '.rp-cap-text', '.rp-fill', '.rp-time', '.rp-play'].map(q);
  const roundIx = new Map(stages.filter(s => s.round !== null).map((s, j) => [s, j]));
  const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let t = reduced ? total : 0, playing = false, last = 0, raf = 0;
  const cellCls = new Map<HTMLElement, string>();
  const setText = (e: HTMLElement, v: string) => { if (e.textContent !== v) e.textContent = v; };
  // long values are clipped to fit: a tap copies the whole value
  const copyOf = (e: HTMLElement, v: string) => { if (/^[0-9a-f]{16,}$/.test(v)) { if (e.dataset.copy !== v) { e.dataset.copy = v; e.title = `${v} (tap to copy)`; } } else if (e.dataset.copy) { delete e.dataset.copy; e.removeAttribute('title'); } };
  const plain = (e: HTMLElement, v: string) => { e.dataset.shown = ''; setText(e, v); copyOf(e, v); };

  const render = () => {
    fill.style.width = `${Math.min(100, (t / total) * 100)}%`;
    setText(time, `${clock(t)} / ${clock(total)}`);
    const want = new Map<HTMLElement, string>();
    let fresh = null as HTMLElement | null;
    // the pipeline follows the stage that is running (the last one to have started)
    let pipeState: { S: RStage; cur: PhaseKind; input: string; hash: string; key: string; sha: string; sig: string; trying: boolean; tryNo: number } | null = null;
    let cap: [string, string] | null = null;
    stages.forEach((S, i) => {
      const lt = t - S.t0, card = cards[i];
      const started = lt >= 0, finished = lt >= S.dur;
      card.classList.toggle('future', !started);
      card.classList.toggle('current', started && !finished);
      card.classList.toggle('done', finished);
      if (!started) return;
      const cur = S.phases.find(p => lt >= p.t && lt < p.t + p.d)?.kind ?? 'found';
      const since = (k: PhaseKind) => { const p = S.phases.find(x => x.kind === k); return p ? lt - p.t : -1; };
      const f = (n: string) => card.querySelector(`[data-f="${n}"]`) as HTMLElement | null;
      const status = card.querySelector('.rp-stage-status') as HTMLElement;
      const setStatus = (txt: string, cls: string) => { setText(status, txt); status.className = 'rp-stage-status' + (cls ? ' ' + cls : ''); };
      // the grind: which candidate is on screen now (real ones, computed on demand)
      // the winning try's values: all known at once, from the moment it is found
      const known = S.round === null ? since('found') >= 0 : since('cut') >= 0;
      const grind = since('grind'), grinding = cur === 'grind';
      const j = grinding ? Math.floor(grind * SHOW_RATE) : -1;
      const c = S.round === null && grinding ? candidate(j) : undefined;
      const rc = S.round !== null && grinding ? roundCandidate(S, j) : undefined;

      // the grids: secrets revealed (table entries, then the stage's menu entry), then dummy
      // signatures cut; everything stays
      const rv = since('reveal');
      const opened = rv < 0 ? 0 : Math.min(S.reveals.length, Math.floor(rv / REVEAL_EACH) + 1);
      S.reveals.slice(0, opened).forEach((o, j) => {
        const c = cellAt.get(`${o.t}:${o.k}`);
        if (!c) return;
        want.set(c, `is-open ${S.round === null ? 'is-r2' : `is-r${roundIx.get(S)! % 3}`}`);
        if (cur === 'reveal' && j === opened - 1) fresh = c;
      });
      if (S.table >= 0) {
        if (since('cut') >= 0) for (const k of S.cut) { const c = cellAt.get(`${S.table}:${k}`); if (c) want.set(c, (want.get(c) ?? '') + ' is-cut'); }
        const picks = f('picks');
        if (picks) {
          plain(picks, rc ? rc.choice.join(', ') : since('cut') >= 0 ? S.opens.map(o => o.k).join(', ') : '·');
          picks.classList.toggle('rp-trying', !!rc);
        }
      }

      // pinning: the two fields the grind varies
      const lock = f('lock'), seq = f('seq');
      if (lock && seq) {
        const [lv, sv] = c ? [c.lock, c.seq] : [a.tx.locktime, a.tx.vin[a.nIn].sequence];
        plain(lock, lv.toLocaleString('en-US')); plain(seq, seqHex(sv));
        lock.classList.toggle('rp-trying', !!c); seq.classList.toggle('rp-trying', !!c);
      }
      const hf = f('hash')!, kf = f('key')!;
      const kv = c || rc ? (c ?? rc)!.key : known && S.key ? S.key : null;
      if (c || rc) plain(hf, (c ?? rc)!.sighash);
      else {
        plain(hf, !S.sighash ? '-' : known ? S.sighash : '·');
        if (!kv) plain(kf, known && !S.key ? 'recovered from that hash' : '·');
      }
      hf.classList.toggle('rp-trying', !!(c || rc)); kf.classList.toggle('rp-trying', !!(c || rc));
      // a finished key: highlight its one fixed byte, the format prefix (02/03 compressed, 04 not)
      if (kv) keyInto(kf, kv);
      const dg = f('digest')!;
      if (!S.digest) { plain(dg, 'elided in this build'); setStatus(finished ? '✔' : '', 'ok'); }
      else if (grinding && (c || rc)) { hexParts(dg, (c ?? rc)!.digest); setStatus(S.round === null ? 'grinding nLockTime, nSequence…' : 'grinding the secrets chosen…', 'grinding'); }
      else if (grinding) { plain(dg, 'trying other choices of secrets…'); setStatus('grinding the secrets chosen…', 'grinding'); }
      else if (known) { hexParts(dg, S.digest); setStatus(S.valid ? '✔ SHA-256 of the recovered key reads as a signature' : '✖ SHA-256 of the recovered key is not a signature', S.valid ? 'ok' : 'bad'); }
      else { plain(dg, '·'); setStatus('', ''); }
      // while a round grinds, other choices of entries flicker in its table
      if (grinding && S.table >= 0) {
        // the entries this candidate tries, in the table
        const tryK = rc ? rc.choice : (() => { const n = tableSize(S.table), g = Math.floor(grind * 3); return S.opens.map((_, x) => mix(g * 31 + x, 7) % n); })();
        for (const k of tryK) { const cc = cellAt.get(`${S.table}:${k}`); if (cc && !want.has(cc)) want.set(cc, 'is-try'); }
      }
      // what the pipeline shows for this stage now
      pipeState = {
        S, cur, trying: !!(c || rc), tryNo: c || rc ? j : -1,
        input: S.round === null ? (c ? `${c.lock.toLocaleString('en-US')} · ${seqHex(c.seq)}` : `${a.tx.locktime.toLocaleString('en-US')} · ${seqHex(a.tx.vin[a.nIn].sequence)}`)
          : rc ? rc.choice.join(', ') : since('cut') >= 0 ? S.opens.map(o => o.k).join(', ') : '·',
        hash: c || rc ? (c ?? rc)!.sighash : known && S.sighash ? S.sighash : '·',
        key: c || rc ? (c ?? rc)!.key : known && S.key ? S.key : '·',
        sha: c || rc ? (c ?? rc)!.digest : known && S.digest ? S.digest : '·',
        sig: c || rc ? `no: ${pinnedFit((c ?? rc)!.digest)[0]} of 8 fit` : known ? (S.valid ? 'yes ✔' : 'no ✖') : '·',
      };

      if (finished || cap) return;
      const L = S.label;
      const o = S.reveals[Math.max(0, opened - 1)];
      if (S.round === null) {
        cap = cur === 'intro' ? [L, 'First the spending transaction is pinned to its exact contents, so nobody can copy its secrets into a transaction of their own.']
          : cur === 'grind' ? [`${L} · the search`, 'Grinding nLockTime and nSequence: each try gives a new transaction digest, recovered key and SHA-256, until that SHA-256 reads as a signature (about 1 in 2⁴⁶).'
            + (pin ? ' These tries are real, computed in your browser.' : '')]
          : cur === 'reveal' ? [`${L} · reveal the secret`, o ? `Now the secret behind the chosen ${o.menu ? 'menu' : 'table'} entry is revealed: its ${o.hashes} matches ${o.menu ? 'menu' : 'table'} entry ${o.k}.` : 'Now the secret behind the chosen menu entry is revealed.']
          : [`${L} · found`, `nLockTime ${a.tx.locktime.toLocaleString('en-US')} and nSequence ${seqHex(a.tx.vin[a.nIn].sequence)}, the values in this transaction, give a key whose SHA-256 reads as a signature. Pinning passes.`];
      } else {
        cap = cur === 'intro' ? [L, `The spender must reveal ${S.opens.length} of the table’s secrets, but which ones is part of the puzzle. What’s being solved here is the choice of secrets.`]
          : cur === 'grind' ? [`${L} · the search`, 'Grinding the secrets chosen: each choice cuts different dummy signatures, so gives a new digest, recovered key and SHA-256, until it reads as a signature (about 1 in 2⁴⁶).'
            + (rounds.get(S) ? ' These tries are real, computed in your browser.' : '')]
          : cur === 'cut' ? [`${L} · the winning choice`, `This choice of ${S.opens.length} secrets worked: with their ${S.cut.length} dummy signatures cut, the SHA-256 of the recovered key reads as a signature.`]
          : cur === 'found' ? [`${L} · solved`, 'SHA-256 of that key reads as a valid signature: every byte the rules fix is in place.']
          : [`${L} · reveal the secrets`, o ? `Now the secrets behind the chosen entries are revealed. Secret ${Math.min(opened, S.reveals.length)} of ${S.reveals.length}: its ${o.hashes} matches ${o.menu ? 'menu' : 'table'} entry ${o.k}.` : 'Now the secrets behind the chosen entries are revealed.'];
      }
    });
    if (pipeState) {
      const P = pipeState as NonNullable<typeof pipeState>;
      setText(pipe.stage, P.S.label);
      setText(pl('in'), P.S.round === null ? 'nLockTime · nSequence' : 'secrets chosen');
      for (const n of ['in', 'hash', 'key', 'sha', 'sig'] as const) { const v = P[n === 'in' ? 'input' : n]; setText(pv(n), v); copyOf(pv(n), v); }
      const order: PhaseKind[] = P.S.round === null ? ['intro', 'grind', 'found', 'reveal'] : ['intro', 'grind', 'cut', 'found', 'reveal'];
      const at = order.indexOf(P.cur);
      const reached = (n: string) => (n === 'in' ? true : at >= order.indexOf('grind'));
      pipe.row.querySelectorAll<HTMLElement>('.rp-node').forEach(nd => {
        const n = nd.dataset.n!;
        nd.classList.toggle('on', reached(n));
        nd.classList.toggle('ok', n === 'sig' && P.cur === 'found' && P.S.valid);
        nd.classList.toggle('trying', P.trying && n !== 'sig');
      });
      // each new try sweeps through the chain, left to right: choice, hash, key, SHA-256, check
      if (P.trying && pipe.row.dataset.try !== String(P.tryNo)) {
        pipe.row.dataset.try = String(P.tryNo);
        pipe.row.classList.remove('sweep'); void pipe.row.offsetWidth; pipe.row.classList.add('sweep');
      }
      if (!P.trying) pipe.row.classList.remove('sweep');
    }
    for (const c of cells) {
      const cls = ((want.get(c) ?? '') + (c === fresh ? ' is-fresh' : '')).trim();
      if (cellCls.get(c) !== cls) { cellCls.set(c, cls); c.className = 'rp-cell' + (cls ? ' ' + cls : ''); }
    }
    const L = stages[stages.length - 1];
    const done = t >= L.t0 + L.dur;
    // the stage chips, and which table the current stage uses (phones show only that one)
    let curI = 0;
    stages.forEach((S, i) => { if (t >= S.t0) curI = i; });
    el.querySelectorAll<HTMLElement>('.rp-chips li').forEach(li => {
      const c = li.dataset.c === 'end' ? stages.length : Number(li.dataset.c);
      li.classList.toggle('done', done ? true : c < curI);
      li.classList.toggle('cur', done ? c === stages.length : c === curI);
    });
    const ti = String(Math.max(0, stages[curI].table));
    if (el.dataset.table !== ti) el.dataset.table = ti;
    finalCard.classList.toggle('future', !done);
    el.classList.toggle('rp-done', done);
    if (done) cap = a.exec.ok
      ? ['Valid', `Every stage passed: ${a.revealed.total} one-time secrets revealed and ${stages.filter(s => s.valid).length} puzzles solved, each its own search of about 2⁴⁶.`]
      : ['Rejected', a.exec.error ?? ''];
    const [ct, cx] = cap ?? ['Watch the spending transaction', 'Press play to watch this UTXO being spent, stage by stage.'];
    if (capText.textContent !== cx && !measuring) {
      // a new explanation: flash the caption so the eye goes there
      const box = capText.parentElement!;
      box.classList.remove('rp-cap-new'); void box.offsetWidth; box.classList.add('rp-cap-new');
    }
    setText(capTitle, ct); setText(capText, cx);
  };

  // the caption box holds the tallest caption this replay will show, so nothing below it moves:
  // render each moment once (candidates off, so it's quick), keep the tallest height
  let measuring = false;
  // a replay inside a tab nobody has opened yet measures as zero tall: fit it when it first shows
  let needFit = false;
  const fitCaption = () => {
    const box = capText.parentElement!, keep = t;
    box.style.minHeight = '0px';
    measuring = true;
    let mx = 0;
    for (let x = 0; x <= total; x += 0.35) { t = x; render(); mx = Math.max(mx, box.scrollHeight); }
    measuring = false;
    t = keep; render();
    needFit = mx === 0;
    box.style.minHeight = `${Math.ceil(mx)}px`;
  };
  const frame = (now: number) => {
    if (!playing) return;
    const dt = last ? (now - last) / 1000 : 0;
    last = now;
    t = Math.min(total, t + Math.min(dt, 0.1));
    render();
    if (t >= total) { playing = false; setBtn(); return; }
    raf = requestAnimationFrame(frame);
  };
  const PLAY = playBtn.innerHTML;
  const PAUSE = icon.pause().s;
  const setBtn = () => { playBtn.innerHTML = playing ? PAUSE : PLAY; playBtn.setAttribute('aria-label', playing ? 'Pause' : 'Play'); };
  const play = () => {
    if (t >= total) t = 0;
    // starting from the top: flash the first explanation too, now that it is on screen
    if (t < 0.05) { const box = capText.parentElement!; box.classList.remove('rp-cap-new'); void box.offsetWidth; box.classList.add('rp-cap-new'); }
    playing = true; last = 0; setBtn(); raf = requestAnimationFrame(frame);
  };
  const pause = () => { playing = false; cancelAnimationFrame(raf); setBtn(); };

  playBtn.addEventListener('click', () => { autoPaused = false; started = true; playing ? pause() : play(); });
  q('.rp-restart').addEventListener('click', () => { t = 0; render(); play(); });
  const track = q('.rp-track');
  const seek = (e: PointerEvent) => { const r = track.getBoundingClientRect(); t = Math.max(0, Math.min(1, (e.clientX - r.left) / r.width)) * total; render(); };
  track.addEventListener('pointerdown', e => { seek(e); track.setPointerCapture(e.pointerId); });
  track.addEventListener('pointermove', e => { if (e.buttons) seek(e); });
  track.addEventListener('keydown', e => { if (e.key === 'ArrowRight') { t = Math.min(total, t + 2); render(); } if (e.key === 'ArrowLeft') { t = Math.max(0, t - 2); render(); } });

  // plays when it comes on screen, pauses when scrolled away, and resumes on return unless the
  // viewer paused it
  let started = false, autoPaused = false;
  const io = new IntersectionObserver(es => {
    for (const en of es) {
      if (en.isIntersecting && needFit) fitCaption();
      if (en.isIntersecting && !reduced && ((!started && t < total) || autoPaused)) { started = true; autoPaused = false; play(); }
      else if (!en.isIntersecting && playing) { pause(); autoPaused = true; }
    }
  }, { threshold: [0, 0.2, 0.5] });
  io.observe(el);
  render();
  fitCaption();
  let rz = 0;
  const onResize = () => { clearTimeout(rz); rz = window.setTimeout(fitCaption, 200); };
  addEventListener('resize', onResize);
  return { stop: () => { pause(); io.disconnect(); removeEventListener('resize', onResize); } };
}

