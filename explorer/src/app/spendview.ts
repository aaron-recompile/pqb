// The spend analysis: verdicts, the stages (pinning and each round), the secrets it published,
// the witness item by item, and a step-through debugger over the whole execution.

import { toHex } from '../lib/bytes.ts';
import { opName } from '../btc/script.ts';
import { hashtypeName } from '../btc/der.ts';
import type { SpendAnalysis, Stage } from '../pq/analyze.ts';
import { decompile } from '../pq/decompile.ts';
import type { Line } from '../pq/decompile.ts';
import { scriptStructure } from '../pq/structure.ts';
import { flowchart, overlayFrom } from './flowchart.ts';
import type { Html } from './html.ts';
import { html } from './html.ts';
import { badge, derView, hexBlob, hx, lockBadgeText, lockLink, reviewTab, stat, tabs } from './components.ts';
import { term } from './glossary.ts';
import { icon } from './fx/icons.ts';
import { replayMarkup } from './fx/replay.ts';
import { policyPanel } from './policyview.ts';
import { secretsPanel } from './secrets.ts';
import { scriptTabs } from './lockview.ts';
import { fmtInt } from './format.ts';
import { registerTrace } from './debugger.ts';
import { KIND_LABEL } from './tracelogic.ts';

/** What "never read" means, for a tap or hover on the badge. */
const NEVER_READ = 'This OP_CHECKMULTISIG pushes its true/false result onto the stack, but nothing afterwards reads it: it ends buried under the final stack. So the check could fail and the spending transaction would still be valid: it enforces nothing. Ending it in OP_CHECKMULTISIGVERIFY instead would make a failure reject the spending transaction.';

/** One badge per stage: did it pass, and does its result count? */
const cap = (x: string) => x.charAt(0).toUpperCase() + x.slice(1);

function resultBadge(s: Stage): Html {
  const [t, c, why] = s.enforcement === 'unread' ? ['never read', 'b-crit', NEVER_READ]
    : s.enforcement === 'discarded' ? ['encoding only', 'b-info', 'This check’s true/false is dropped on purpose: what counts is that the value is a strictly encoded signature, which BIP 66 enforces by failing the whole script otherwise.']
    : s.result ? ['passed', 'b-ok', ''] : ['failed', 'b-warn', s.enforcementDetail];
  return why ? html`<button type="button" class="badge ${c} has-tip" data-tip="${why}">${t} <span class="tip-q" aria-hidden="true">?</span></button>` : html`<span class="badge ${c}">${t}</span>`;
}

function stageRows(a: SpendAnalysis): Html {
  return html`<ol class="stg-list">${a.stages.map(s => html`<li class="stg">
    <div class="stg-head">
      <strong class="stg-name">${cap(s.name)}</strong>
      <span class="stg-op mono">${s.kind}${s.verify ? 'VERIFY' : ''}${s.hashType ? html` · ${hashtypeName(s.hashType)}` : ''}</span>
      <span class="stg-result">${resultBadge(s)}</span>
    </div>
    ${s.role ? html`<div class="stg-role">${cap(s.role)}</div>` : ''}
    ${s.puzzle ? html`<div class="stg-detail">SHA-256 of the key ${derView(s.puzzle.digest)}
      <div class="sub">${s.puzzle.valid ? html`<span class="ok">valid DER</span>, so the 2⁻⁴⁶ puzzle is solved` : html`<span class="bad">not DER: ${s.puzzle.failure}</span>`}${s.puzzle.singleClass ? (s.puzzle.hashtypeRead ? html` · <span class="bad">SIGHASH_SINGLE-class hashtype</span>` : html` · <span class="muted">SIGHASH_SINGLE-class hashtype, never read (empty public key)</span>`) : ''}</div></div>` : ''}
    ${s.cosig ? html`<div class="stg-detail sub">Owner’s ${s.cosig.keyForm} key ${hx(toHex(s.cosig.key))}: ${s.cosig.matches ? html`<span class="ok">hashes to the locking script’s HASH160</span>` : html`<span class="bad">does not hash to the locking script’s HASH160</span>`}; signature ${s.cosig.strictDer ? 'strict DER' : 'not strict DER'}${s.cosig.lowS ? ', low S' : ', high S'}.</div>` : ''}
    ${s.recovery ? html`<div class="stg-detail sub">Recovered key: point ${s.recovery.candidate} of ${s.recovery.candidates} (${s.recovery.xIsRPlusN ? 'x = r + n' : 'x = r'}, ${s.recovery.odd ? 'odd' : 'even'} y), ${s.recovery.form} encoding. P = r⁻¹(sR − zG), z = this transaction’s digest.</div>` : ''}
    ${s.kind === 'CHECKMULTISIG' && s.deleted.length ? html`<details class="stg-detail"><summary class="sub">Cut ${s.deleted.length} dummy signatures</summary><div class="sub">${s.deleted.join(', ')}</div></details>` : ''}
    <dl class="stg-facts">
      <div><dt>Digest</dt><dd>${s.sighash ? hx(toHex(s.sighash)) : html`<span class="muted">-</span>`}${s.sighash && toHex(s.sighash) === '01' + '00'.repeat(31) ? html` <span class="sub">SIGHASH_SINGLE bug: constant 1</span>` : ''}</dd></div>
      <div><dt>FindAndDelete</dt><dd>${s.found ? html`<strong>${s.found}</strong> removed, script hashed after deletion` : 'nothing removed, script hashed in full'}</dd></div>
      <div><dt>Byte</dt><dd>${fmtInt(s.off)}</dd></div>
    </dl>
  </li>`)}</ol>`;
}

function openingsTable(a: SpendAnalysis): Html {
  if (!a.openings.length) return html``;
  const groups = new Map<string, typeof a.openings>();
  for (const o of a.openings) groups.set(o.stage, [...(groups.get(o.stage) ?? []), o]);
  return html`<p class="muted small panel-lede">Every secret this spending transaction made public, by stage. Each hashes to a commitment in the locking script.</p>
  ${[...groups].map(([stage, os]) => html`<section class="sec-group">
    <h4 class="sec-head">${cap(stage)} <span class="muted">${os.length} secret${os.length === 1 ? '' : 's'}</span></h4>
    <ol class="sec-list">${os.map(o => html`<li class="sec">
      <div class="sec-top"><span class="sec-what">${cap(o.target)}</span><span class="sec-item muted">item #${o.itemPos}</span></div>
      <code class="sec-hex mono">${toHex(o.preimage)}</code>
      <div class="sec-sub muted" title="byte ${o.commitmentOff} of the locking script">${o.hashes.join(' → ')} → <span class="mono">${toHex(o.commitment)}</span></div>
    </li>`)}</ol>
  </section>`)}`;
}

function witnessTable(a: SpendAnalysis): Html {
  return html`<table class="tbl compact"><thead><tr><th>#</th><th>Slot</th><th>Kind</th><th class="num">Bytes</th><th>Value</th><th>What it does</th></tr></thead><tbody>
  ${[...a.items].reverse().map(i => { const [label, cls] = KIND_LABEL[i.kind]; return html`<tr class="${i.secret ? 'secret' : ''}">
    <td class="num">${i.pos}</td><td class="mono">${i.slot ?? ''}</td><td><span class="kind ${cls}">${label}</span></td><td class="num">${i.data.length}</td>
    <td>${hexBlob(i.data, 10)}</td>
    <td>${i.note}${i.opens ? html` <span class="muted">→ opens ${i.opens}</span>` : ''}${i.consumedBy ? html`<div class="sub">first consumed by ${opName(i.consumedBy.op)} at byte ${fmtInt(i.consumedBy.off)}${i.consumedBy.role ? ` (${i.consumedBy.role})` : ''}</div>` : ''}</td></tr>`; })}
  </tbody></table><p class="muted small">Top of the stack first. The unlocking script pushes these bottom to top; the locking script then consumes them.</p>`;
}

function decompiledView(key: string, a: SpendAnalysis): Html {
  const d = decompile(a);
  const line = (l: Line) => html`<div class="dl dl-${l.kind}${l.step !== undefined ? ' dl-link' : ''}" ${l.step !== undefined ? html`data-fc="${key}" data-step="${l.step}"` : ''}><span class="dl-off">${l.off !== undefined ? fmtInt(l.off) : ''}</span><span class="dl-code">${'  '.repeat(l.indent)}${l.toks.map(t => html`<span class="t-${t.c}">${t.s}</span>`)}</span></div>`;
  return html`<p class="muted small panel-lede">This spending transaction’s execution as code, with ${fmtInt(d.hiddenPlumbing)} stack-shuffling opcodes hidden. <span class="t-secret">Red</span>: a revealed secret. <span class="t-key">Blue</span>: a recovered key. <span class="t-idx">Amber</span>: an index the spender chose. <span class="t-lit">Green</span>: a constant in the locking script. Click a line to open it in the debugger.</p>
  <div class="decomp mono">${d.lines.map(line)}</div>`;
}

function flowView(key: string, a: SpendAnalysis): Html {
  const toks = a.exec.tokens.scriptPubKey;
  const nodes = scriptStructure(a.lock, toks);
  const ov = overlayFrom(a.exec, a.stages.filter(s => s.enforcement === 'unread').map(s => s.off), key);
  return html`<p class="muted small panel-lede">The locking script as stages, in the order they run. ✔ marks a step that ran and passed; click one to open it in the debugger.</p>
    ${flowchart(nodes, toks, { overlay: ov, witnessItems: a.items.length, ok: a.exec.ok, error: a.exec.error })}`;
}

function securityText(a: SpendAnalysis): [string, string] {
  const c = a.lock.template?.config;
  if (c?.security) return [`${c.security.grover_bits.toFixed(0)} bits`, (c.security.nist_category_1 ? 'Grover · NIST Category 1' : 'Grover · below NIST Category 1') + (c.cosig ? ' · plus ECDSA' : '')];
  if (a.lock.qsb) return ['~37 bits', 'Grover, as deployed (one round unenforced)'];
  return ['unknown', 'unrecognised construction'];
}

export function spendView(net: string, nIn: number, a: SpendAnalysis): Html {
  const key = String(nIn);
  registerTrace(key, a);
  const puzzles = a.stages.filter(s => s.puzzle);
  const solved = puzzles.filter(s => s.puzzle!.valid).length;
  const all = [...a.verdicts, ...a.lock.verdicts.filter(v => !a.verdicts.some(x => x.code === v.code))];
  const passed = all.filter(v => v.level === 'ok').length, problems = all.filter(v => v.level === 'critical' || v.level === 'warn').length;
  const [secVal, secSub] = securityText(a);
  // which of the lock's one-time secrets this spend made public
  const secrets = secretsPanel({ net, lock: a.lock, script: a.script, spends: [{ txid: a.tx.txid, a }] });
  const cls = a.lock.family === 'pqb' ? 'b-pq' : a.lock.family === 'qsb' ? 'b-qsb' : 'b-heur';
  return html`<section class="pq-hero ${a.exec.ok ? '' : 'pq-hero-bad'}" id="spend-${nIn}">
    <div class="pq-hero-head">
      <div class="pq-hero-icon ${a.exec.ok ? 'ok' : 'bad'}">${icon.lock(a.exec.ok, 52)}</div>
      <div>
        <div class="pq-hero-kicker">Input ${nIn} · ${badge(lockBadgeText(a.lock), cls)} · ${lockLink(net, a.lock.id, a.lock.family)}</div>
        <h2>${a.exec.ok ? (a.cosig ? html`Spent with a ${term('hybrid signature')}: hash secrets and an ECDSA signature` : html`Spent by revealing hash secrets`) : html`This spending transaction does not verify`}</h2>
        <p>${a.exec.ok
          ? html`Revealed <strong>${a.revealed.total} ${term('one-time secrets')}</strong> and solved <strong>${solved} hash ${term('puzzle', 'puzzle')}${solved === 1 ? '' : 's'}</strong>, about 2⁴⁶ tries each.${a.cosig ? html` Signed by the owner’s ECDSA key too, the ${term('co-signature')}.` : ''}`
          : html`${a.exec.error}.`}</p>
      </div>
    </div>
    <div class="stats">
      ${stat(term('Security', 'Grover bits'), secVal, secSub)}
      ${stat('Secrets revealed', String(a.revealed.total), `${a.revealed.hors} HORS${a.revealed.menu ? ` + ${a.revealed.menu} menu` : ''}`)}
      ${stat('Puzzles solved', `${solved} / ${puzzles.length}`, 'about 2⁴⁶ tries each')}
      ${stat('Re-executed', a.exec.ok ? 'valid' : 'fails', 'in your browser, with Bitcoin Core’s script rules')}
    </div>
    ${secrets.s ? html`<div class="pq-box"><h3 class="sect">One-time secrets</h3>${secrets}</div>` : ''}
    ${tabs(`spend-${key}`, [
      { key: 'watch', label: 'Watch the spending transaction', content: replayMarkup(key, a) },
      { key: 'flow', label: 'Stage map', content: flowView(key, a) },
      { key: 'debugger', label: 'Debugger', content: html`<div class="trace" id="trace-${key}"></div>` },
      { key: 'code', label: 'Decompiled', content: decompiledView(key, a) },
      { key: 'stages', label: 'Stages', content: stageRows(a) },
      { key: 'secrets', label: 'Secrets', content: openingsTable(a) },
      { key: 'witness', label: 'Unlocking script', content: witnessTable(a) },
      ...scriptTabs(net, a.lock, a.script),
      { key: 'policy', label: 'Relay policy', content: policyPanel(a.policy, 'spend') },
      reviewTab(all),
    ], 'watch')}
  </section>`;
}

// The debugger lives in debugger.ts; the other panels and pages reach it through here.
export { resetTraces, traceClick, traceInput, traceKeys } from './debugger.ts';
