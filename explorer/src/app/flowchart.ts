// The locking script as a stage map: one column per stage (co-signature, pinning, each round),
// left to right in the order the script runs, each a short list of plain-language steps.
// Each step is something the spender supplies, the script computes, or the script checks. Stack
// plumbing and constant tables are left out (the section map covers the tables).
//
// With a trace (a spend), each step shows whether it ran and passed, and clicking one opens it
// in the debugger (data-fc / data-step).

import type { ExecResult } from '../btc/interpreter.ts';
import type { Node, Unit } from '../pq/structure.ts';
import type { Html } from './html.ts';
import { html } from './html.ts';

const NEVER = 'The OP_CHECKMULTISIG pushes its true/false result onto the stack, but nothing afterwards reads it: it ends buried under the final stack. So the check could fail and the spending transaction would still be valid. OP_CHECKMULTISIGVERIFY would make a failure reject the spending transaction.';

interface Overlay {
  executed: Set<number>;           // scriptPubKey token indices that ran
  firstStep: Map<number, number>;  // token index -> step index
  failIndex: number | null;
  unreadOffsets: Set<number>;      // byte offsets of sig checks whose result nobody reads
  key: string;                     // debugger to drive on click
}

export function overlayFrom(exec: ExecResult, unreadOffsets: number[], key: string): Overlay {
  const executed = new Set<number>(), firstStep = new Map<number, number>();
  exec.steps.forEach((s, i) => {
    if (s.script !== 'scriptPubKey') return;
    if (s.executed) executed.add(s.index);
    if (!firstStep.has(s.index)) firstStep.set(s.index, i);
  });
  const failIndex = !exec.ok && exec.failedAt?.script === 'scriptPubKey' ? exec.failedAt.index : null;
  return { executed, firstStep, failIndex, unreadOffsets: new Set(unreadOffsets), key };
}

type Kind = 'supply' | 'compute' | 'check';
interface Step { kind: Kind; text: string; unit: Unit; branch?: 'then' | 'else' }

const KIND_LABEL: Record<Kind, string> = { supply: 'you supply', compute: 'computed', check: 'check' };
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

/** What a unit does, in a few plain words; null for pure stack plumbing. */
function describe(u: Unit): Step | null {
  const t = u.title.replace(/^\d+ × /, ''), n = u.repeat;
  const hashName = /RIPEMD160/.test(u.summary) ? 'RIPEMD-160' : /HASH160/.test(u.summary) ? 'HASH160' : /SHA1/.test(u.summary) ? 'SHA-1' : 'its hash';
  if (/depth guard/.test(t)) return null;  // stack plumbing for the reader: left off the map
  if (/co-signature/.test(t)) return { kind: 'check', text: 'The owner’s public key hashes to the locking script’s HASH160, and their ECDSA signature verifies over this transaction (OP_CHECKSIGVERIFY)', unit: u };
  if (/menu gate/.test(t)) return { kind: 'check', text: 'One secret from a small menu matches its commitment (SHA-1)', unit: u };
  if (/pinning check/.test(t)) return { kind: 'check', text: 'OP_CHECKSIGVERIFY: a signature fixed in advance (the locking script’s, or a menu entry’s) verifies with the recovered key over this transaction’s digest', unit: u };
  if (/puzzle/.test(t)) return { kind: 'check', text: 'SHA-256 of the recovered key is a valid signature (about 1 in 2⁴⁶)', unit: u };
  if (/bonus selection/.test(t)) return { kind: 'supply', text: `${n} extra entr${n === 1 ? 'y' : 'ies'} to cut, with no secret`, unit: u };
  if (/selection/.test(t)) return { kind: 'check', text: `${n} secret${n === 1 ? '' : 's'}, each hashing (${hashName}) to ${n === 1 ? 'its' : 'their'} chosen commitment`, unit: u };
  if (/bring the recovered keys|OP_TRUE/.test(t)) return null;
  if (/key-size guard/.test(t)) return { kind: 'check', text: 'The recovered key has the expected encoding', unit: u };
  if (/multisig/.test(t)) return { kind: 'check', text: 'OP_CHECKMULTISIG: the chosen entries’ dummy signatures verify, over a transaction digest of the script with them cut out', unit: u };
  if (!u.asserts.length && !u.sigChecks.length) return { kind: 'compute', text: cap(t), unit: u };
  return { kind: 'check', text: cap(t), unit: u };
}

/** Why a stage is there, in one line under its name. */
function purpose(ctx: string): string {
  if (/^co-signature/.test(ctx)) return 'The ECDSA half of the hybrid signature: an ordinary signature by the owner’s key.';
  if (/^pinning/.test(ctx)) return 'Binds the spending transaction to its exact contents: every later check hangs off its hash.';
  if (/table/.test(ctx) && !/round/.test(ctx)) return 'The constants the rounds pick from.';
  if (/^round/.test(ctx)) return 'Reveals secrets; the entries chosen change the hash, so each round needs its own search.';
  if (/tail/.test(ctx)) return '';
  return '';
}

interface Column { ctx: string; steps: Step[]; data: Unit[] }

function columns(nodes: Node[]): Column[] {
  const cols: Column[] = [];
  const cur = (ctx: string) => { if (!cols.length || cols[cols.length - 1].ctx !== ctx) cols.push({ ctx, steps: [], data: [] }); return cols[cols.length - 1]; };
  const walk = (ns: Node[], branch?: 'then' | 'else') => {
    for (const n of ns) {
      if (n.kind === 'section') cur(n.ctx || 'script');
      else if (n.kind === 'unit') {
        const c = cur(n.ctx || cols[cols.length - 1]?.ctx || 'script');
        // constants inside a branch are a step of that branch; elsewhere they are the stage's data
        if (n.data && !branch) c.data.push(n);
        else { const s = n.data ? { kind: 'compute' as const, text: `Push ${n.summary}`, unit: n } : describe(n); if (s) c.steps.push({ ...s, branch }); }
      } else { walk(n.then, n.notIf ? 'else' : 'then'); walk(n.else, n.notIf ? 'then' : 'else'); }
    }
  };
  walk(nodes);
  return cols.filter(c => c.steps.length || c.data.length);
}

/** What a stage reads, minus the floor marker (it only serves the depth arithmetic). */
function uses(c: Column): string {
  return c.data.flatMap(u => u.summary.split(', ')).filter(x => !/floor marker/.test(x)).join(' · ');
}

export function flowchart(nodes: Node[], toks: { off: number; end: number }[], opts: { overlay?: Overlay; witnessItems?: number; ok?: boolean; error?: string } = {}): Html {
  const ov = opts.overlay ?? null;
  // a column with no steps is a table of constants: nothing runs in it, so it is not a stage
  const stages = columns(nodes).filter(c => c.steps.length);
  const state = (u: Unit) => {
    if (!ov) return { cls: '', mark: '', step: undefined as number | undefined };
    let ran = false;
    for (let i = u.start; i <= u.end; i++) if (ov.executed.has(i)) ran = true;
    const fail = ov.failIndex !== null && ov.failIndex >= u.start && ov.failIndex <= u.end;
    return { cls: fail ? 'sm-fail' : ran ? 'sm-ran' : 'sm-skip', mark: fail ? '✖' : ran ? '✔' : '–', step: ov.firstStep.get(u.start) };
  };
  const unreadIn = (u: Unit) => { if (!ov) return false; for (let i = u.start; i <= u.end; i++) if (ov.unreadOffsets.has(toks[i].off)) return true; return false; };
  const step = (s: Step) => {
    const st = state(s.unit), unread = unreadIn(s.unit);
    const attrs = ov && st.step !== undefined ? html`data-fc="${ov.key}" data-step="${st.step}"` : '';
    return html`<li class="sm-step sm-${s.kind} ${st.cls}${unread ? ' sm-unread' : ''}" ${attrs} title="${s.unit.summary}">
      <span class="sm-kind">${KIND_LABEL[s.kind]}</span>${s.branch ? html`<span class="sm-branch">${s.branch === 'then' ? 'if true' : 'otherwise'}</span>` : ''}${st.mark ? html`<span class="sm-mark">${unread ? '!' : st.mark}</span>` : ''}
      <span class="sm-text">${s.text}</span>
      ${unread ? html`<span class="sm-warn">Its result is never read, so this check enforces nothing. <button type="button" class="link has-tip" data-tip="${NEVER}">why?</button></span>` : ''}
    </li>`;
  };
  const endOk = ov ? opts.ok : undefined;
  return html`<div class="sm">
    <ol class="sm-cols">
      ${opts.witnessItems !== undefined ? html`<li class="sm-col sm-start"><div class="sm-head">Unlocking data</div><p class="sm-note">${opts.witnessItems} items pushed by the spender: pubkeys, secrets and choices.</p></li>` : ''}
      ${stages.map(c => html`<li class="sm-col"><div class="sm-head">${cap(c.ctx)}</div>
        ${purpose(c.ctx) ? html`<p class="sm-why">${purpose(c.ctx)}</p>` : ''}
        ${uses(c) ? html`<div class="sm-uses">uses ${uses(c)}</div>` : ''}
        <ul class="sm-steps">${c.steps.map(step)}</ul></li>`)}
      <li class="sm-col sm-end ${endOk === true ? 'sm-good' : endOk === false ? 'sm-bad' : ''}"><div class="sm-head">${endOk === false ? 'Fails' : 'Valid'}</div>
        <p class="sm-note">${endOk === false ? (opts.error ?? 'a check failed') : endOk ? 'Every check passed and the script ended with true.' : 'If every check passes and the script ends with true.'}</p></li>
    </ol>
  </div>`;
}
