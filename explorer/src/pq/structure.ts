// The shape of a locking script: tokens grouped into units a human would name ("selection 0.3",
// "menu gate", "puzzle", "multisig", "HORS table"), identical consecutive units collapsed
// ("× 8 selections"), and IF/NOTIF/ELSE/ENDIF parsed into a tree. The flowchart draws this and
// the decompiler uses it for section headers.

import type { Token } from '../btc/script.ts';
import { OP, opName } from '../btc/script.ts';
import type { LockInfo } from './classify.ts';
import { tokenRoles } from './analyze.ts';

export interface Unit {
  kind: 'unit';
  title: string;
  ctx: string;
  start: number;          // first token index
  end: number;            // last token index (inclusive)
  repeat: number;         // > 1 when identical consecutive units were collapsed
  pushes: number;
  ops: number;            // non-push opcodes
  asserts: string[];      // VERIFY-form opcodes: each is a way to fail
  sigChecks: string[];
  data: boolean;          // pushes only (a table)
  summary: string;
}

export interface IfNode {
  kind: 'if';
  ctx: string;
  cond: number;           // token index of IF / NOTIF
  notIf: boolean;
  elseAt: number | null;
  endAt: number;
  then: Node[];
  else: Node[];
}

export interface Section { kind: 'section'; ctx: string; start: number }

export type Node = Unit | IfNode | Section;

const ASSERTING = new Set([OP.OP_VERIFY, OP.OP_EQUALVERIFY, OP.OP_NUMEQUALVERIFY, OP.OP_CHECKSIGVERIFY, OP.OP_CHECKMULTISIGVERIFY, OP.OP_RETURN]);
const SIGOPS = new Set([OP.OP_CHECKSIG, OP.OP_CHECKSIGVERIFY, OP.OP_CHECKMULTISIG, OP.OP_CHECKMULTISIGVERIFY]);
const isData = (t: Token) => t.op <= OP.OP_16;

/** The unit a token belongs to, from its generator role (pqb) or decoded structure (QSB). */
function groupKey(role: string, ctx: string, t: Token): { key: string; title: string; base: string } {
  let m = /^sel(\d+)\.(\d+)/.exec(role);
  if (m) return { key: `sel${m[1]}.${m[2]}`, title: `selection ${m[1]}.${m[2]}`, base: 'selection' };
  m = /^qsb:(\w+)(?:#([\d.]+))?/.exec(role);
  if (m) {
    const T: Record<string, string> = {
      signed: `signed selection ${m[2]}`, bonus: `bonus selection ${m[2]}`, pin: 'pinning check: key recovered from the transaction digest',
      pinpuzzle: 'pinning puzzle: the digest must be DER', puzzle: 'puzzle: the digest must be DER', table: 'table',
      cms: 'multisig: check the selected dummy signatures', roundsig: 'round signature (hard-coded)', nulldummy: 'CHECKMULTISIG dummy element',
    };
    return { key: ctx + ':' + role, title: T[m[1]] ?? m[1], base: m[1] };
  }
  if (/^depth guard/.test(role)) return { key: 'depth', title: 'depth guard', base: 'depth' };
  if (/^co-signature/.test(role)) return { key: 'cosig', title: 'co-signature: the owner’s ECDSA signature', base: 'cosig' };
  // an elided puzzle's stand-in opcode belongs to the puzzle it stands in for
  if (/^ELIDED/.test(role)) return { key: ctx + ':puzzle', title: 'puzzle: the digest must be DER', base: 'puzzle' };
  if (/ladder/.test(role)) { const k = role.split(':')[0]; return { key: k, title: `hash ladder (${k.replace(/^(pin|r\d+) ladder /, '')})`, base: 'ladder' }; }
  if (/gate/.test(role)) return { key: ctx + ':gate', title: 'menu gate: open one menu entry', base: 'gate' };
  if (/puzzle/.test(role)) return { key: ctx + ':puzzle', title: 'puzzle: the digest must be DER', base: 'puzzle' };
  if (/^m-guard/.test(role)) return { key: ctx + ':mguard', title: 'key-size guard', base: 'mguard' };
  if (/^pin:/.test(role)) return { key: 'pin', title: 'pinning check: key recovered from the transaction digest', base: 'pin' };
  if (/NULLDUMMY/.test(role)) return { key: ctx + ':nulldummy', title: 'CHECKMULTISIG dummy element', base: 'nulldummy' };
  if (/nSigsCount|nKeysCount|CHECKMULTISIG|key_nonce|pubkey/.test(role)) return { key: ctx + ':cms', title: 'multisig: check the selected dummy signatures', base: 'cms' };
  if (/explicit TRUE/.test(role)) return { key: 'tail', title: 'OP_TRUE', base: 'tail' };
  // roles arrive already translated out of the generator's vocabulary (analyze.ts: plain)
  if (isData(t) && (/commitment|dummy signature|floor marker|sig_nonce/.test(role) || !role)) {
    return { key: ctx + ':data', title: 'table', base: 'data' };
  }
  return { key: ctx + ':' + (role.split(':')[0] || 'code'), title: role.split(':')[0] || 'code', base: 'code' };
}

function summarize(toks: Token[], s: number, e: number, roles: string[]): { pushes: number; ops: number; asserts: string[]; sigChecks: string[]; data: boolean; summary: string } {
  let pushes = 0, ops = 0;
  const asserts: string[] = [], sigChecks: string[] = [], counts = new Map<string, number>();
  const kinds = new Map<string, number>();
  for (let i = s; i <= e; i++) {
    const t = toks[i];
    if (isData(t)) {
      pushes++;
      const r = roles[i].replace(/^floor marker:.*/, 'floor marker').replace(/\s+r?\d+\b/g, '').replace(/^qsb:.*/, 'push').trim() || 'push';
      kinds.set(r, (kinds.get(r) ?? 0) + 1);
      continue;
    }
    ops++;
    const n = opName(t.op).replace('OP_', '');
    counts.set(n, (counts.get(n) ?? 0) + 1);
    if (ASSERTING.has(t.op)) asserts.push(n);
    if (SIGOPS.has(t.op)) sigChecks.push(n);
  }
  const data = ops === 0;
  const summary = data
    ? [...kinds].map(([k, n]) => `${n} ${k}${n > 1 && !k.endsWith('s') ? 's' : ''}`).join(', ')
    : [...counts].map(([k, n]) => (n > 1 ? `${k}×${n}` : k)).join(' ');
  return { pushes, ops, asserts, sigChecks, data, summary };
}

/** Units for a flat run of tokens [s, e]. */
function unitsOf(toks: Token[], s: number, e: number, role: string[], ctx: string[], grp: string[]): Unit[] {
  const out: Unit[] = [];
  let cur: { key: string; title: string; base: string; ctx: string; start: number; end: number } | null = null;
  const flush = () => {
    if (!cur) return;
    const sm = summarize(toks, cur.start, cur.end, role);
    let title = cur.title;
    if (cur.base === 'cms' && !sm.sigChecks.length) title = 'multisig: bring the recovered keys up';
    out.push({ kind: 'unit', title, ctx: cur.ctx, start: cur.start, end: cur.end, repeat: 1, ...sm });
    cur = null;
  };
  for (let i = s; i <= e; i++) {
    const g = groupKey(grp[i] || role[i] || '', ctx[i] ?? '', toks[i]);
    const c = ctx[i] ?? '';
    // no role information at all: cut a unit after every asserting / sig-checking opcode
    const cutAfterPrev = !role[i] && !grp[i] && i > s && (ASSERTING.has(toks[i - 1].op) || SIGOPS.has(toks[i - 1].op));
    if (!cur || cur.key !== g.key || cur.ctx !== c || cutAfterPrev) {
      flush();
      cur = { ...g, ctx: c, start: i, end: i };
    } else cur.end = i;
  }
  flush();
  return out;
}

/** Collapse runs of selection units with the same shape (same opcodes, pushes by length). */
function collapse(units: Unit[], toks: Token[]): Unit[] {
  const base = (u: Unit) => u.title.replace(/ [\d.]+$/, '');
  const num = (u: Unit) => /([\d.]+)$/.exec(u.title)?.[1] ?? '';
  const shape = (u: Unit) => base(u) + '|' + u.ctx + '|' + toks.slice(u.start, u.end + 1).map(t => (isData(t) ? 'P' : t.op)).join(',');
  const out: { u: Unit; shape: string; name: string; first: string }[] = [];
  for (const u of units) {
    const last = out[out.length - 1];
    const sh = shape(u);
    if (last && !u.data && /selection/.test(u.title) && last.shape === sh) {
      const L = last.u;
      L.repeat++;
      L.end = u.end;
      L.asserts.push(...u.asserts);
      L.sigChecks.push(...u.sigChecks);
      L.ops += u.ops;
      L.pushes += u.pushes;
      L.title = `${L.repeat} × ${last.name} (${last.first}–${num(u)})`;
    } else out.push({ u: { ...u, asserts: [...u.asserts], sigChecks: [...u.sigChecks] }, shape: sh, name: base(u), first: num(u) });
  }
  return out.map(x => x.u);
}

export function scriptStructure(lock: LockInfo | null, toks: Token[]): Node[] {
  const { role, ctx } = lock ? tokenRoles(lock, toks) : { role: toks.map(() => ''), ctx: toks.map(() => '') };
  const grp = lock?.qsb ? lock.qsb.group : toks.map(() => '');

  const parse = (s: number, e: number): Node[] => {
    const nodes: Node[] = [];
    let runStart = s;
    const flushRun = (end: number) => { if (end >= runStart) nodes.push(...collapse(unitsOf(toks, runStart, end, role, ctx, grp), toks)); };
    for (let i = s; i <= e; i++) {
      const op = toks[i].op;
      if (op !== OP.OP_IF && op !== OP.OP_NOTIF) continue;
      // find the matching ELSE / ENDIF
      let depth = 0, elseAt: number | null = null, endAt = -1;
      for (let j = i + 1; j <= e; j++) {
        const o = toks[j].op;
        if (o === OP.OP_IF || o === OP.OP_NOTIF) depth++;
        else if (o === OP.OP_ENDIF) { if (depth === 0) { endAt = j; break; } depth--; }
        else if (o === OP.OP_ELSE && depth === 0 && elseAt === null) elseAt = j;
      }
      if (endAt < 0) continue;   // unbalanced: leave it inside a unit
      flushRun(i - 1);
      nodes.push({
        kind: 'if', ctx: ctx[i] ?? '', cond: i, notIf: op === OP.OP_NOTIF, elseAt, endAt,
        then: parse(i + 1, (elseAt ?? endAt) - 1), else: elseAt !== null ? parse(elseAt + 1, endAt - 1) : [],
      });
      i = endAt;
      runStart = endAt + 1;
    }
    flushRun(e);
    return nodes;
  };
  const tree = foldTiny(parse(0, toks.length - 1));
  // section markers wherever the context changes (top level only)
  const out: Node[] = [];
  let last = '\u0000';
  for (const n of tree) {
    const c = n.kind === 'section' ? n.ctx : n.ctx;
    const start = n.kind === 'unit' ? n.start : n.kind === 'if' ? n.cond : 0;
    if (c && c !== last) { out.push({ kind: 'section', ctx: c, start }); last = c; }
    out.push(n);
  }
  return out;
}

/** Fold one- or two-push data units (a lone CHECKMULTISIG dummy, a hard-coded signature) into
 * the stage that follows, so the chart shows stages rather than individual constants. */
function foldTiny(nodes: Node[]): Node[] {
  const out: Node[] = [];
  for (let i = 0; i < nodes.length; i++) {
    const n = nodes[i];
    if (n.kind === 'unit' && n.data && n.pushes <= 2) {
      // find the next code unit in the same context, skipping other tiny data units
      let j = i + 1;
      while (j < nodes.length && nodes[j].kind === 'unit' && (nodes[j] as Unit).data && (nodes[j] as Unit).pushes <= 2 && (nodes[j] as Unit).ctx === n.ctx) j++;
      const next = nodes[j];
      if (next && next.kind === 'unit' && !next.data && next.ctx === n.ctx) {
        for (let k = i; k < j; k++) { const t = nodes[k] as Unit; next.pushes += t.pushes; }
        next.start = n.start;
        i = j - 1;
        continue;
      }
    }
    if (n.kind === 'if') { n.then = foldTiny(n.then); n.else = foldTiny(n.else); }
    out.push(n);
  }
  return out;
}

/** Token index → unit title, for the decompiler's section comments. */
export function unitIndex(nodes: Node[]): Map<number, { unit: Unit; first: boolean }> {
  const m = new Map<number, { unit: Unit; first: boolean }>();
  const walk = (ns: Node[]) => {
    for (const n of ns) {
      if (n.kind === 'unit') for (let i = n.start; i <= n.end; i++) m.set(i, { unit: n, first: i === n.start });
      else if (n.kind === 'if') { walk(n.then); walk(n.else); }
    }
  };
  walk(nodes);
  return m;
}
