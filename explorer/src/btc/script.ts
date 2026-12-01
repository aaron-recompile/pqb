// Bitcoin Script: opcode names, tokenising, disassembly, script numbers, push encoding.

import type { Bytes } from '../lib/bytes.ts';
import { concat, toHex, u32le } from '../lib/bytes.ts';

export const OP: Record<string, number> = {
  OP_0: 0x00, OP_PUSHDATA1: 0x4c, OP_PUSHDATA2: 0x4d, OP_PUSHDATA4: 0x4e, OP_1NEGATE: 0x4f,
  OP_RESERVED: 0x50, OP_1: 0x51, OP_2: 0x52, OP_3: 0x53, OP_4: 0x54, OP_5: 0x55, OP_6: 0x56,
  OP_7: 0x57, OP_8: 0x58, OP_9: 0x59, OP_10: 0x5a, OP_11: 0x5b, OP_12: 0x5c, OP_13: 0x5d,
  OP_14: 0x5e, OP_15: 0x5f, OP_16: 0x60,
  OP_NOP: 0x61, OP_VER: 0x62, OP_IF: 0x63, OP_NOTIF: 0x64, OP_VERIF: 0x65, OP_VERNOTIF: 0x66,
  OP_ELSE: 0x67, OP_ENDIF: 0x68, OP_VERIFY: 0x69, OP_RETURN: 0x6a,
  OP_TOALTSTACK: 0x6b, OP_FROMALTSTACK: 0x6c, OP_2DROP: 0x6d, OP_2DUP: 0x6e, OP_3DUP: 0x6f,
  OP_2OVER: 0x70, OP_2ROT: 0x71, OP_2SWAP: 0x72, OP_IFDUP: 0x73, OP_DEPTH: 0x74, OP_DROP: 0x75,
  OP_DUP: 0x76, OP_NIP: 0x77, OP_OVER: 0x78, OP_PICK: 0x79, OP_ROLL: 0x7a, OP_ROT: 0x7b,
  OP_SWAP: 0x7c, OP_TUCK: 0x7d,
  OP_CAT: 0x7e, OP_SUBSTR: 0x7f, OP_LEFT: 0x80, OP_RIGHT: 0x81, OP_SIZE: 0x82,
  OP_INVERT: 0x83, OP_AND: 0x84, OP_OR: 0x85, OP_XOR: 0x86, OP_EQUAL: 0x87, OP_EQUALVERIFY: 0x88,
  OP_RESERVED1: 0x89, OP_RESERVED2: 0x8a,
  OP_1ADD: 0x8b, OP_1SUB: 0x8c, OP_2MUL: 0x8d, OP_2DIV: 0x8e, OP_NEGATE: 0x8f, OP_ABS: 0x90,
  OP_NOT: 0x91, OP_0NOTEQUAL: 0x92, OP_ADD: 0x93, OP_SUB: 0x94, OP_MUL: 0x95, OP_DIV: 0x96,
  OP_MOD: 0x97, OP_LSHIFT: 0x98, OP_RSHIFT: 0x99, OP_BOOLAND: 0x9a, OP_BOOLOR: 0x9b,
  OP_NUMEQUAL: 0x9c, OP_NUMEQUALVERIFY: 0x9d, OP_NUMNOTEQUAL: 0x9e, OP_LESSTHAN: 0x9f,
  OP_GREATERTHAN: 0xa0, OP_LESSTHANOREQUAL: 0xa1, OP_GREATERTHANOREQUAL: 0xa2, OP_MIN: 0xa3,
  OP_MAX: 0xa4, OP_WITHIN: 0xa5,
  OP_RIPEMD160: 0xa6, OP_SHA1: 0xa7, OP_SHA256: 0xa8, OP_HASH160: 0xa9, OP_HASH256: 0xaa,
  OP_CODESEPARATOR: 0xab, OP_CHECKSIG: 0xac, OP_CHECKSIGVERIFY: 0xad, OP_CHECKMULTISIG: 0xae,
  OP_CHECKMULTISIGVERIFY: 0xaf,
  OP_NOP1: 0xb0, OP_CHECKLOCKTIMEVERIFY: 0xb1, OP_CHECKSEQUENCEVERIFY: 0xb2, OP_NOP4: 0xb3,
  OP_NOP5: 0xb4, OP_NOP6: 0xb5, OP_NOP7: 0xb6, OP_NOP8: 0xb7, OP_NOP9: 0xb8, OP_NOP10: 0xb9,
  OP_CHECKSIGADD: 0xba,
};

const NAMES: string[] = [];
for (const [k, v] of Object.entries(OP)) if (NAMES[v] === undefined) NAMES[v] = k;

export function opName(op: number): string {
  if (op >= 0x01 && op <= 0x4b) return 'OP_PUSHBYTES_' + op;
  return NAMES[op] ?? 'OP_UNKNOWN_0x' + op.toString(16).padStart(2, '0');
}

export interface Token {
  /** byte offset of the opcode in the script */
  off: number;
  /** offset just past this token */
  end: number;
  op: number;
  /** push payload, for 0x00..0x4e (OP_0 has an empty one); undefined for other opcodes */
  data?: Bytes;
  /** true if the script ended inside this push (Core: GetOp fails, script is invalid) */
  truncated?: boolean;
}

export function tokenize(s: Bytes): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < s.length) {
    const off = i, op = s[i++];
    if (op > 0x4e) { out.push({ off, end: i, op }); continue; }
    let n = op;
    if (op === 0x4c) { if (i + 1 > s.length) { out.push({ off, end: s.length, op, data: new Uint8Array(), truncated: true }); break; } n = s[i]; i += 1; }
    else if (op === 0x4d) { if (i + 2 > s.length) { out.push({ off, end: s.length, op, data: new Uint8Array(), truncated: true }); break; } n = s[i] | (s[i + 1] << 8); i += 2; }
    else if (op === 0x4e) { if (i + 4 > s.length) { out.push({ off, end: s.length, op, data: new Uint8Array(), truncated: true }); break; } n = (s[i] | (s[i + 1] << 8) | (s[i + 2] << 16) | (s[i + 3] << 24)) >>> 0; i += 4; }
    if (i + n > s.length) { out.push({ off, end: s.length, op, data: s.subarray(i), truncated: true }); break; }
    out.push({ off, end: i + n, op, data: s.subarray(i, i + n) });
    i += n;
  }
  return out;
}

// Core's IsPushOnly counts OP_RESERVED as push-type; so do we.
export const isPush = (t: Token): boolean => t.op <= OP.OP_16;

/** Value pushed by a push-type token (OP_0..OP_16, OP_1NEGATE, data pushes). */
export function pushValue(t: Token): Bytes | null {
  if (t.data) return t.data;
  if (t.op === OP.OP_1NEGATE) return Uint8Array.of(0x81);
  if (t.op >= OP.OP_1 && t.op <= OP.OP_16) return Uint8Array.of(t.op - 0x50);
  return null;
}

export const isPushOnly = (s: Bytes): boolean => tokenize(s).every(t => !t.truncated && isPush(t));

/** Minimal push encoding, exactly as CScript() << vch serialises it. */
export function pushBytes(d: Bytes): Bytes {
  if (d.length < 0x4c) return concat(Uint8Array.of(d.length), d);
  if (d.length <= 0xff) return concat(Uint8Array.of(0x4c, d.length), d);
  if (d.length <= 0xffff) return concat(Uint8Array.of(0x4d, d.length & 0xff, d.length >> 8), d);
  return concat(Uint8Array.of(0x4e), u32le(d.length), d);
}

/** CheckMinimalPush from interpreter.cpp. */
export function isMinimalPush(t: Token): boolean {
  const d = t.data;
  if (!d) return true;
  if (d.length === 0) return t.op === OP.OP_0;
  if (d.length === 1 && d[0] >= 1 && d[0] <= 16) return false;
  if (d.length === 1 && d[0] === 0x81) return false;
  if (d.length <= 75) return t.op === d.length;
  if (d.length <= 255) return t.op === OP.OP_PUSHDATA1;
  if (d.length <= 65535) return t.op === OP.OP_PUSHDATA2;
  return true;
}

/** mempool.space-style ASM ("OP_PUSHBYTES_20 abcd…"). */
export function toAsm(s: Bytes): string {
  return tokenize(s).map(t => {
    if (t.data !== undefined && t.op !== 0) return opName(t.op) + ' ' + toHex(t.data) + (t.truncated ? ' [truncated]' : '');
    return opName(t.op);
  }).join(' ');
}

// CScriptNum --------------------------------------------------------------------------

export class ScriptNumError extends Error {}

export function decodeNum(b: Bytes, requireMinimal: boolean, maxLen = 4): bigint {
  if (b.length > maxLen) throw new ScriptNumError('script number overflow');
  if (requireMinimal && b.length > 0) {
    if ((b[b.length - 1] & 0x7f) === 0 && (b.length <= 1 || (b[b.length - 2] & 0x80) === 0)) {
      throw new ScriptNumError('non-minimally encoded script number');
    }
  }
  if (b.length === 0) return 0n;
  let r = 0n;
  for (let i = 0; i < b.length; i++) r |= BigInt(b[i]) << BigInt(8 * i);
  if (b[b.length - 1] & 0x80) return -(r & ~(0x80n << BigInt(8 * (b.length - 1))));
  return r;
}

export function encodeNum(n: bigint): Bytes {
  if (n === 0n) return new Uint8Array();
  const neg = n < 0n;
  let a = neg ? -n : n;
  const out: number[] = [];
  while (a > 0n) { out.push(Number(a & 0xffn)); a >>= 8n; }
  if (out[out.length - 1] & 0x80) out.push(neg ? 0x80 : 0);
  else if (neg) out[out.length - 1] |= 0x80;
  return Uint8Array.from(out);
}

export function castToBool(b: Bytes): boolean {
  for (let i = 0; i < b.length; i++) {
    if (b[i] !== 0) return !(i === b.length - 1 && b[i] === 0x80);
  }
  return false;
}

/** Legacy sigop count (GetSigOpCount(false)): CHECKSIG = 1, CHECKMULTISIG = 20. */
export function legacySigOps(s: Bytes): number {
  let n = 0;
  for (const t of tokenize(s)) {
    if (t.op === OP.OP_CHECKSIG || t.op === OP.OP_CHECKSIGVERIFY) n += 1;
    else if (t.op === OP.OP_CHECKMULTISIG || t.op === OP.OP_CHECKMULTISIGVERIFY) n += 20;
  }
  return n;
}

/** Non-push opcode count, as the 201-opcode limit counts them (before CHECKMULTISIG key surcharge). */
export function staticOpCount(s: Bytes): number {
  return tokenize(s).filter(t => t.op > OP.OP_16).length;
}
