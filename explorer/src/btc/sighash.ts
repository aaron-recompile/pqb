// Legacy (pre-segwit) signature hash and FindAndDelete, byte-for-byte after Bitcoin Core's
// CTransactionSignatureSerializer and FindAndDelete in script/interpreter.cpp.
//
// These two functions are the whole mechanism of a pqb or QSB lock: FindAndDelete removes
// the signatures being checked from the script copy that is hashed, so *which* dummy
// signatures a spend checks changes the hash, and so changes every key recovered from it.

import type { Bytes } from '../lib/bytes.ts';
import { concat, equal, fromHex, i64le, reverse, u32le, varint } from '../lib/bytes.ts';
import { hash256 } from '../lib/hash.ts';
import { OP, tokenize } from './script.ts';
import type { Tx } from './tx.ts';

/** uint256::ONE as the 32 message bytes libsecp256k1 is handed: 01 00 .. 00. */
export const SIGHASH_ONE: Bytes = (() => { const b = new Uint8Array(32); b[0] = 1; return b; })();

/**
 * Remove every occurrence of `needle`, matched only at opcode boundaries, and count them.
 * Mirrors Core exactly, including its handling of back-to-back matches.
 */
export function findAndDelete(script: Bytes, needle: Bytes): { script: Bytes; found: number } {
  if (needle.length === 0) return { script, found: 0 };
  const parts: Bytes[] = [];
  let found = 0, pc = 0, pc2 = 0;
  // do { copy; skip matches } while (GetOp(pc)) -- a direct transcription of Core's loop.
  for (;;) {
    parts.push(script.subarray(pc2, pc));
    while (script.length - pc >= needle.length && equal(script.subarray(pc, pc + needle.length), needle)) {
      pc += needle.length;
      found++;
    }
    pc2 = pc;
    const next = reparseNext(script, pc);
    if (next === null) break;
    pc = next;
  }
  if (found === 0) return { script, found };
  parts.push(script.subarray(pc2));
  return { script: concat(...parts), found };
}

/** End offset of the single op starting at `pc`, or null if GetOp would fail there. */
function reparseNext(s: Bytes, pc: number): number | null {
  if (pc >= s.length) return null;
  const op = s[pc];
  let i = pc + 1, n: number;
  if (op > 0x4e) return i;
  if (op < 0x4c) n = op;
  else if (op === 0x4c) { if (i + 1 > s.length) return null; n = s[i]; i += 1; }
  else if (op === 0x4d) { if (i + 2 > s.length) return null; n = s[i] | (s[i + 1] << 8); i += 2; }
  else { if (i + 4 > s.length) return null; n = (s[i] | (s[i + 1] << 8) | (s[i + 2] << 16) | (s[i + 3] << 24)) >>> 0; i += 4; }
  if (i + n > s.length) return null;
  return i + n;
}

function serializeScriptCode(code: Bytes): Bytes {
  const toks = tokenize(code);
  if (!toks.some(t => t.op === OP.OP_CODESEPARATOR)) return concat(varint(code.length), code);
  const out: Bytes[] = [];
  let begin = 0;
  for (const t of toks) {
    if (t.truncated) break;
    if (t.op === OP.OP_CODESEPARATOR) { out.push(code.subarray(begin, t.off)); begin = t.end; }
  }
  out.push(code.subarray(begin));
  const body = concat(...out);
  return concat(varint(body.length), body);
}

/** The exact bytes that get double-SHA256'd (the sighash preimage). Null for the SINGLE bug. */
export function legacySighashPreimage(tx: Tx, nIn: number, scriptCode: Bytes, hashType: number): Bytes | null {
  const acp = !!(hashType & 0x80), single = (hashType & 0x1f) === 3, none = (hashType & 0x1f) === 2;
  if (single && nIn >= tx.vout.length) return null;
  const parts: Bytes[] = [u32le(tx.version)];
  const nInputs = acp ? 1 : tx.vin.length;
  parts.push(varint(nInputs));
  for (let k = 0; k < nInputs; k++) {
    const i = acp ? nIn : k;
    const vin = tx.vin[i];
    parts.push(reverse(fromHex(vin.txid)), u32le(vin.vout));
    parts.push(i !== nIn ? Uint8Array.of(0) : serializeScriptCode(scriptCode));
    parts.push(i !== nIn && (single || none) ? u32le(0) : u32le(vin.sequence));
  }
  const nOutputs = none ? 0 : single ? nIn + 1 : tx.vout.length;
  parts.push(varint(nOutputs));
  for (let o = 0; o < nOutputs; o++) {
    if (single && o !== nIn) parts.push(i64le(-1n), Uint8Array.of(0));
    else parts.push(i64le(tx.vout[o].value), varint(tx.vout[o].script.length), tx.vout[o].script);
  }
  parts.push(u32le(tx.locktime), u32le(hashType));
  return concat(...parts);
}

/** SignatureHash(scriptCode, tx, nIn, hashType, amount, SigVersion::BASE), as msg32 bytes. */
export function legacySighash(tx: Tx, nIn: number, scriptCode: Bytes, hashType: number): Bytes {
  const pre = legacySighashPreimage(tx, nIn, scriptCode, hashType);
  return pre === null ? SIGHASH_ONE : hash256(pre);
}
