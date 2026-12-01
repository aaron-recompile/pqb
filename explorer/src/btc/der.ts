// Signature-encoding predicates from Bitcoin Core's interpreter.cpp. These decide whether a
// byte string is "a valid DER signature", which is exactly the question every hash-to-DER
// puzzle stage asks of a digest.

import type { Bytes } from '../lib/bytes.ts';
import { N } from '../lib/secp256k1.ts';
import { bytesToBigInt } from '../lib/bytes.ts';

/** IsValidSignatureEncoding: strict DER plus one trailing sighash byte (any value). */
export function isValidSignatureEncoding(sig: Bytes): boolean {
  if (sig.length < 9 || sig.length > 73) return false;
  if (sig[0] !== 0x30) return false;
  if (sig[1] !== sig.length - 3) return false;
  const lenR = sig[3];
  if (5 + lenR >= sig.length) return false;
  const lenS = sig[5 + lenR];
  if (lenR + lenS + 7 !== sig.length) return false;
  if (sig[2] !== 0x02) return false;
  if (lenR === 0) return false;
  if (sig[4] & 0x80) return false;
  if (lenR > 1 && sig[4] === 0x00 && !(sig[5] & 0x80)) return false;
  if (sig[lenR + 4] !== 0x02) return false;
  if (lenS === 0) return false;
  if (sig[lenR + 6] & 0x80) return false;
  if (lenS > 1 && sig[lenR + 6] === 0x00 && !(sig[lenR + 7] & 0x80)) return false;
  return true;
}

/** Why a digest is or is not DER: the first rule it breaks, in the order Core checks them. */
export function derFailure(sig: Bytes): string | null {
  if (sig.length < 9 || sig.length > 73) return `length ${sig.length} outside 9..73`;
  if (sig[0] !== 0x30) return `byte 0 is 0x${sig[0].toString(16).padStart(2, '0')}, needs 0x30 (SEQUENCE)`;
  if (sig[1] !== sig.length - 3) return `byte 1 (length) is ${sig[1]}, needs ${sig.length - 3}`;
  const lenR = sig[3];
  if (5 + lenR >= sig.length) return `R length ${lenR} runs past the end`;
  const lenS = sig[5 + lenR];
  if (lenR + lenS + 7 !== sig.length) return `R length ${lenR} + S length ${lenS} do not add up`;
  if (sig[2] !== 0x02) return 'byte 2 needs 0x02 (INTEGER)';
  if (lenR === 0) return 'R is empty';
  if (sig[4] & 0x80) return 'R is negative';
  if (lenR > 1 && sig[4] === 0 && !(sig[5] & 0x80)) return 'R has a needless leading zero';
  if (sig[lenR + 4] !== 0x02) return 'S tag needs 0x02 (INTEGER)';
  if (lenS === 0) return 'S is empty';
  if (sig[lenR + 6] & 0x80) return 'S is negative';
  if (lenS > 1 && sig[lenR + 6] === 0 && !(sig[lenR + 7] & 0x80)) return 'S has a needless leading zero';
  return null;
}

/** How many leading bytes of a digest already look like DER (the "DER prefix" the grinder reports). */
export function derPrefixBytes(d: Bytes): number {
  let n = 0;
  if (d[0] === 0x30) n = 1; else return 0;
  if (d[1] === d.length - 3) n = 2; else return n;
  if (d[2] === 0x02) n = 3; else return n;
  const lenR = d[3];
  if (lenR > 0 && 5 + lenR < d.length) n = 4; else return n;
  if (!(d[4] & 0x80)) n = 5; else return n;
  return n;
}

export function isLowDERSignature(sig: Bytes): boolean {
  if (!isValidSignatureEncoding(sig)) return false;
  const lenR = sig[3];
  const s = bytesToBigInt(sig.subarray(6 + lenR, sig.length - 1));
  return s <= N / 2n;
}

export function isDefinedHashtype(sig: Bytes): boolean {
  if (sig.length === 0) return false;
  const t = sig[sig.length - 1] & ~0x80;
  return t >= 1 && t <= 3;
}

export const SIGHASH = { ALL: 1, NONE: 2, SINGLE: 3, ANYONECANPAY: 0x80 };

export function hashtypeName(t: number): string {
  const base = ({ 1: 'ALL', 2: 'NONE', 3: 'SINGLE' } as Record<number, string>)[t & 0x1f] ?? `0x${(t & 0x1f).toString(16)} (acts as ALL)`;
  return 'SIGHASH_' + base + (t & 0x80 ? '|ANYONECANPAY' : '');
}

/** Split a DER signature into r and s (for display). Null if not strict DER. */
export function splitDer(sig: Bytes): { r: bigint; s: bigint; hashtype: number } | null {
  if (!isValidSignatureEncoding(sig)) return null;
  const lenR = sig[3];
  return {
    r: bytesToBigInt(sig.subarray(4, 4 + lenR)),
    s: bytesToBigInt(sig.subarray(6 + lenR, sig.length - 1)),
    hashtype: sig[sig.length - 1],
  };
}

/**
 * Each byte of a digest read as a signature: which part it is, whether the rules pin its value
 * (0x30, the length, 0x02 tags, the two lengths, the sign bits of R and S), and whether it fits.
 * R's and S's other bytes and the trailing hashtype byte may be anything.
 */
export function sigParts(d: Bytes): { part: 'hdr' | 'r' | 'shdr' | 's' | 'ht' | 'x'; pinned: boolean; ok: boolean }[] {
  const out = [...d].map(() => ({ part: 'x' as 'hdr' | 'r' | 'shdr' | 's' | 'ht' | 'x', pinned: false, ok: false }));
  const n = d.length;
  const set = (i: number, part: 'hdr' | 'r' | 'shdr' | 's' | 'ht', pinned: boolean, ok: boolean) => { if (i < n) out[i] = { part, pinned, ok }; };
  set(0, 'hdr', true, d[0] === 0x30);
  set(1, 'hdr', true, d[1] === n - 3);
  set(2, 'hdr', true, d[2] === 0x02);
  const lenR = d[3], rOk = lenR > 0 && 5 + lenR < n;
  set(3, 'hdr', true, rOk);
  if (!rOk) return out;
  for (let i = 4; i < 4 + lenR; i++) set(i, 'r', i === 4, i === 4 ? !(d[4] & 0x80) : true);
  const lenS = d[5 + lenR], sOk = lenS > 0 && lenR + lenS + 7 === n;
  set(4 + lenR, 'shdr', true, d[4 + lenR] === 0x02);
  set(5 + lenR, 'shdr', true, sOk);
  if (!sOk) return out;
  for (let i = 6 + lenR; i < n - 1; i++) set(i, 's', i === 6 + lenR, i === 6 + lenR ? !(d[6 + lenR] & 0x80) : true);
  set(n - 1, 'ht', false, true);
  return out;
}
