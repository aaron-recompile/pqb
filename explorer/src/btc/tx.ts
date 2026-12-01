// Transactions and blocks: parse, serialise, id, size and weight.

import type { Bytes } from '../lib/bytes.ts';
import { Reader, concat, fromHex, i64le, reverse, toHex, u32le, varint } from '../lib/bytes.ts';
import { hash256 } from '../lib/hash.ts';

export interface TxIn {
  txid: string;          // display (big-endian) hex
  vout: number;
  scriptSig: Bytes;
  sequence: number;
  witness: Bytes[];
}

export interface TxOut {
  value: bigint;         // satoshis
  script: Bytes;
}

export interface Tx {
  version: number;
  vin: TxIn[];
  vout: TxOut[];
  locktime: number;
  segwit: boolean;
  txid: string;
  wtxid: string;
  size: number;
  weight: number;
  vsize: number;
  raw: Bytes;
}

export function readTx(r: Reader): Tx {
  const start = r.o;
  const version = r.i32();
  let segwit = false;
  if (r.b[r.o] === 0 && r.b[r.o + 1] !== 0) {
    const flag = r.b[r.o + 1];
    if (flag !== 1) throw new Error('unknown segwit flag');
    segwit = true;
    r.o += 2;
  }
  const nin = r.varint();
  const vin: TxIn[] = [];
  for (let i = 0; i < nin; i++) {
    const txid = toHex(reverse(r.bytes(32)));
    const vout = r.u32();
    const scriptSig = r.varbytes();
    const sequence = r.u32();
    vin.push({ txid, vout, scriptSig, sequence, witness: [] });
  }
  const nout = r.varint();
  const vout: TxOut[] = [];
  for (let i = 0; i < nout; i++) vout.push({ value: r.i64(), script: r.varbytes() });
  if (segwit) {
    for (const i of vin) {
      const k = r.varint();
      for (let j = 0; j < k; j++) i.witness.push(r.varbytes());
    }
  }
  const locktime = r.u32();
  const raw = r.b.subarray(start, r.o);
  const tx: Tx = { version, vin, vout, locktime, segwit, txid: '', wtxid: '', size: raw.length, weight: 0, vsize: 0, raw };
  const base = serializeTx(tx, false);
  tx.txid = toHex(reverse(hash256(base)));
  tx.wtxid = segwit ? toHex(reverse(hash256(raw))) : tx.txid;
  tx.weight = base.length * 3 + raw.length;
  tx.vsize = Math.ceil(tx.weight / 4);
  return tx;
}

export function parseTx(raw: Bytes | string): Tx {
  const b = typeof raw === 'string' ? fromHex(raw.trim()) : raw;
  const r = new Reader(b);
  const tx = readTx(r);
  if (!r.done) throw new Error('trailing bytes after transaction');
  return tx;
}

export function serializeTx(tx: Pick<Tx, 'version' | 'vin' | 'vout' | 'locktime'>, withWitness = true): Bytes {
  const hasWit = withWitness && tx.vin.some(i => i.witness.length > 0);
  const parts: Bytes[] = [u32le(tx.version)];
  if (hasWit) parts.push(Uint8Array.of(0, 1));
  parts.push(varint(tx.vin.length));
  for (const i of tx.vin) {
    parts.push(reverse(fromHex(i.txid)), u32le(i.vout), varint(i.scriptSig.length), i.scriptSig, u32le(i.sequence));
  }
  parts.push(varint(tx.vout.length));
  for (const o of tx.vout) parts.push(i64le(o.value), varint(o.script.length), o.script);
  if (hasWit) {
    for (const i of tx.vin) {
      parts.push(varint(i.witness.length));
      for (const w of i.witness) parts.push(varint(w.length), w);
    }
  }
  parts.push(u32le(tx.locktime));
  return concat(...parts);
}

export interface BlockHeader {
  hash: string;
  version: number;
  prev: string;
  merkleRoot: string;
  time: number;
  bits: number;
  nonce: number;
}

export function parseHeader(b: Bytes): BlockHeader {
  const r = new Reader(b);
  const version = r.i32();
  const prev = toHex(reverse(r.bytes(32)));
  const merkleRoot = toHex(reverse(r.bytes(32)));
  const time = r.u32(), bits = r.u32(), nonce = r.u32();
  return { hash: toHex(reverse(hash256(b.subarray(0, 80)))), version, prev, merkleRoot, time, bits, nonce };
}

export function parseBlock(raw: Bytes): { header: BlockHeader; txs: Tx[] } {
  const header = parseHeader(raw.subarray(0, 80));
  const r = new Reader(raw, 80);
  const n = r.varint();
  const txs: Tx[] = [];
  for (let i = 0; i < n; i++) txs.push(readTx(r));
  return { header, txs };
}

/** nLockTime as humans read it. The caller passes the time formatter: how a date is written is
 *  the app's business, and this layer only knows which of the two meanings the number has. */
export function describeLocktime(lt: number, time: (unix: number) => string = String): string {
  if (lt === 0) return '0 (none)';
  if (lt < 500_000_000) return `${lt} (block height)`;
  return `${lt} (${time(lt)})`;
}

export const isFinalSequence = (s: number): boolean => s === 0xffffffff;
export const signalsRbf = (tx: Tx): boolean => tx.vin.some(i => i.sequence < 0xfffffffe);
