// Deposit addresses: an ordinary P2WPKH address derived from the vault's seed, and the signed
// sweep that moves one payment into the vault. A port of pqb/seedcli.py.
import { Network, p2wpkh } from './address.js';
import {
  Bytes, N, concat, fromHex, hash160, hash256, hex, hmacSha512, pubkeyOf, signDer, toInt,
  u32le, u64le, utf8, varint,
} from './primitives.js';

// Core's dust threshold for the vault output, and pqb's minimum vault:
// (8 + 3 + 4,696 + 148) B x 3 sat/B = 14,565 for the latest version's script (pqb/seedcli.py
// MIN_VAULT_SATS; test/vectors.json pins it).
export const MIN_VAULT_SATS = 14_565;

export function depositKey(seed: Bytes): bigint {
  const d = hmacSha512(seed, utf8('pqb/deposit-key/v1'));
  return (toInt(d.slice(0, 32)) % (N - 1n)) + 1n;
}

export function depositAddress(seed: Bytes, network: Network) {
  const pub = pubkeyOf(depositKey(seed));
  const { address, scriptPubKey } = p2wpkh(pub, network);
  return { address, scriptPubKey, pubkey: pub };
}

export interface Utxo { txid: string; vout: number; value: number; height?: number }

function txidLE(txid: string): Bytes { return fromHex(txid).reverse(); }

/** BIP143 signature hash for input `i` spending a P2WPKH output worth `amount`. */
function bip143(tx: TxParts, i: number, pubkeyHash: Bytes, amount: number): Bytes {
  const prevouts = concat(...tx.vin.map((v) => concat(txidLE(v.txid), u32le(v.vout))));
  const seqs = concat(...tx.vin.map((v) => u32le(v.sequence)));
  const outs = concat(...tx.vout.map(serOut));
  const v = tx.vin[i];
  const code = concat([0x19, 0x76, 0xa9, 0x14], pubkeyHash, [0x88, 0xac]);
  return hash256(concat(u32le(tx.version), hash256(prevouts), hash256(seqs),
    txidLE(v.txid), u32le(v.vout), code, u64le(BigInt(amount)), u32le(v.sequence),
    hash256(outs), u32le(tx.locktime), u32le(1)));
}

interface TxParts {
  version: number; locktime: number;
  vin: { txid: string; vout: number; sequence: number; witness: Bytes[] }[];
  vout: { value: number; script: Bytes }[];
}

const serOut = (o: { value: number; script: Bytes }) =>
  concat(u64le(BigInt(o.value)), varint(o.script.length), o.script);

function serialize(tx: TxParts, withWitness: boolean): Bytes {
  const ins = concat(varint(tx.vin.length), ...tx.vin.map((v) =>
    concat(txidLE(v.txid), u32le(v.vout), [0x00], u32le(v.sequence))));
  const outs = concat(varint(tx.vout.length), ...tx.vout.map(serOut));
  if (!withWitness) return concat(u32le(tx.version), ins, outs, u32le(tx.locktime));
  const wit = concat(...tx.vin.map((v) =>
    concat(varint(v.witness.length), ...v.witness.map((w) => concat(varint(w.length), w)))));
  return concat(u32le(tx.version), [0x00, 0x01], ins, outs, wit, u32le(tx.locktime));
}

export function vsize(tx: TxParts): number {
  const base = serialize(tx, false).length;
  const total = serialize(tx, true).length;
  return Math.ceil((base * 3 + total) / 4);
}

/** Spend every deposit output in `utxos` to one output, signed (RFC 6979, low-S). Final
 *  sequence: no RBF, the vault records this outpoint. The fee settles on the size of the
 *  transaction actually signed, never an estimate below it. */
export function sweep(seed: Bytes, utxos: Utxo[], outScript: Bytes,
  feeForVsize: (vsize: number) => number) {
  const k = depositKey(seed);
  const pub = pubkeyOf(k);
  const h = hash160(pub);
  const total = utxos.reduce((a, u) => a + u.value, 0);
  const build = (fee: number): TxParts => {
    const tx: TxParts = {
      version: 2, locktime: 0,
      vin: utxos.map((u) => ({ txid: u.txid, vout: u.vout, sequence: 0xffffffff, witness: [] })),
      vout: [{ value: total - fee, script: outScript }],
    };
    tx.vin.forEach((v, i) => {
      const sig = signDer(bip143(tx, i, h, utxos[i].value), k);
      v.witness = [concat(sig, [0x01]), pub];
    });
    return tx;
  };
  let fee = feeForVsize(vsize(build(0)) + utxos.length);
  for (let n = 0; n < 4; n++) {
    if (fee >= total) throw new Error(`the deposit (${total} sats) does not cover the fee (${fee} sats)`);
    const tx = build(fee);
    const need = feeForVsize(vsize(tx));
    if (fee >= need) {
      const raw = serialize(tx, true);
      return { hex: hex(raw), txid: hex(hash256(serialize(tx, false)).reverse()), fee, vsize: vsize(tx) };
    }
    fee = need;
  }
  throw new Error('could not settle the sweep fee');
}
