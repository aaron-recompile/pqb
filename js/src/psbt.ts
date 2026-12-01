// Funding a vault from a PSBT wallet (any BIP174 signer that can fill inputs):
//
//   1. fundingTemplate(): a PSBT whose one output pays the vault's raw script. It carries one
//      placeholder input only because a zero-input transaction cannot be serialised unambiguously
//      (it collides with the segwit marker). A wallet that FILLS the template (for example
//      signPsbt({fill: true})) keeps the outputs and chooses its own inputs.
//   2. The wallet selects inputs, adds change, signs, and returns the PSBT WITHOUT broadcasting:
//      relay policy refuses a bare multi-kilobyte output.
//   3. checkFunding(): extract the final transaction and check it pays the vault exactly once,
//      with every input's amount known, before it goes to a miner (slipstream.ts).
import { base64 } from '@scure/base';
import {
  Bytes, concat, equal, fromHex, hash256, hex, u32le, u64le, varint,
} from './primitives.js';

const MAGIC = Uint8Array.of(0x70, 0x73, 0x62, 0x74, 0xff);

function serUnsigned(vin: { txid: string; vout: number; sequence: number }[],
  vout: { value: bigint; script: Bytes }[], version = 2, locktime = 0): Bytes {
  return concat(u32le(version), varint(vin.length),
    ...vin.map((i) => concat(fromHex(i.txid).reverse(), u32le(i.vout), [0x00], u32le(i.sequence))),
    varint(vout.length),
    ...vout.map((o) => concat(u64le(o.value), varint(o.script.length), o.script)),
    u32le(locktime));
}

const kv = (key: Bytes, value: Bytes) => concat(varint(key.length), key, varint(value.length), value);

/** A BIP174 (v0) template paying `amount` sats to the vault. Base64. */
export function fundingTemplate(vaultScript: Bytes, amount: number): string {
  const placeholder = { txid: '00'.repeat(32), vout: 0xffffffff, sequence: 0xffffffff };
  const tx = serUnsigned([placeholder], [{ value: BigInt(amount), script: vaultScript }]);
  return base64.encode(concat(MAGIC, kv(Uint8Array.of(0x00), tx), [0x00], [0x00], [0x00]));
}

// ------------------------------------------------------------------------------------ parsing
class Reader {
  o = 0;
  constructor(readonly b: Bytes) {}
  byte() { if (this.o >= this.b.length) throw new Error('truncated PSBT'); return this.b[this.o++]; }
  take(n: number) {
    if (n < 0 || this.o + n > this.b.length) throw new Error('truncated PSBT');
    const v = this.b.slice(this.o, this.o + n); this.o += n; return v;
  }
  varint(): number {
    const x = this.byte();
    if (x < 0xfd) return x;
    if (x === 0xfd) return this.byte() | (this.byte() << 8);
    if (x === 0xfe) return new DataView(this.take(4).buffer).getUint32(0, true);
    const v = new DataView(this.take(8).buffer).getBigUint64(0, true);
    if (v > BigInt(this.b.length)) throw new Error('varint larger than the PSBT');
    return Number(v);
  }
  u32() { return new DataView(this.take(4).buffer).getUint32(0, true); }
  u64() { return new DataView(this.take(8).buffer).getBigUint64(0, true); }
}

type Map_ = { key: Bytes; value: Bytes }[];

/** The value of a field whose key is the bare type byte (BIP174: these fields have no keydata). */
const field = (m: Map_, type: number): Bytes | undefined =>
  m.find((e) => e.key.length === 1 && e.key[0] === type)?.value;

/** Items in a serialized witness stack (PSBT_IN_FINAL_SCRIPTWITNESS), which must span it exactly. */
function witnessItems(b: Bytes): number {
  const r = new Reader(b);
  let n = -1;
  try {
    n = r.varint();
    for (let i = 0; i < n; i++) r.take(r.varint());
  } catch { n = -1; }
  if (n < 0 || r.o !== b.length) throw new Error('malformed final script witness');
  return n;
}

function readMap(r: Reader): Map_ {
  const out: Map_ = [];
  for (let guard = 0; guard < 10_000; guard++) {
    const kl = r.varint();
    if (kl === 0) return out;
    const key = r.take(kl);
    if (out.some((e) => equal(e.key, key))) throw new Error('duplicate PSBT key');
    out.push({ key, value: r.take(r.varint()) });
  }
  throw new Error('PSBT map too large');
}

function parseUnsigned(b: Bytes) {
  const r = new Reader(b);
  const version = r.u32();
  const nin = r.varint();
  if (nin === 0) throw new Error('an unsigned transaction with no inputs');
  const vin = [];
  for (let i = 0; i < nin; i++) {
    const txid = hex(r.take(32).reverse());
    const vout = r.u32();
    const sl = r.varint();
    if (sl !== 0) throw new Error('PSBT unsigned tx must have empty scriptSigs');
    vin.push({ txid, vout, sequence: r.u32() });
  }
  const nout = r.varint();
  const vout = [];
  for (let i = 0; i < nout; i++) vout.push({ value: r.u64(), script: r.take(r.varint()) });
  const locktime = r.u32();
  if (r.o !== b.length) throw new Error('trailing bytes after the unsigned transaction');
  return { version, vin, vout, locktime };
}

export interface SignedFunding {
  /** the final transaction, witness included, hex */
  hex: string; txid: string; vsize: number; fee: number; vout: number; amount: number;
  inputsKnown: boolean;
  /** every output the transaction pays, in order; the vault's is at `vout` */
  outputs: { value: number; script: string }[];
  /** what the inputs hold in total, or -1 when the PSBT did not say (`inputsKnown` false) */
  inTotal: number;
}

/** Extract the final transaction from a signed, finalized PSBT and check it pays `vaultScript`
 *  exactly once, at least `minAmount` sats. Refuses anything it cannot fully account for. */
export function checkFunding(psbtBase64: string, vaultScript: Bytes, minAmount = 0): SignedFunding {
  const raw = base64.decode(psbtBase64.trim());
  if (!equal(raw.slice(0, 5), MAGIC)) throw new Error('not a PSBT');
  const r = new Reader(raw.slice(5));
  const global = readMap(r);
  const utx = field(global, 0x00);
  if (!utx) {
    if (field(global, 0xfb)) throw new Error('PSBT version 2 is not supported; export a version 0 PSBT');
    throw new Error('PSBT has no unsigned transaction');
  }
  const tx = parseUnsigned(utx);
  const ins = tx.vin.map(() => readMap(r));
  tx.vout.forEach(() => readMap(r));
  if (r.o !== r.b.length) throw new Error('trailing bytes after the PSBT');

  const pays = tx.vout.map((o, i) => [i, o] as const).filter(([, o]) => equal(o.script, vaultScript));
  if (pays.length !== 1) throw new Error(`the transaction pays the vault ${pays.length} times; it must be exactly once`);
  const [vout, out] = pays[0];
  const amount = Number(out.value);
  if (amount < minAmount) throw new Error(`the vault would hold ${amount} sats, under the ${minAmount} it needs`);

  let inputsKnown = true;
  let inSum = 0n;
  const finals = ins.map((m, i) => {
    const finalSig = field(m, 0x07);
    const wit = field(m, 0x08) ?? null;
    if (finalSig === undefined && wit === null)
      throw new Error(`input ${i} is not finalized: sign (and finalize) it before handing it back`);
    const items = wit === null ? 0 : witnessItems(wit);
    const wu = field(m, 0x01);
    if (wu) {
      if (wu.length < 9) throw new Error(`input ${i}: malformed witness UTXO`);
      inSum += new DataView(wu.slice(0, 8).buffer).getBigUint64(0, true);
    } else inputsKnown = false;
    return { sig: finalSig ?? new Uint8Array(0), wit, items };
  });
  // a segwit serialisation only when some input has a witness item: an all-empty witness
  // section is "superfluous witness record" to every node (pqb/psbt.py `extract`)
  const segwit = finals.some((f) => f.items > 0);
  const body = concat(varint(tx.vin.length),
    ...tx.vin.map((v, i) => concat(fromHex(v.txid).reverse(), u32le(v.vout), varint(finals[i].sig.length), finals[i].sig, u32le(v.sequence))),
    varint(tx.vout.length),
    ...tx.vout.map((o) => concat(u64le(o.value), varint(o.script.length), o.script)));
  const nonWit = concat(u32le(tx.version), body, u32le(tx.locktime));
  const full = segwit
    ? concat(u32le(tx.version), [0x00, 0x01], body,
      ...finals.map((f) => f.wit ?? Uint8Array.of(0x00)), u32le(tx.locktime))
    : nonWit;
  const outSum = tx.vout.reduce((a, o) => a + o.value, 0n);
  const fee = inputsKnown ? Number(inSum - outSum) : -1;
  if (inputsKnown && fee < 0) throw new Error('the outputs exceed the inputs');
  const vsize = Math.ceil((nonWit.length * 3 + full.length) / 4);
  // every output, not only the vault's: a confirmation that shows one of several is a misleading
  // confirmation, and only the caller knows which of the others are its own change
  const outputs = tx.vout.map((o) => ({ value: Number(o.value), script: hex(o.script) }));
  return { hex: hex(full), txid: hex(hash256(nonWit).reverse()), vsize, fee, vout, amount,
    inputsKnown, outputs, inTotal: inputsKnown ? Number(inSum) : -1 };
}
