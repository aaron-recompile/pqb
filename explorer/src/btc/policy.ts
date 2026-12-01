// Every relay policy rule a transaction breaks, not just the first.
//
// Relay policy rules only (each node's own rules for what it relays); nothing here is a
// consensus rule.
//
//  - policyReport() looks at one input: the script-verify policy flags, plus the per-input parts
//    of ValidateInputsStandardness and IsStandardTx. It answers "why will nobody relay this spend?"
//  - standardness() looks at the whole transaction: IsStandardTx's own checks, which is what a
//    transaction that merely *creates* a post-quantum lock runs into. It answers "why will nobody
//    relay the transaction that funded it?"
//
// Bitcoin Core stops at the first failure; here every rule is tested on its own.

import type { Bytes } from '../lib/bytes.ts';
import { OP, isPushOnly, tokenize } from './script.ts';
import type { Tx, TxOut } from './tx.ts';
import { CONSENSUS_FLAGS, FLAGS, verifyInput } from './interpreter.ts';

export interface PolicyCheck {
  rule: string;           // Core's name for it
  label: string;          // what a person would call it
  ok: boolean;
  error?: string;         // what the interpreter or check reported
  why: string;            // what the rule is, in one line
}

export interface PolicyReport {
  standard: boolean;
  checks: PolicyCheck[];
  violations: PolicyCheck[];
  bip54Sigops: number;
}

/** MAX_STANDARD_SCRIPTSIG_SIZE and MAX_TX_LEGACY_SIGOPS from policy/policy.h. */
const MAX_SCRIPTSIG = 1650;
const MAX_TX_LEGACY_SIGOPS = 2500;

/** Script-verify flags that are policy, not consensus (legacy-relevant subset of STANDARD_SCRIPT_VERIFY_FLAGS). */
const SCRIPT_RULES: [string, number, string][] = [
  ['CONST_SCRIPTCODE', FLAGS.CONST_SCRIPTCODE, 'a signature check may not find its signature inside the script (no FindAndDelete hits, no OP_CODESEPARATOR)'],
  ['CLEANSTACK', FLAGS.CLEANSTACK, 'exactly one item may be left on the stack'],
  ['STRICTENC', FLAGS.STRICTENC, 'every signature must carry a defined sighash type, every key must be compressed or uncompressed'],
  ['LOW_S', FLAGS.LOW_S, 'every signature’s s must be in the lower half of the curve order'],
  ['NULLFAIL', FLAGS.NULLFAIL, 'a failing signature check must have used an empty signature'],
  ['MINIMALDATA', FLAGS.MINIMALDATA, 'every push and script number must use its shortest encoding'],
  ['DISCOURAGE_UPGRADABLE_NOPS', FLAGS.DISCOURAGE_UPGRADABLE_NOPS, 'reserved NOP opcodes may not be executed'],
];

const LABEL: Record<string, string> = {
  BIP54_SIGOPS: 'Signature-check budget (proposed soft fork)',
  'nonstandard-inputs': 'Spends a standard output type',
  'scriptsig-size': 'Unlocking data within the relay size limit',
  'scriptsig-not-pushonly': 'Unlocking data is data only',
  CONST_SCRIPTCODE: 'No signature hidden inside the script',
  CLEANSTACK: 'Exactly one item left on the stack',
  STRICTENC: 'Only defined signature types',
  LOW_S: 'Signatures in canonical low-S form',
  NULLFAIL: 'Failing checks use an empty signature',
  MINIMALDATA: 'Shortest encodings only',
  DISCOURAGE_UPGRADABLE_NOPS: 'No reserved opcodes',
};

/** CScript::GetSigOpCount(fAccurate = true). */
function accurateSigops(s: Bytes): number {
  let n = 0, last = -1;
  for (const t of tokenize(s)) {
    if (t.truncated) break;
    if (t.op === OP.OP_CHECKSIG || t.op === OP.OP_CHECKSIGVERIFY) n += 1;
    else if (t.op === OP.OP_CHECKMULTISIG || t.op === OP.OP_CHECKMULTISIGVERIFY) n += last >= OP.OP_1 && last <= OP.OP_16 ? last - 0x50 : 20;
    last = t.op;
  }
  return n;
}

/**
 * `prevScripts[i]` is the scriptPubKey input i spends (null if unknown). `nonStandardPrev(i)`
 * says whether Core's Solver would call it NONSTANDARD.
 */
export function policyReport(tx: Tx, nIn: number, prevScripts: (Bytes | null)[], nonStandardPrev: (s: Bytes) => boolean): PolicyReport {
  const checks: PolicyCheck[] = [];
  const spk = prevScripts[nIn]!;
  const ss = tx.vin[nIn].scriptSig;

  // ValidateInputsStandardness: BIP-54 sigops over the whole transaction, then each prevout's type.
  let sigops = 0, sigopsKnown = true;
  tx.vin.forEach((v, i) => {
    sigops += accurateSigops(v.scriptSig);
    const p = prevScripts[i];
    if (p) sigops += accurateSigops(p); else sigopsKnown = false;
  });
  checks.push({
    rule: 'BIP54_SIGOPS', ok: sigops <= MAX_TX_LEGACY_SIGOPS,
    error: sigops > MAX_TX_LEGACY_SIGOPS ? `${sigops} legacy sigops > ${MAX_TX_LEGACY_SIGOPS}` : undefined,
    why: `at most ${MAX_TX_LEGACY_SIGOPS} potentially-executed legacy sigops per transaction, counting the spent scripts (BIP-54, proposed as consensus): ${sigops}${sigopsKnown ? '' : '+ (some prevouts unknown)'} here`,
  });
  const ns = nonStandardPrev(spk);
  checks.push({ rule: 'nonstandard-inputs', label: '', ok: !ns, error: ns ? `input ${nIn} script unknown` : undefined, why: 'the output being spent must be a standard type (bare scripts of this size are not)' });

  // IsStandardTx: scriptSig size and push-only.
  checks.push({ rule: 'scriptsig-size', label: '', ok: ss.length <= MAX_SCRIPTSIG, error: ss.length > MAX_SCRIPTSIG ? `${ss.length} bytes > ${MAX_SCRIPTSIG}` : undefined, why: `scriptSig at most ${MAX_SCRIPTSIG.toLocaleString('en-US')} bytes: ${ss.length.toLocaleString('en-US')} here` });
  const po = isPushOnly(ss);
  checks.push({ rule: 'scriptsig-not-pushonly', label: '', ok: po, error: po ? undefined : 'scriptSig contains non-push opcodes', why: 'the scriptSig may only push data' });

  // Script-verify policy flags, one at a time on top of the consensus flags.
  const base = verifyInput(tx, nIn, spk, { flags: CONSENSUS_FLAGS, trace: false });
  for (const [rule, flag, why] of SCRIPT_RULES) {
    if (!base.ok) { checks.push({ rule, label: '', ok: false, error: 'not tested: the input fails consensus', why }); continue; }
    const r = verifyInput(tx, nIn, spk, { flags: CONSENSUS_FLAGS | flag, trace: false });
    checks.push({ rule, label: '', ok: r.ok, error: r.ok ? undefined : `${r.error}${r.failedAt ? ` (byte ${r.failedAt.off} of the ${r.failedAt.script})` : ''}`, why });
  }
  for (const c of checks) c.label = LABEL[c.rule] ?? c.rule;
  const violations = checks.filter(c => !c.ok);
  return { standard: violations.length === 0, checks, violations, bip54Sigops: sigops };
}

// The whole transaction ----------------------------------------------------------------------

/** IsStandardTx's own limits, from policy/policy.h. A funding tx hits them (bare script output). */
const MAX_STANDARD_TX_WEIGHT = 400_000;
const MIN_STANDARD_TX_NONWITNESS_SIZE = 65;
const TX_MAX_STANDARD_VERSION = 3;
/** DUST_RELAY_TX_FEE, in satoshis per 1,000 virtual bytes. */
const DUST_RELAY_TX_FEE = 3_000;
const MAX_SCRIPT_SIZE = 10_000;

const STD_LABEL: Record<string, string> = {
  version: 'A version number nodes recognise',
  'tx-size': 'Within the relay weight limit',
  'tx-size-small': 'Big enough to relay',
  'scriptsig-size': 'Unlocking data within the relay size limit',
  'scriptsig-not-pushonly': 'Unlocking data is data only',
  scriptpubkey: 'Pays to output types nodes recognise',
  dust: 'Every output worth more than it costs to spend',
  'multi-op-return': 'At most one OP_RETURN output',
};

const isWitnessProgram = (s: Bytes): boolean =>
  s.length >= 4 && s.length <= 42 && (s[0] === 0 || (s[0] >= OP.OP_1 && s[0] <= OP.OP_16)) && s[1] === s.length - 2;
const isUnspendable = (s: Bytes): boolean => (s.length > 0 && s[0] === OP.OP_RETURN) || s.length > MAX_SCRIPT_SIZE;
const varIntLen = (n: number): number => (n < 0xfd ? 1 : n <= 0xffff ? 3 : 5);

/**
 * Core's GetDustThreshold. It scales with the output's size, so a multi-kilobyte bare script's
 * threshold is far above a P2WPKH's 294 sat. 0 for an unspendable output.
 */
export function dustThreshold(script: Bytes): bigint {
  if (isUnspendable(script)) return 0n;
  // the serialised output, plus the cheapest input that could ever spend it
  const spend = isWitnessProgram(script) ? 32 + 4 + 1 + Math.floor(107 / 4) + 4 : 32 + 4 + 1 + 107 + 4;
  const n = 8 + varIntLen(script.length) + script.length + spend;
  return BigInt(Math.floor((n * DUST_RELAY_TX_FEE) / 1000));
}

/**
 * Every IsStandardTx rule, tested over the whole transaction. `isStandardOut` says whether an
 * output script is a template Core's Solver recognises.
 */
export function standardness(tx: Tx, isStandardOut: (s: Bytes) => boolean): PolicyReport {
  const checks: PolicyCheck[] = [];
  const add = (rule: string, ok: boolean, why: string, error?: string) =>
    checks.push({ rule, label: STD_LABEL[rule] ?? rule, ok, why, error: ok ? undefined : error });
  const n = (v: number | bigint) => v.toLocaleString('en-US');
  const which = (ix: number[], noun: string) => `${noun}${ix.length === 1 ? '' : 's'} ${ix.join(', ')}`;

  const okVersion = tx.version >= 1 && tx.version <= TX_MAX_STANDARD_VERSION;
  add('version', okVersion, `nVersion between 1 and ${TX_MAX_STANDARD_VERSION}: ${tx.version} here`, `nVersion ${tx.version}`);

  add('tx-size', tx.weight <= MAX_STANDARD_TX_WEIGHT,
    `at most ${n(MAX_STANDARD_TX_WEIGHT)} weight units (${n(MAX_STANDARD_TX_WEIGHT / 4)} vB): ${n(tx.weight)} wu (${n(tx.vsize)} vB) here`,
    `${n(tx.weight)} weight units`);

  // the serialised transaction without its witness, which is what the lower limit counts
  const baseSize = Math.round((tx.weight - tx.size) / 3) || tx.size;
  add('tx-size-small', baseSize >= MIN_STANDARD_TX_NONWITNESS_SIZE,
    `at least ${MIN_STANDARD_TX_NONWITNESS_SIZE} bytes without the witness: ${n(baseSize)} here`,
    `${n(baseSize)} bytes`);

  const big = tx.vin.map((v, i) => [i, v.scriptSig.length] as const).filter(([, l]) => l > MAX_SCRIPTSIG);
  add('scriptsig-size', big.length === 0, `every scriptSig at most ${n(MAX_SCRIPTSIG)} bytes`,
    big.map(([i, l]) => `input ${i} is ${n(l)} bytes`).join('; '));

  const notPush = tx.vin.map((v, i) => [i, isPushOnly(v.scriptSig)] as const).filter(([, ok]) => !ok).map(([i]) => i);
  add('scriptsig-not-pushonly', notPush.length === 0, 'every scriptSig may only push data',
    `${which(notPush, 'input')} run opcodes`);

  const odd = tx.vout.map((o, i) => [i, o] as [number, TxOut]).filter(([, o]) => !isStandardOut(o.script));
  add('scriptpubkey', odd.length === 0,
    'every output must pay to a template an ordinary node recognises: P2PKH, P2SH, P2WPKH, P2WSH, P2TR, P2PK or OP_RETURN. A bare script is not one of them, and neither is bare multisig (-permitbaremultisig is off by default)',
    odd.map(([i, o]) => `output ${i} is a bare ${n(o.script.length)}-byte script`).join('; '));

  const thresholds = tx.vout.map((o, i) => [i, o, dustThreshold(o.script)] as [number, TxOut, bigint]);
  const dusty = thresholds.filter(([, o, t]) => t > 0n && o.value < t);
  // name the highest threshold: it is a real, non-obvious floor on a lock's value
  const worst = thresholds.reduce((a, b) => (b[2] > a[2] ? b : a), thresholds[0] ?? [0, null, 0n]);
  add('dust', dusty.length === 0,
    `every output must hold more than it would cost to spend it (Core\u2019s dust threshold, which grows with the size of the output)${worst[2] > 0n ? `. The highest here is ${n(worst[2])} sat, on output ${worst[0]}` : ''}`,
    dusty.map(([i, o, t]) => `output ${i} holds ${n(o.value)} sat, under its ${n(t)} sat threshold`).join('; '));

  const dataOuts = tx.vout.filter(o => o.script.length > 0 && o.script[0] === OP.OP_RETURN).length;
  add('multi-op-return', dataOuts <= 1, 'at most one OP_RETURN output', `${dataOuts} OP_RETURN outputs`);

  const violations = checks.filter(c => !c.ok);
  return { standard: violations.length === 0, checks, violations, bip54Sigops: 0 };
}
