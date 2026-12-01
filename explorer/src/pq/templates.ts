// The generator's role for every token of every shipped construction version, exported from pqb
// itself by tools/export_templates.py. Matching is by skeleton (opcodes exactly, data pushes by
// length), which tools/export_templates.py checks is seed-independent. A matched lock decodes
// with its own version's template; comparison and stats pages use LATEST (the newest version).

import type { Bytes } from '../lib/bytes.ts';
import { toHex, utf8 } from '../lib/bytes.ts';
import { sha256 } from '../lib/hash.ts';
import { tokenize } from '../btc/script.ts';
import { PQB } from './templates.gen.ts';

export interface Section { context: string; start: number; bytes: number; opcodes: number; note: string }

export interface Template {
  config: string;
  /** the construction version ('v1', ...) this template was built with */
  version: string;
  real_puzzles: boolean;
  public_seed: boolean;
  frozen_sha256: string | null;
  script_bytes: number;
  skeleton_sha256: string | null;
  loose_sha256: string;
  role: number[];
  slot: number[];
  slots: string[];
  slot_notes: string[];
  sections: Section[];
  params: Record<string, unknown>;
  rounds: { r: number; rung: number; predicate: string; selections: unknown[] }[];
  depth_guard: { W: number } | null;
  elided: { stage: string; real: string; sub: string }[];
  model_ops: number;
  peak_stack: number;
}

export interface ConfigRow {
  tag: string;
  /** construction version ('v1', ...) and how people see it ('PQB') */
  version: string;
  label: string;
  summary: string;
  role: string;
  why: string;
  generator: string;
  trusted_setup: boolean;
  rounds: number;
  n: number;
  t: number[];
  gadget: string;
  depth_guard: boolean;
  nullfail_dependence: boolean;
  stages: { m: number; menu_K: number; predicate: string; selector: string; selector_levels: number }[];
  script: { bytes: number; opcodes: number; peak_stack: number; scriptsig_bytes: number; scriptsig_items: number; sha256: string; find_and_delete_nfound: number[] };
  security: { grover_bits: number; sec_bits: number; nist_category_1: boolean; der_trials_log2: number; source: string } | null;
  cost: { gpu_hours: number; grind_usd: number; chain_vb: number | null; chain_usd: number | null; total_usd: number; source: string; menu_blind_factor?: number } | null;
  exposure: { second_broadcast_grover?: number; one_extra_preimage_grover?: number; menu_disclosed_grover?: number } | null;
  /** the ECDSA half of the hybrid signature: an ordinary P2PKH-style check right after the depth guard */
  cosig?: { form: string; script: string; hashtype: string; offset: number; classical_bits: number };
}

export const DATA = PQB as unknown as {
  assumptions: { btc_usd: number; fee_sat_per_vb: number; usd_per_gpu_hour: number; gpu: string; consensus_flags: string[] };
  context_notes: Record<string, string>;
  round_note: string;
  strings: string[];
  /** the newest construction version: what new locks get, and what comparisons quote */
  latest: string;
  /** every construction version the explorer decodes, by id */
  versions: Record<string, ConfigRow>;
  templates: Template[];
};

/** The latest construction version's published numbers: for comparison, home and stats pages. */
export const LATEST: ConfigRow = DATA.versions[DATA.latest];

/** Every construction version, oldest first. */
export const VERSION_IDS: string[] = Object.keys(DATA.versions);

/** How the UI names a lock's construction: plain 'PQB' for the current one. Older scripts are
 *  still decoded, and are labelled neutrally; the UI never talks about versions. */
export function versionLabel(version: string): string {
  const row = DATA.versions[version];
  const name = row ? row.label : 'PQB';
  return version === DATA.latest ? name : `${name} (earlier script)`;
}

/** The research data counts rounds from 0 ("round 0", "r0 …"); the explorer counts from 1. */
export const renumber = (s: string): string =>
  s.replace(/\bround (\d+)/g, (_, n) => `round ${Number(n) + 1}`).replace(/\br(\d+)(?=[ :])/g, (_, n) => `r${Number(n) + 1}`)
   .replace(/\bsel(\d+)\./g, (_, n) => `sel${Number(n) + 1}.`);

export const str = (i: number): string => renumber(DATA.strings[i] ?? '');

/** Same string tools/export_templates.py hashes: opcodes as 2-digit hex, data pushes as P<len>. */
export function skeletonOf(script: Bytes): string {
  return tokenize(script).map(t => (t.data !== undefined && t.op !== 0 ? 'P' + t.data.length : t.op.toString(16).padStart(2, '0'))).join(' ');
}

let bySkeleton: Map<string, Template[]> | null = null;
const byFrozen = new Map<string, Template[]>();

function index(): Map<string, Template[]> {
  if (bySkeleton) return bySkeleton;
  bySkeleton = new Map();
  for (const t of DATA.templates) {
    const k = t.skeleton_sha256 ?? t.loose_sha256;
    if (!bySkeleton.has(k)) bySkeleton.set(k, []);
    bySkeleton.get(k)!.push(t);
    if (t.frozen_sha256) {
      if (!byFrozen.has(t.frozen_sha256)) byFrozen.set(t.frozen_sha256, []);
      byFrozen.get(t.frozen_sha256)!.push(t);
    }
  }
  return bySkeleton;
}

export interface TemplateMatch {
  template: Template;
  /** every configuration with this exact skeleton (byte-identical research twins) */
  aliases: string[];
  /** the construction version the lock was built with */
  version: string;
  /** every version sharing this exact skeleton (normally just `version`) */
  versions: string[];
  /** that version's published row: decode with this, not with LATEST */
  config: ConfigRow;
  /** the lock is the frozen research artefact: its secrets are public */
  publicSeed: boolean;
}

export function matchTemplate(script: Bytes): TemplateMatch | null {
  const idx = index();
  if (script.length < 1000 || script.length > 10_000) return null;
  if (!DATA.templates.some(t => t.script_bytes === script.length)) return null;
  const h = toHex(sha256(utf8(skeletonOf(script))));
  const hits = idx.get(h);
  if (!hits || !hits.length) return null;
  const sha = toHex(sha256(script));
  const frozen = byFrozen.get(sha);
  const t = frozen?.[0] ?? hits[0];
  return {
    template: t,
    aliases: [...new Set(hits.map(x => x.config))],
    version: t.version,
    versions: [...new Set(hits.map(x => x.version))],
    config: DATA.versions[t.version],
    publicSeed: !!frozen,
  };
}

export function sectionAt(t: Template, off: number): Section | undefined {
  for (let i = t.sections.length - 1; i >= 0; i--) if (off >= t.sections[i].start) return { ...t.sections[i], context: renumber(t.sections[i].context) };
  return undefined;
}

/** Shorter section notes than the generator's own (`pqb inspect`), which are the fallback. */
const SECTION_NOTES: Record<string, string> = {
  'depth guard': 'OP_DEPTH pins the unlocking script to exactly W items, so a forger cannot pad the bottom of it for free.',
  'co-signature': 'The ECDSA half of the hybrid signature: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIGVERIFY, an ordinary signature check against the owner’s key, whose hash is all the locking script holds. A spending transaction needs this signature and the hash-based witness both, so revealed hash secrets alone can’t move the bitcoin.',
  pinning: 'A fixed signature is checked against a public key the spender supplies, which forces that key to be the one recovered from this transaction’s own digest. Everything after it hangs off that.',
  'shared chained table': 'The commitments both rounds pick from, each directly above its own dummy signature, so every entry is exactly two items long and entry 57 sits at a depth the script can work out by multiplying. A one-byte floor marker underneath gives those depths a fixed point to count from. A selection copies the chosen commitment with OP_PICK and binds it at once with OP_EQUALVERIFY; the OP_ROLL that follows, at the same index, takes the dummy signature directly under it. That is sound because no 20-byte commitment, and not the floor marker, parses as a DER signature, so a re-selected commitment can never pass its neighbour to OP_CHECKMULTISIG as a signature. One table serves both rounds because it is read at two depths: HASH160 is RIPEMD160(SHA256(x)), so round 1 opens an entry one hash deeper than round 2 does.',
  // research rows only: PQB v1 has no tail, it ends in the last round's OP_CHECKMULTISIG
  tail: 'An explicit OP_TRUE. The script ends by pushing its own true rather than leaving whatever happens to be on the stack to stand for success.',
};

/** On-screen section names, where they differ from the generator's. */
const SECTION_NAMES: Record<string, string> = { 'shared chained table': 'shared table' };

export function sectionName(s: Section): string {
  const n = renumber(s.context);
  return SECTION_NAMES[n] ?? n;
}

export function sectionNote(s: Section, t: Template): string {
  if (s.context.startsWith('round ')) {
    const r = Number(renumber(s.context).split(' ')[1]);
    const tl = (t.params.t_list as number[] | undefined) ?? [];
    const n = tl[r - 1];
    const last = !!t.params.tail_cms && r === tl.length;
    const end = last
      ? 'Ends the script in OP_CHECKMULTISIG, whose result is the final stack item: a bare script succeeds only if that item is true, so this check is enforced exactly as OP_CHECKMULTISIGVERIFY would enforce it, one byte shorter.'
      : 'Ends in OP_CHECKMULTISIGVERIFY.';
    return `Reveals ${n ?? 't'} preimages and checks their dummy signatures. FindAndDelete cuts those from the script that gets hashed, so the entries chosen change the digest: the choice and the transaction are welded together. ${end}`;
  }
  if (s.context === 'pinning' && t.params.gates)
    return 'A signature from a small menu in the locking script, the one whose secret the spender reveals, is checked against a public key the spender supplies, which forces that key to be the one recovered from this transaction’s own digest. Everything after it hangs off that.';
  return SECTION_NOTES[s.context] ?? s.note;
}
