// BIP39, BIP32 (hardened derivation), BIP85 and the per-vault seed binding: a port of
// pqb/bip85.py. A vault seed derived here equals the one `pqb init --bip85` derives
// from the same wallet root (test/vectors.json).
import words from './bip39-english.json' with { type: 'json' };
import { base58check } from '@scure/base';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import {
  Bytes, N, Point, concat, fromInt, hash160, hex, hmacSha256, hmacSha512, pbkdf2Sha512, sha256,
  toInt, utf8,
} from './primitives.js';

export const PURPOSE = 83696968;
const HARDENED = 0x80000000;
const WORDLIST_SHA256 = '2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda';
const b58 = base58check(nobleSha256);
// BIP-32 extended-key version bytes. 'test' is the key encoding every non-mainnet chain shares,
// not one of the chains this library offers (see Network in address.ts).
const XPRV: Record<string, 'main' | 'test'> = { '0488ade4': 'main', '04358394': 'test' };

export function wordlist(): string[] {
  const w = words as string[];
  if (hex(sha256(utf8(w.join('\n') + '\n'))) !== WORDLIST_SHA256)
    throw new Error('the bundled BIP39 wordlist is not the canonical English list');
  return w;
}

const nfkd = (s: string) => s.normalize('NFKD');

export function entropyToMnemonic(entropy: Bytes): string {
  if (![16, 20, 24, 28, 32].includes(entropy.length)) throw new Error('BIP39 entropy is 16-32 bytes');
  const bits = entropy.length * 8;
  const cs = bits / 32;
  let n = (toInt(entropy) << BigInt(cs)) | BigInt(sha256(entropy)[0] >> (8 - cs));
  const w = wordlist();
  const out: string[] = [];
  for (let i = 0; i < (bits + cs) / 11; i++) {
    out.unshift(w[Number(n & 0x7ffn)]);
    n >>= 11n;
  }
  return out.join(' ');
}

export function mnemonicToEntropy(mnemonic: string): Bytes {
  const ws = nfkd(mnemonic).toLowerCase().split(/\s+/).filter(Boolean);
  if (![12, 15, 18, 21, 24].includes(ws.length)) throw new Error(`a BIP39 mnemonic has 12-24 words, not ${ws.length}`);
  const index = new Map(wordlist().map((x, i) => [x, i]));
  let n = 0n;
  for (const x of ws) {
    const i = index.get(x);
    if (i === undefined) throw new Error(`"${x}" is not a BIP39 English word`);
    n = (n << 11n) | BigInt(i);
  }
  const total = ws.length * 11;
  const cs = total / 33;
  const entropy = fromInt(n >> BigInt(cs), (total - cs) / 8);
  if (Number(n & ((1n << BigInt(cs)) - 1n)) !== sha256(entropy)[0] >> (8 - cs))
    throw new Error('the mnemonic checksum does not match: a word is wrong or out of order');
  return entropy;
}

export function mnemonicToSeed(mnemonic: string, passphrase = ''): Bytes {
  mnemonicToEntropy(mnemonic);
  const m = nfkd(mnemonic.toLowerCase().split(/\s+/).filter(Boolean).join(' '));
  return pbkdf2Sha512(utf8(m), utf8(nfkd('mnemonic' + passphrase)), 2048);
}

// --------------------------------------------------------------------------- Electrum seeds
function electrumNormalize(s: string): string {
  return s.normalize('NFKD').toLowerCase().replace(/[̀-ͯ]/g, '').split(/\s+/)
    .filter(Boolean).join(' ');
}

export function electrumSeedType(words_: string): 'standard' | 'segwit' | null {
  const h = hex(hmacSha512(utf8('Seed version'), utf8(electrumNormalize(words_))));
  if (h.startsWith('01')) return 'standard';
  if (h.startsWith('100')) return 'segwit';
  return null;
}

// -------------------------------------------------------------------------------------- BIP32
export class Root {
  private constructor(readonly key: bigint, readonly chain: Bytes,
    readonly network: 'main' | 'test' = 'main') {
    if (!(key > 0n && key < N)) throw new Error('invalid BIP32 root key');
  }

  toString() { return `<BIP32 root ${this.fingerprint()}>`; }
  toJSON() { return this.toString(); }          // never serialise the key by accident

  static fromSeed(seed: Bytes, network: 'main' | 'test' = 'main'): Root {
    const i = hmacSha512(utf8('Bitcoin seed'), seed);
    return new Root(toInt(i.slice(0, 32)), i.slice(32), network);
  }

  static fromMnemonic(mnemonic: string, passphrase = '', network: 'main' | 'test' = 'main') {
    return Root.fromSeed(mnemonicToSeed(mnemonic, passphrase), network);
  }

  static fromElectrumSeed(words_: string, passphrase = '', network: 'main' | 'test' = 'main') {
    if (electrumSeedType(words_) === null) throw new Error('not an Electrum seed');
    return Root.fromSeed(pbkdf2Sha512(utf8(electrumNormalize(words_)),
      utf8('electrum' + electrumNormalize(passphrase)), 2048), network);
  }

  /** From a ROOT xprv/tprv only: an account-level key's xpub is often shared, and a quantum
   *  computer turns an xpub back into its private key, and with it every vault below it. */
  static fromXprv(text: string): Root {
    const raw = b58.decode(text.trim());
    const ver = hex(raw.slice(0, 4));
    if (raw.length !== 78 || !(ver in XPRV)) throw new Error('not an extended PRIVATE key (xprv/tprv)');
    if (raw[4] !== 0 || toInt(raw.slice(5, 13)) !== 0n)
      throw new Error(`this xprv is at depth ${raw[4]}, not the wallet ROOT: vault seeds derive from the root only`);
    if (raw[45] !== 0) throw new Error('malformed xprv');
    return new Root(toInt(raw.slice(46, 78)), raw.slice(13, 45), XPRV[ver]);
  }

  xprv(): string {
    const ver = this.network === 'main' ? '0488ade4' : '04358394';
    return b58.encode(concat(Uint8Array.from(ver.match(/../g)!.map((x) => parseInt(x, 16))),
      new Uint8Array(9), this.chain, [0], fromInt(this.key, 32)));
  }

  fingerprint(): string {
    return hex(hash160(Point.BASE.multiply(this.key).toBytes(true)).slice(0, 4));
  }

  /** The private key at a fully hardened path, e.g. m/83696968'/39'/0'/24'/0'. */
  deriveHardened(path: string): bigint {
    const parts = path.split('/');
    if (parts[0] !== 'm') throw new Error('a path starts with m/');
    let k = this.key;
    let c = this.chain;
    for (const p of parts.slice(1)) {
      if (!p.endsWith("'")) throw new Error(`BIP85 paths are hardened at every step: ${path}`);
      const i = Number(p.slice(0, -1)) + HARDENED;
      const d = hmacSha512(c, concat([0], fromInt(k, 32), fromInt(BigInt(i), 4)));
      const il = toInt(d.slice(0, 32));
      if (il >= N) throw new Error('invalid child');
      k = (il + k) % N;
      c = d.slice(32);
      if (k === 0n) throw new Error('invalid child');
    }
    return k;
  }
}

// -------------------------------------------------------------------------------------- BIP85
export const vaultPath = (index: number) => `m/${PURPOSE}'/39'/0'/24'/${index}'`;

export function bip85Entropy(root: Root, path: string): Bytes {
  return hmacSha512(utf8('bip-entropy-from-k'), fromInt(root.deriveHardened(path), 32));
}

/** BIP85 child `index`: 32 bytes of entropy, the 24 words a BIP85 device shows, the path. */
export function child(root: Root, index: number): { entropy: Bytes; words: string; path: string } {
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED) throw new Error('index 0..2^31-1');
  const path = vaultPath(index);
  const entropy = bip85Entropy(root, path).slice(0, 32);
  return { entropy, words: entropyToMnemonic(entropy), path };
}

/** BIP85 child `index` from the node at m/83696968'/39'/0'/24', for a caller that holds that
 *  BIP32 node rather than the root: one more hardened step, then BIP85's HMAC. */
export function childFromNode(nodeKey: bigint, nodeChain: Bytes, index: number): Bytes {
  if (!Number.isInteger(index) || index < 0 || index >= HARDENED) throw new Error('index 0..2^31-1');
  const d = hmacSha512(nodeChain, concat([0], fromInt(nodeKey, 32), fromInt(BigInt(index + HARDENED), 4)));
  const il = toInt(d.slice(0, 32));
  if (il >= N) throw new Error('invalid child');
  const k = (il + nodeKey) % N;
  if (k === 0n) throw new Error('invalid child');
  return hmacSha512(utf8('bip-entropy-from-k'), fromInt(k, 32)).slice(0, 32);
}

/** The key and chain code at m/83696968'/39'/0'/24' (the node childFromNode takes). */
export function vaultParentNode(root: Root): { key: bigint; chain: Bytes } {
  let k = root.key;
  let c = root.chain;
  for (const i of [PURPOSE, 39, 0, 24]) {
    const d = hmacSha512(c, concat([0], fromInt(k, 32), fromInt(BigInt(i + HARDENED), 4)));
    k = (toInt(d.slice(0, 32)) + k) % N;
    c = d.slice(32);
  }
  return { key: k, chain: c };
}

/** A child's entropy from the 24 words a hardware wallet showed for it. */
export function entropyFromChildWords(w: string): Bytes {
  const e = mnemonicToEntropy(w);
  if (e.length !== 32) throw new Error('a vault seed is a 24-word BIP85 child mnemonic');
  return e;
}

/** The seed of the ONE vault a child may back: bound to config, construction version and
 *  network, so one index never reuses one-time secrets across versions. `version` is required:
 *  re-derive an existing lock's seed with the version it was built with (LATEST_VERSION for a
 *  new one). The `real` field is frozen in the message (every vault has real puzzles); changing
 *  it would change every seed. */
export function vaultSeed(childEntropy: Bytes, config: string, network: string,
  version: string): Bytes {
  if (!version || version.includes('|') || config.includes('|'))
    throw new Error('a seed binding needs a configuration and a version without "|"');
  return hmacSha256(childEntropy, utf8(`pqb/vault-seed|hybrid|${config}|${version}|real|${network}`));
}
