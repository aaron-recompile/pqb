// The shipped scheme's name. Change it here and nowhere else: everything user-visible goes
// through SCHEME.name.

export const SCHEME = {
  /** the name people see, styled like the bare output types P2PK and P2MS */
  name: 'PQB',
  /** what the letters stand for */
  long: 'Post-Quantum Bitcoin',
  /** the configuration tag, in saved locks and in the bundle */
  config: 'PQB',
  /** one line for headers and cards */
  tagline: 'post-quantum UTXOs under today’s Bitcoin rules, with a hybrid signature: hash-based and ECDSA',
  /** a paragraph for the lock page and the comparison */
  summary: 'A 4.7 kB locking script with a hybrid signature: one-time hash secrets and an ordinary ECDSA signature by the owner, both required. The spender reveals 17 secrets from a table of 109 hash commitments, and three hash puzzles tie that choice to the exact transaction. 64 Grover bits: NIST Category 1, as hard to break as AES-128. The ECDSA co-signature keeps anyone without a quantum computer out even if hash secrets leak.',
} as const;

/** The implementation: this explorer's source, the whitepaper, the CLI and the SDKs. */
export const REPO_URL = 'https://github.com/fireblocks-labs/pqb';
export const WHITEPAPER_URL = 'https://github.com/fireblocks-labs/pqb/blob/main/whitepaper/PQB.pdf';

/**
 * Lock addresses: a lookup identifier for a post-quantum lock, styled like an address.
 * bech32m(hrp, [type (5 bits), ...sha256(scriptPubKey)]), about 64 characters. Not payable: ordinary wallets reject the
 * unknown prefix, which is the point. Fund with the full script; look up with this.
 */
export const LOCK_ADDRESS = {
  /**
   * The prefix carries the scheme as well as the network. QSB is StarkWare's scheme, so a QSB
   * lock addressed pqb1… put this project's name on someone else's work; it now reads qsb1….
   * PQB's own prefixes are unchanged, so every PQB lock address ever shown still resolves.
   */
  hrp: {
    pqb: { mainnet: 'pqb', testnet4: 'tpqb', regtest: 'rpqb' },
    qsb: { mainnet: 'qsb', testnet4: 'tqsb', regtest: 'rqsb' },
    hashlock: { mainnet: 'hlk', testnet4: 'thlk', regtest: 'rhlk' },
  } as Record<string, Record<string, string>>,
  /**
   * 5-bit type, like a segwit version: the first character after the "1" (q = 0, p = 1, z = 2).
   * The prefix now says the same thing, but the type byte stays: it is what an older address
   * carries its family in, so keeping it is what lets those still decode.
   */
  types: { pqb: 0, qsb: 1, hashlock: 2 } as Record<string, number>,
} as const;

export const isShipped = (configTag: string): boolean => configTag === SCHEME.config;

/** How a pqb configuration is labelled in the UI. */
export function schemeLabel(configTag: string): string {
  return isShipped(configTag) ? SCHEME.name : 'unsupported locking script';
}
