// Social cards: the title, description and picture a shared link unfurls into. Crawlers don't run
// the app, so the Worker fills these into the shell per route (worker/index.ts). The pictures are
// static (web/og/*.jpg, from tools/og.py); the words come from the index in KV.

import { short } from '../src/app/format.ts';
import type { Found } from '../src/pq/scan.ts';
import { parseRoute } from '../src/app/state.ts';

export interface Card { title: string; description: string; image: string }

/** What each card's picture says, for a reader who gets the alt text instead of the picture. */
const ALT: Record<string, string> = {
  home: 'Bitcoin a quantum computer can\u2019t steal.',
  learn: 'A Bitcoin locking script that a quantum computer can\u2019t break.',
  compare: 'PQB and QSB, side by side.',
  decode: 'Paste a script. See what it does.',
  tx: 'Watch a spending transaction run, opcode by opcode.',
  lock: 'A UTXO with no public key.',
  block: 'Post-quantum activity, block by block.',
};
export const altFor = (image: string): string => `PQB Explorer: ${ALT[image] ?? ALT.home}`;

const SITE = 'PQB Explorer';
const NETS: Record<string, string> = { testnet4: 'Testnet4', regtest: 'Regtest' };

/** page -> the card drawn for it. Pages not named here fall back to the home card. */
const ART: Record<string, string> = {
  '': 'home', learn: 'learn', configs: 'compare', decode: 'decode', tx: 'tx', block: 'block', address: 'lock',
};

const titled = (s: string, net: string): string => (NETS[net] ? `${NETS[net]} · ${s}` : s);

/** One card. `entry` (the index row, if any) lets it say "a PQB spend in block N". */
export function card(path: string, entry?: Found | null): Card {
  const { net, page, arg } = parseRoute(path);
  const art = ART[page] ?? 'home';
  // Only quote identifier-shaped arguments back, so a crafted link can't write the headline.
  const safe = /^[a-zA-Z0-9]{1,90}$/.test(arg) ? arg : '';
  const id = safe ? short(safe, 8) : '';
  const where = entry ? ` in block ${entry.height.toLocaleString('en-US')}` : '';

  switch (page) {
    case 'learn':
      return {
        title: titled(`How it works · ${SITE}`, net),
        description: 'A Bitcoin locking script a quantum computer can’t break: the threat, the locking script, the grind that ties the secrets to one spending transaction, and the hybrid signature.',
        image: art,
      };
    case 'configs':
      return {
        title: titled(`PQB vs QSB · ${SITE}`, net),
        description: 'Two post-quantum constructions side by side: script size, security in Grover bits, grind cost and chain cost, priced at today’s fee.',
        image: art,
      };
    case 'decode':
      return {
        title: titled(`Decode a script or transaction · ${SITE}`, net),
        description: 'Paste a locking script or a raw transaction and read it opcode by opcode, with every post-quantum stage named. Everything runs in your browser.',
        image: art,
      };
    case 'tx':
      if (entry?.role === 'spend') return {
        title: titled(`${entry.label ?? 'Post-quantum'} spending transaction · ${id} · ${SITE}`, net),
        description: `A post-quantum spending transaction${where}, re-executed opcode by opcode in your browser: the secrets it published, the puzzles it solved, and why no node would relay it.`,
        image: art,
      };
      if (entry) return {
        title: titled(`${entry.label ?? 'Post-quantum'} locking script funded · ${id} · ${SITE}`, net),
        description: `The transaction that funded a post-quantum locking script${where}: a script of several kilobytes with no public key in it, and what it takes to spend one.`,
        image: 'lock',
      };
      return {
        title: titled(id ? `Transaction ${id} · ${SITE}` : `Transaction · ${SITE}`, net),
        description: 'Inputs, outputs and relay policy, with any post-quantum locking script this transaction funds or spends re-executed in your browser.',
        image: art,
      };
    case 'block':
      return {
        title: titled(safe ? `Block ${safe} · ${SITE}` : `Block · ${SITE}`, net),
        description: 'Post-quantum activity in this block: every transaction checked for a locking script being funded and for one being spent.',
        image: art,
      };
    case 'address':
      if (entry) return {
        title: titled(`${entry.label ?? 'Post-quantum'} locking script · ${id} · ${SITE}`, net),
        description: 'A UTXO held by 109 hash commitments and the hash of an owner key: a hybrid signature. Spending it reveals one-time secrets, which is why it is spent exactly once.',
        image: art,
      };
      return {
        title: titled(id ? `Address ${id} · ${SITE}` : `Address · ${SITE}`, net),
        description: 'Balance, transactions, and any post-quantum locking script behind this address.',
        image: art,
      };
    default:
      return {
        title: titled('Post-Quantum Bitcoin Block Explorer', net),
        description: 'Bitcoin a quantum computer can’t steal: UTXOs secured by a hash-based signature scheme. Every post-quantum locking script and spending transaction on the chain, re-executed in your browser.',
        image: art,
      };
  }
}

/** The index row for the transaction or lock this path is about, if the index knows it. */
export function entryFor(path: string, found: Found[], scriptHash?: string | null): Found | null {
  const { page, arg } = parseRoute(path);
  if (page === 'tx') return found.find(f => f.txid === arg.toLowerCase()) ?? null;
  // a lock page is keyed by the lock address, which decodes to the sha256 of the script
  if (page === 'address' && scriptHash) return found.find(f => f.lockId === scriptHash) ?? null;
  return null;
}
