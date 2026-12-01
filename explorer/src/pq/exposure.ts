// Quantum exposure of an ordinary address: has its public key been published?
//
// Shor's algorithm needs the public key. P2PK and P2TR outputs carry it in the output itself.
// P2PKH, P2WPKH (and P2SH/P2WSH wrapping keys) hide it behind a hash until the first spend
// reveals it, after which any bitcoin still on the address is exposed.

import type { Level } from './classify.ts';

export interface Exposure {
  type: string;
  level: Level;
  title: string;
  detail: string;
}

const pretty = (t: string): string => t.replace(/^v\d_/, '').toUpperCase();

export function addressExposure(type: string, spentCount: number, balance: number): Exposure {
  const t = type.toLowerCase();
  const held = balance > 0;
  if (t === 'v1_p2tr' || t === 'p2tr') {
    return { type: 'P2TR', level: held ? 'critical' : 'warn', title: 'Public key exposed by the output itself',
      detail: 'A Taproot output is a tweaked public key, published the moment the output is created. A quantum computer running Shor’s algorithm can derive the key-path private key from it without ever seeing a spending transaction.' };
  }
  if (t === 'p2pk') {
    return { type: 'P2PK', level: held ? 'critical' : 'warn', title: 'Public key exposed by the output itself',
      detail: 'Pay-to-public-key outputs (including most of the early coinbase outputs) carry the key in the clear.' };
  }
  const hashed = ['p2pkh', 'v0_p2wpkh', 'p2wpkh', 'p2sh', 'v0_p2wsh', 'p2wsh'].includes(t);
  if (hashed && spentCount > 0) {
    return { type: pretty(t), level: held ? 'critical' : 'warn', title: 'Public key revealed by an earlier spending transaction',
      detail: `This address has been spent from ${spentCount} time${spentCount === 1 ? '' : 's'}, which published the key(s) behind its hash. Any UTXOs still here (or sent here later) are reachable by Shor. Address reuse is what turns a hash-protected output into an exposed one.` };
  }
  if (hashed) {
    return { type: pretty(t), level: 'info', title: 'Public key not yet revealed',
      detail: 'The output commits to a hash of the key, and nothing has been spent from this address yet. The key is revealed by the first spending transaction, and a quantum attacker who sees that transaction in a mempool could race it. Hash-protected is better than exposed, but spending still needs ECDSA.' };
  }
  return { type, level: 'info', title: 'Unusual output type', detail: 'No standard exposure rule applies.' };
}
