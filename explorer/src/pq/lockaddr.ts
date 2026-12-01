// Lock addresses: pqb1q… (PQB), qsb1p… (QSB), with t…/r… prefixes on the test networks.
// The prefix names the scheme, so a QSB lock is not addressed under this project's name.
// The payload is a type byte and the 32-byte sha256 of the locking script: the "script hash"
// that mempool.space/Esplora (/scripthash/<hash>) and Electrum servers (byte-reversed) index.

import { fromHex, isHex, toHex } from '../lib/bytes.ts';
import { bech32mDecode, bech32mEncode, convertBits } from '../lib/bech32.ts';
import { LOCK_ADDRESS, SCHEME } from './brand.ts';

export type LockFamily = 'pqb' | 'qsb' | 'hashlock';

/** Every prefix in use, as [hrp, family, network]. */
function hrpTable(): Array<[string, LockFamily, string]> {
  const out: Array<[string, LockFamily, string]> = [];
  for (const [family, byNetwork] of Object.entries(LOCK_ADDRESS.hrp))
    for (const [network, hrp] of Object.entries(byNetwork)) out.push([hrp, family as LockFamily, network]);
  return out;
}

/** Does this look like a lock address at all? The router asks before choosing a page. */
export function isLockAddress(s: string): boolean {
  const lower = s.toLowerCase();
  return hrpTable().some(([hrp]) => lower.startsWith(hrp + '1'));
}

export function encodeLockAddress(scriptHash: string, network: string, family: LockFamily): string {
  if (!isHex(scriptHash, 32)) throw new Error('script hash must be 32 bytes of hex');
  const byNetwork = LOCK_ADDRESS.hrp[family] ?? LOCK_ADDRESS.hrp.pqb;
  const hrp = byNetwork[network] ?? byNetwork.mainnet;
  const type = LOCK_ADDRESS.types[family] ?? 2;
  // like a segwit version: the type is its own 5-bit value, so it is the first character after "1"
  const data5 = [type, ...convertBits([...fromHex(scriptHash.toLowerCase())], 8, 5, true)!];
  return bech32mEncode(hrp, data5);
}

export interface DecodedLockAddress { network: string[]; family: LockFamily; scriptHash: string }

/** Null if it is not a lock address at all; throws with a reason if it is one but invalid. */
export function decodeLockAddress(s: string): DecodedLockAddress | null {
  const lower = s.toLowerCase();
  const table = hrpTable();
  const hrp = [...new Set(table.map(([h]) => h))].find(h => lower.startsWith(h + '1'));
  if (!hrp) return null;
  const d = bech32mDecode(s);
  if (!d) throw new Error('checksum mismatch: the address has a typo');
  const type = d.data5[0];
  const bytes = convertBits(d.data5.slice(1), 5, 8, false);
  if (!bytes || bytes.length !== 32) throw new Error('wrong length for a locking script address');
  const family = (Object.entries(LOCK_ADDRESS.types).find(([, v]) => v === type)?.[0] ?? null) as LockFamily | null;
  if (!family) throw new Error(`unknown locking script type ${type}`);
  // Family comes from the type byte, not the prefix, so an address written before the prefixes
  // named the scheme still decodes to the scheme it always meant.
  const network = [...new Set(table.filter(([h]) => h === d.hrp).map(([, , n]) => n))];
  return { network, family, scriptHash: toHex(Uint8Array.from(bytes)) };
}

/** A lock's family from a stored label (older entries only kept the label). */
export function familyOfLabel(label: string | undefined): LockFamily {
  if (!label) return 'hashlock';
  if (label === SCHEME.name) return 'pqb';
  if (/^QSB/.test(label)) return 'qsb';
  return 'hashlock';
}
