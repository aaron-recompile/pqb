import { SCHEME } from './brand.ts';

// Index seed: the post-quantum transactions the explorer knows the txid of, so every network
// lists them even while its index is still building or unreachable. Everything here is a fact an
// indexer produces (txid, role, lock, amount, height), and every one of them is re-derived from
// the transaction itself when it is opened. Nothing here describes or editorialises a script.

export interface KnownTx {
  txid: string;
  network: string;
  role: 'funding' | 'spend';
  lockId: string;
  label: string;
  value: number;       // sats in the lock
  height: number;
  time: number;
  vout?: number;
  vin?: number;
}

const QSB = 'd1cb69194e5e0720ff9eda420db67df6f2b54747ee9c90ff6b9450cffa51f56f';
const QSB_DRY = 'b326445ae5334ea2167c7282f1f9010789c2884be9041457ca12bdc7fb51359c';
const PQB_DEMO = 'b843a675e955f55c607003f7eb5e6b9479d71941958298e3fe4aa4670066d407';
const QSB_LABEL = 'QSB';
// The first PQB v1 vault on mainnet (4,696-byte script). Its lock's block was scanned before the
// explorer knew the v1 template, so the index alone would miss it. Same for the testnet4 v1 lock.
const PQB_V1_MAIN = '94ff13a690e817e765afdce95739ed280166b924c229ddc654df8d98c6cc64fe';
const PQB_V1_TEST4 = '45305de8efba1a6e87d9fea7eaff7d1d533de9600bb0cc8b377a9b94b350d9de';

export const KNOWN_TXS: KnownTx[] = [
  { txid: '0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757', network: 'mainnet', role: 'spend', vin: 0, lockId: PQB_V1_MAIN, label: SCHEME.name, value: 17730, height: 975838, time: 1794686802 },
  { txid: '7bad128d9968b6256977061ea896b838fd2564a51d1dd6ecc9c95bc4c0d66788', network: 'mainnet', role: 'funding', vout: 0, lockId: PQB_V1_MAIN, label: SCHEME.name, value: 17730, height: 975813, time: 1794670628 },
  { txid: 'cab358a3d8b08341ebaf38172b09e0f0d95c8d696c7668e48a80bdac1f55f900', network: 'testnet4', role: 'funding', vout: 0, lockId: PQB_V1_TEST4, label: SCHEME.name, value: 15480, height: 161350, time: 1794689944 },
  { txid: '305a24ffea912b9cf428f29ebf952321c96dab5bab284fc0d0801562f5abab07', network: 'mainnet', role: 'spend', vin: 1, lockId: QSB, label: QSB_LABEL, value: 10000, height: 964199, time: 1787777314 },
  { txid: '43d8d42e3c2b986cd3791eae6ee09775eab2b16b78705305ded2e7b45a23c8b4', network: 'mainnet', role: 'funding', vout: 0, lockId: QSB, label: QSB_LABEL, value: 10000, height: 958306, time: 1784222213 },
  { txid: 'ff70bb3068c8692e391c3f848118724365985547c2a30c1cfc425a86ff3e2072', network: 'mainnet', role: 'funding', vout: 0, lockId: QSB_DRY, label: QSB_LABEL, value: 50000, height: 949973, time: 1779129004 },
  { txid: '32ddded68e0b202bd01a8e190569920a471e71a318b234f3802be81ebf1fd219', network: 'regtest', role: 'spend', vin: 0, lockId: PQB_DEMO, label: SCHEME.name, value: 100000, height: 103, time: 1794611326 },
  { txid: 'd6ac5e288bdcd050c0f5e8436fe331c45318f68cdb364ad41ffbdd7dca5f6ba2', network: 'regtest', role: 'funding', vout: 0, lockId: PQB_DEMO, label: SCHEME.name, value: 100000, height: 102, time: 1794611326 },
];
