// Integration: a withdrawal assembled by @pqb/core alone is accepted by Bitcoin Core.
// Needs the regtest node from `pqb node up` (`make node-up` in pqb/; container pqnode) and pqb on
// PYTHONPATH; runs only with PQB_REGTEST=1. The seed is a fixed test value on regtest only.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fromHex, toScript } from '../src/index.js';
import { rehearsalLock } from './rehearsal.js';
import { assemble } from '../src/spend.js';

const ON = process.env.PQB_REGTEST === '1';
const cli = (...a: string[]) => execFileSync('docker', ['exec', 'pqnode', 'bitcoin-cli', '-regtest',
  '-rpcuser=u', '-rpcpassword=p', ...a], { encoding: 'utf8' }).trim();
// pqb with rehearsal (elided) vaults: a real one cannot be spent without the 2^46 grind
const REHEARSAL = new URL('../../../pqb/tests/rehearsal.py', import.meta.url).pathname;
const pq = (...a: string[]) => execFileSync('python3', [REHEARSAL, '--node', 'docker:pqnode', ...a],
  { encoding: 'utf8' });

test('Core mines a vault withdrawal that only @pqb/core assembled', { skip: !ON }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'pqjs-'));
  const seedHex = Array.from({ length: 32 }, (_, i) => (0xa0 + i).toString(16)).join('');
  const seedFile = join(dir, 'seed.hex');
  writeFileSync(seedFile, seedHex + '\n', { mode: 0o600 });
  const vault = join(dir, 'v');
  pq('--vault', vault, 'init', 'PQB', '--seed-file', seedFile);          // elided: regtest rehearsal
  // a fresh block first: another test may have spent the UTXOs this wallet would pick
  cli('-rpcwallet=pqw', 'generatetoaddress', '1', cli('-rpcwallet=pqw', 'getnewaddress'));
  pq('--vault', vault, 'fund', '--amount', '0.002');
  const info = JSON.parse(pq('--vault', vault, '--json', 'address'));
  const f = info.funding;
  const lock = rehearsalLock('PQB', fromHex(seedHex));
  assert.equal(lock.sha256, info.script_sha256, 'the TS lock is the vault pqb funded');
  const dest = cli('-rpcwallet=pqw', 'getnewaddress');
  const sp = assemble(lock, { txid: f.txid, vout: f.vout, amount: f.amount },
    [[f.amount - 9000, toScript(dest, 'regtest')]]);
  // relay policy refuses it (CONST_SCRIPTCODE, from FindAndDelete): straight into a block
  const addr = cli('-rpcwallet=pqw', 'getnewaddress');
  const block = JSON.parse(cli('generateblock', addr, JSON.stringify([sp.hex])));
  const got = JSON.parse(cli('getblock', block.hash, '1'));
  assert.ok(got.tx.includes(sp.txid), 'the TS-assembled spend is in the block: Core accepted it');
  assert.equal(cli('gettxout', f.txid, String(f.vout)), '', 'the vault output is spent');
});
