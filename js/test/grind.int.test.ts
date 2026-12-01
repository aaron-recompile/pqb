// Integration: a whole withdrawal, from work packets to a mined spend, with @pqb/core doing
// the parts a rented box and a wallet would do. Needs the regtest node from
// `pqb node up` (container pqnode) and pqb on PYTHONPATH; runs only with PQB_REGTEST=1.
//
// The vault is a PQB REHEARSAL (elided puzzles) so the grind is a ~2^16 partial solve rather
// than 2^46: the pipeline is identical, the search is not. Python does the searching (its CPU
// grinder is built for it); this test proves that @pqb/core builds the same work packets,
// re-derives the hits, rebuilds the identical witness, and that Core accepts the result.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import {
  HitChecker, assemble, derPrefixBytes, evaluate, fromHex, hex, packetsForLock,
  parsePacket, pinFields, problemFromPacket, toScript, unrankSubset, witnessPlan,
  type Packet, type SolvedStage,
} from '../src/index.js';
import { rehearsalLock } from './rehearsal.js';

/** The line a grinder would print for a solved stage. */
function hitLine(p: Packet, s: SolvedStage): string {
  if (p.kind === 'pinning') {
    const [lt, seq] = pinFields(s.nonce);
    return `${seq} ${lt} ${s.menuIndex} ${s.variant} ${s.encoding} ${s.ladder + 1}`;
  }
  const live = p.live_slots ?? [...Array(p.table_n ?? 0).keys()];
  const pos = unrankSubset(s.nonce, live.length, p.t!);
  return `${pos.join(',')} ${s.menuIndex} ${s.variant} ${s.encoding} ${s.ladder + 1}`;
}

const ON = process.env.PQB_REGTEST === '1';
const SRC = new URL('../../../pqb/src', import.meta.url).pathname;   // pqb/src
// pqb with rehearsal (elided) vaults: a real one cannot be spent without the 2^46 grind
const REHEARSAL = new URL('../../../pqb/tests/rehearsal.py', import.meta.url).pathname;
const cli = (...a: string[]) => execFileSync('docker', ['exec', 'pqnode', 'bitcoin-cli', '-regtest',
  '-rpcuser=u', '-rpcpassword=p', ...a], { encoding: 'utf8' }).trim();
const pq = (...a: string[]) => execFileSync('python3', [REHEARSAL, '--node', 'docker:pqnode', ...a],
  { encoding: 'utf8', env: { ...process.env, PYTHONPATH: SRC } });

test('packets, hits and witness: @pqb/core matches pqb, and Core mines the result',
  { skip: !ON }, () => {
    const dir = mkdtempSync(join(tmpdir(), 'pqgrind-'));
    const seedHex = Array.from({ length: 32 }, (_, i) => (0x30 + i).toString(16).padStart(2, '0')).join('');
    const seedFile = join(dir, 'seed.hex');
    writeFileSync(seedFile, seedHex + '\n', { mode: 0o600 });
    const v = join(dir, 'v');
    pq('--vault', v, 'init', 'PQB', '--seed-file', seedFile);        // elided: a rehearsal
    // a fresh block first: another test may have spent the UTXOs this wallet would pick
    cli('-rpcwallet=pqw', 'generatetoaddress', '1', cli('-rpcwallet=pqw', 'getnewaddress'));
    pq('--vault', v, 'fund', '--amount', '0.002');
    const dest = cli('-rpcwallet=pqw', 'getnewaddress');
    const G = join(v, 'grind');

    // solve all three stages: export what can be searched, search it, repeat
    for (let stage = 0; stage <= 2; stage++) {
      pq('--vault', v, 'grind', 'export', '--to', dest, '--fee-sats', '8000',
        '--accept-partial-solves');
      pq('grind', 'run', join(G, `stage${stage}.packet.json`), '--partial', '2');
    }

    // 1. the packets: @pqb/core builds the same ones, from the lock and the same template
    const lock = rehearsalLock('PQB', fromHex(seedHex));
    const packets = new Map<number, Packet>();
    const solved = new Map<number, SolvedStage>();
    for (let stage = 0; stage <= 2; stage++) {
      const p = parsePacket<Packet>(readFileSync(join(G, `stage${stage}.packet.json`), 'utf8'));
      packets.set(stage, p);
      const r = JSON.parse(readFileSync(join(G, `stage${stage}.result.json`), 'utf8')).solution;
      solved.set(stage, { stage, nonce: BigInt(r.nonce), variant: r.variant,
        menuIndex: r.menu_index, encoding: r.encoding, ladder: r.ladder, digest: fromHex(r.digest) });
    }
    const pin = solved.get(0)!.nonce;
    // given the transaction pqb bound the grind to, the packets must come out identical
    const mine = packetsForLock(lock, packets.get(0)!.tx_template, { pinNonce: null });
    assert.equal(mine.length, 1, 'only the pinning stage can be searched before it lands');
    for (const k of ['scriptpubkey', 'tx_template', 'kind', 'predicate', 'verify_form',
      'ladder_levels', 'only_33_byte_keys', 'recovery_points_wanted', 'tries_per_nonce',
      'table_n', 'script_sha256'] as const) {
      assert.deepEqual((mine[0] as never)[k], (packets.get(0) as never)[k], `pinning packet: ${k}`);
    }
    const sel0 = witnessPlan(lock, new Map([[0, packets.get(0)!]]),
      new Map([[0, solved.get(0)!]]), { requireFull: false });
    const round = packetsForLock(lock, packets.get(0)!.tx_template,
      { pinNonce: sel0.pinNonce, priorSelections: [] });
    assert.deepEqual(round.map((p) => p.stage), [0, 1], 'stage 1 opens once pinning lands');
    assert.deepEqual(round[1].live_slots, packets.get(1)!.live_slots, 'same live slots');
    assert.deepEqual(round[1].round_table, packets.get(1)!.round_table, 'same table');

    // 2. the hits: each solved line is re-derived here, from the packet, before it counts
    for (const [stage, s] of solved) {
      const p = packets.get(stage)!;
      const got = evaluate(p, s.nonce, s.variant, s.menuIndex, s.encoding, s.ladder);
      assert.ok(got.digest, `stage ${stage} produced a digest`);
      assert.equal(hex(got.digest!), hex(s.digest), `stage ${stage} reproduces from its packet`);
      assert.ok(derPrefixBytes(got.digest!) >= 2, `stage ${stage} is at least a 2-byte partial`);
      // and the fast checker agrees with the canonical path on this hit
      const ck = new HitChecker(p, problemFromPacket(p), derPrefixBytes(got.digest!) * 8);
      const line = hitLine(p, s);
      assert.equal(hex(ck.check(line).digest), hex(s.digest), `stage ${stage} through HitChecker`);
    }

    // 3. the witness: identical to the one pqb signs
    pq('--vault', v, 'sign', '--accept-partial-solves');
    const pySpend = JSON.parse(readFileSync(join(v, 'spend.json'), 'utf8')).raw as string;
    const plan = witnessPlan(lock, packets, solved, { requireFull: false });
    assert.equal(plan.complete, true);
    assert.equal(plan.pinNonce, pin);
    const funding = JSON.parse(readFileSync(join(v, 'funding.json'), 'utf8'));
    const spend = assemble(lock, funding, [[192000, toScript(dest, 'regtest')]], {
      pinNonce: plan.pinNonce!, selection: plan.selection, menuPick: plan.menuPick as never,
      hashPick: plan.hashPick, puzzleKeys: plan.puzzleKeys,
    });
    assert.equal(spend.simError, null);
    assert.equal(spend.hex, pySpend, 'byte-identical to the withdrawal pqb signed');

    // 4. Bitcoin Core mines the TypeScript's bytes
    const block = JSON.parse(cli('generateblock', cli('-rpcwallet=pqw', 'getnewaddress'),
      JSON.stringify([spend.hex])));
    const got = JSON.parse(cli('getblock', block.hash, '1'));
    assert.ok(got.tx.includes(spend.txid), 'Core accepted and mined it');
    assert.equal(cli('gettxout', funding.txid, String(funding.vout)), '', 'the vault is spent');
  });
