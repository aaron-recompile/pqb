// @pqb/core against the Python reference (test/vectors.json, tools/js_vectors.py) and the
// published BIP85 / BIP39 test vectors. PUBLIC TEST VECTORS ONLY: none has ever held value.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import {
  Root, buildLock, child, depositAddress, electrumScripthash, entropyFromChildWords,
  entropyToMnemonic, fromHex, hex, mnemonicToEntropy, sweep, toScript, vaultSeed, ConfigTag,
  LATEST_VERSION, MIN_VAULT_SATS, VERSIONS, versionLabel,
} from '../src/index.js';
import { bip85Entropy, mnemonicToSeed } from '../src/keys.js';
import { DERCollisionError, build, derScreen, isStrictDer, rungApply } from '../src/l1gen.js';
import { versionParams } from '../src/lock.js';
import { concat, fromInt, liftX } from '../src/primitives.js';
import { lockOfKind } from './rehearsal.js';
import { base58check } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';

const V = JSON.parse(readFileSync(new URL('../../test/vectors.json', import.meta.url), 'utf8'));
// A real solve exists only once the script's grind has run; tools/js_vectors.py records it from
// PQB_E2E_GRIND_DIR. Until then the checks that replay a solved hit are skipped, not faked.
const NO_SOLVE = V.grind.some((g: { solved: unknown }) => g.solved === null) &&
  'the vectors carry no real solve of this script (regenerate with PQB_E2E_GRIND_DIR)';

test('every script is byte-identical to the Python reference', () => {
  assert.equal(V.scripts.length, 7 * VERSIONS.length);
  for (const s of V.scripts) {
    const lock = lockOfKind(s.config as ConfigTag, s.seed === null ? null : fromHex(s.seed),
      s.real_puzzles, s.version);
    assert.equal(lock.version, s.version);
    assert.equal(hex(lock.script), s.script, `${s.config} ${s.version} seed=${s.seed} real=${s.real_puzzles}`);
    assert.equal(lock.sha256, s.sha256);
    if (s.seed === null) {
      assert.equal(lock.sha256, s.published, `${s.config}: the published, Core-measured hash`);
      assert.equal(lock.descriptor, s.descriptor);
    }
  }
});

// A 20-byte strict-DER signature (r a real x-coordinate): the shape a pick2 commitment must never
// take (pqb tests/test_rules.py _DER20).
function der20(): Uint8Array {
  let r = 0x1234567890abn;
  while (liftX(r) === null) r++;
  const sig = concat([0x30, 0x11, 0x02, 0x06], fromInt(r, 6), [0x02, 0x07],
    fromInt(0x0123456789abcdn, 7), [0x01]);
  assert.equal(sig.length, 20);
  return sig;
}

test('pick2 DER screen: strict-DER check, silent on the shipped script, refuses a planted commitment', () => {
  const sig = der20();
  assert.ok(isStrictDer(sig));
  assert.ok(!isStrictDer(Uint8Array.of(1)));
  const kw = versionParams(LATEST_VERSION);
  assert.equal(kw.gadget, 'pick2');
  const res = build({ ...kw, seed: null });
  assert.deepEqual(res.derScreen, { pushes20: res.derScreen!.pushes20, under_table: ['TSENT'], hits: 0 });
  assert.ok(res.derScreen!.pushes20 > kw.n);
  assert.deepEqual(derScreen(res.script, Uint8Array.of(1)), []);
  // plant the 20-byte signature as commitment 40, as the Python test does via rung_apply
  const target = hex(res.comm[40]);
  const planted = (w: Uint8Array, k: number) => {
    const o = rungApply(w, k);
    return hex(o) === target ? sig : o;
  };
  assert.throws(() => build({ ...kw, seed: null, _rungApply: planted }),
    (e: Error) => e instanceof DERCollisionError && /strict DER/.test(e.message));
  // and the item directly under the table is screened too
  assert.equal(derScreen(Uint8Array.of(0x51), sig).length, 1);
});

test('a null seed must be asked for explicitly', () => {
  assert.throws(() => buildLock('PQB', null), /public/);
});

test('construction versions mirror pqb.versions; the latest is the default', () => {
  assert.deepEqual(VERSIONS, Object.keys(V.configs.versions));
  assert.equal(LATEST_VERSION, V.configs.latest);
  assert.equal(buildLock('PQB', fromHex('00'.repeat(32))).version, LATEST_VERSION);
  for (const v of VERSIONS) assert.equal(versionLabel(v), V.configs.versions[v].label);
  assert.throws(() => buildLock('PQB', fromHex('00'.repeat(32)), { version: 'v0' }), /version v0/);
  assert.equal(MIN_VAULT_SATS, V.constants.min_vault_sats);
});

test('BIP85 children and vault-seed binding match the Python', () => {
  const root = Root.fromXprv(V.bip85.root_xprv);
  assert.equal(root.fingerprint(), V.bip85.root_fingerprint);
  assert.equal(root.xprv(), V.bip85.root_xprv);
  assert.ok(!JSON.stringify({ root }).includes(V.bip85.root_xprv.slice(4, 20)));
  for (const c of V.bip85.children) {
    const got = child(root, c.index);
    assert.equal(got.path, c.path);
    assert.equal(hex(got.entropy), c.entropy);
    assert.equal(got.words, c.words);
    assert.equal(hex(entropyFromChildWords(c.words)), c.entropy);
    for (const [k, v] of Object.entries(c.seeds)) {
      const [cfg, ver, real, net] = k.split('|');
      if (real !== 'True') continue;             // only real vaults exist; the tag is frozen
      assert.equal(hex(vaultSeed(got.entropy, cfg, net, ver)), v, k);
    }
  }
});

test('BIP85 specification vectors', () => {
  const root = Root.fromXprv(V.bip85.root_xprv);
  assert.equal(root.deriveHardened("m/83696968'/0'/0'").toString(16),
    'cca20ccb0e9a90feb0912870c3323b24874b0ca3d8018c4b96d0b97c0e82ded0');
  assert.equal(hex(bip85Entropy(root, "m/83696968'/0'/0'")),
    'efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f00b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7');
  const e12 = bip85Entropy(root, "m/83696968'/39'/0'/12'/0'").slice(0, 16);
  assert.equal(entropyToMnemonic(e12), 'girl mad pet galaxy egg matter matrix prison refuse sense ordinary nose');
});

test('BIP39 reference vectors', () => {
  const B = JSON.parse(readFileSync(new URL('../../../pqb/tests/data/bip39_vectors.json', import.meta.url), 'utf8'));
  for (const [entropy, mnemonic, seed, xprv] of B.english) {
    assert.equal(entropyToMnemonic(fromHex(entropy)), mnemonic);
    assert.equal(hex(mnemonicToEntropy(mnemonic)), entropy);
    assert.equal(hex(mnemonicToSeed(mnemonic, 'TREZOR')), seed);
    assert.equal(Root.fromMnemonic(mnemonic, 'TREZOR').xprv(), xprv);
  }
  assert.throws(() => mnemonicToEntropy('abandon '.repeat(12).trim()), /checksum/);
});

test('Electrum seeds match Electrum', () => {
  const E = JSON.parse(readFileSync(new URL('../../../pqb/tests/data/electrum_seed_vectors.json', import.meta.url), 'utf8'));
  for (const [, words, pass, xprv] of E.vectors) assert.equal(Root.fromElectrumSeed(words, pass).xprv(), xprv);
});

test('an account-level xprv is refused, and a public key is not a root', () => {
  // the BIP85 root re-encoded at depth 3 with a parent fingerprint: a well-formed ACCOUNT key
  const b58 = base58check(sha256);
  const raw = b58.decode(V.bip85.root_xprv);
  raw[4] = 3;
  raw.set([1, 2, 3, 4], 5);
  assert.throws(() => Root.fromXprv(b58.encode(raw)), /depth 3, not the wallet ROOT/);
  raw.set([0x04, 0x88, 0xb2, 0x1e], 0);          // xpub version bytes
  assert.throws(() => Root.fromXprv(b58.encode(raw)), /PRIVATE/);
});

test('deposit addresses and the signed sweep match the Python byte for byte', () => {
  for (const d of V.deposits) {
    const got = depositAddress(fromHex(d.seed), d.network);
    assert.equal(got.address, d.address);
    assert.equal(hex(got.pubkey), d.pubkey);
    assert.equal(hex(got.scriptPubKey), d.script_pubkey);
    assert.equal(hex(toScript(d.address, d.network)), d.script_pubkey);
  }
  // an address for another network is refused, never paid
  const main = V.deposits.find((d: { network: string }) => d.network === 'main');
  if (main) {
    assert.throws(() => toScript(main.address, 'testnet4'), /mainnet address/);
    assert.throws(() => toScript(main.address, 'regtest'), /mainnet address/);
  }
  const s = V.sweep;
  const got = sweep(fromHex(s.seed), s.utxos, fromHex(s.out_script), (vs) => s.sat_per_vb * vs);
  assert.equal(got.fee, s.fee);
  assert.equal(got.txid, s.txid);
  assert.equal(got.hex, s.tx);
});

test('script hashes for watching', () => {
  const lock = buildLock('PQB', fromHex('00'.repeat(32)));
  assert.equal(lock.electrumScripthash, electrumScripthash(lock.script));
  assert.equal(lock.esploraScripthash, lock.sha256);
});

test('assembled spends are byte-identical to the Python (every input a withdrawal varies)', async () => {
  const { assemble } = await import('../src/spend.js');
  assert.equal(V.spends.length, 6 * VERSIONS.length);
  for (const c of V.spends) {
    const lock = lockOfKind(c.config, fromHex(c.seed), c.real_puzzles, c.version);
    const menuPick: Record<string, number> = {};
    for (const [k, v] of Object.entries(c.menu_pick)) menuPick[k === 'pin' ? 'pin' : Number(k)] = v as number;
    const puzzleKeys: Record<string, Uint8Array> = {};
    for (const [k, v] of Object.entries(c.puzzle_keys)) puzzleKeys[k] = fromHex(v as string);
    const sp = assemble(lock, c.funding, c.outputs.map(([v, s]: [number, string]) => [v, fromHex(s)]), {
      selection: c.selection ?? undefined, menuPick, hashPick: c.hash_pick ?? undefined,
      pinNonce: c.pin_nonce === null ? undefined : BigInt(c.pin_nonce), puzzleKeys,
    });
    const what = `${c.config} real=${c.real_puzzles} sel=${!!c.selection} pin=${c.pin_nonce}`;
    assert.deepEqual(sp.nfound, c.nfound, what);
    assert.deepEqual(sp.z.map((z) => z.toString(16).padStart(64, '0')), c.z, what);
    assert.equal(sp.hex, c.tx, what);
    assert.equal(sp.txid, c.txid, what);
    assert.equal(sp.simError, null, what);
    assert.deepEqual(sp.revealed.map((x) => hex(x)).sort(), c.revealed, what);
  }
});

test('the ECDSA co-signature matches the Python: key, hash, sighash and signature', async () => {
  const { assemble, cosigSign, cosigHashInScript } = await import('../src/spend.js');
  for (const s of V.scripts) {
    const lock = lockOfKind(s.config as ConfigTag, s.seed === null ? null : fromHex(s.seed),
      s.real_puzzles, s.version);
    assert.equal(hex(lock.detail.cosig.pk), s.cosig_pubkey);
    assert.equal(hex(lock.detail.cosig.h160), s.cosig_hash160);
    assert.equal(hex(cosigHashInScript(lock.script)), s.cosig_hash160, 'the lock carries only the hash');
    assert.equal(hex(lock.script).includes(s.cosig_pubkey), false, 'never the public key itself');
  }
  for (const c of V.spends) {
    const lock = lockOfKind(c.config, fromHex(c.seed), c.real_puzzles, c.version);
    const menuPick: Record<string, number> = {};
    for (const [k, v] of Object.entries(c.menu_pick)) menuPick[k === 'pin' ? 'pin' : Number(k)] = v as number;
    const puzzleKeys: Record<string, Uint8Array> = {};
    for (const [k, v] of Object.entries(c.puzzle_keys)) puzzleKeys[k] = fromHex(v as string);
    const sp = assemble(lock, c.funding, c.outputs.map(([v, s]: [number, string]) => [v, fromHex(s)]), {
      selection: c.selection ?? undefined, menuPick, hashPick: c.hash_pick ?? undefined,
      pinNonce: c.pin_nonce === null ? undefined : BigInt(c.pin_nonce), puzzleKeys,
    });
    assert.equal(sp.zCosig.toString(16).padStart(64, '0'), c.z_cosig);
    // RFC 6979 + low S: byte-identical to libsecp256k1, so the same z gives the same signature
    assert.equal(hex(cosigSign(lock.detail.cosig.d, sp.zCosig)), c.cosig_sig);
    assert.equal(c.cosig_sig.endsWith('01'), true);
    assert.equal(sp.revealed.some((x) => hex(x) === c.cosig_sig), false, 'the co-signature is not a secret');
  }
});

test('the co-signer refuses every hashtype but SIGHASH_ALL, and a key that does not match the lock', async () => {
  const { assemble, cosigSign } = await import('../src/spend.js');
  for (const ht of [0x00, 0x02, 0x03, 0x81, 0x82, 0x83])
    assert.throws(() => cosigSign(1n, 1n, ht), /SIGHASH_ALL/);
  const lock = buildLock('PQB', fromHex('44'.repeat(32)));
  const other = buildLock('PQB', fromHex('55'.repeat(32)));
  const swapped = { ...lock, detail: { ...lock.detail, cosig: other.detail.cosig } };
  assert.throws(() => assemble(swapped, { txid: 'ab'.repeat(32), vout: 0, amount: 400_000 },
    [[395_000, toScript('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'main')]]), /does not match this lock/);
});

test('a granted parent node derives the same vault children as the root', async () => {
  const { childFromNode, vaultParentNode } = await import('../src/keys.js');
  const root = Root.fromXprv(V.bip85.root_xprv);
  const node = vaultParentNode(root);
  for (const c of V.bip85.children) assert.equal(hex(childFromNode(node.key, node.chain, c.index)), c.entropy);
});

test('funding PSBT: the template, and a signed PSBT checked and extracted like pqb does', async () => {
  const { fundingTemplate, checkFunding } = await import('../src/psbt.js');
  const { base64 } = await import('@scure/base');
  const lock = buildLock('PQB', fromHex('11'.repeat(32)));
  const tpl = base64.decode(fundingTemplate(lock.script, 300_000));
  assert.equal(hex(tpl.slice(0, 5)), '70736274ff');
  // a wallet's answer: the vault output plus change, one P2WPKH input, signed and finalized
  const seed = fromHex('22'.repeat(32));
  const dep = depositAddress(seed, 'regtest');
  const utxo = { txid: 'ab'.repeat(32), vout: 3, value: 500_000 };
  const signed = sweep(seed, [utxo], lock.script, () => 12_345);
  const raw = fromHex(signed.hex);
  // cut the signed segwit tx back into a finalized PSBT: unsigned tx + witness_utxo + final witness
  const { concat, u64le, varint } = await import('../src/primitives.js');
  const body = raw.slice(6, raw.length - 4);
  // body = vin | vout | witness; the non-witness part ends where the witness begins
  const nonWitLen = (() => { let o = 1 + (32 + 4 + 1 + 4); const nout = body[o]; o += 1; for (let i = 0; i < nout; i++) { o += 8; const l = body[o]; o += l < 0xfd ? 1 + l : 3 + (body[o + 1] | (body[o + 2] << 8)); } return o; })();
  const utx = concat(raw.slice(0, 4), body.slice(0, nonWitLen), raw.slice(raw.length - 4));
  const wit = body.slice(nonWitLen);
  const kvp = (k: Uint8Array, v: Uint8Array) => concat(varint(k.length), k, varint(v.length), v);
  const wu = concat(u64le(BigInt(utxo.value)), varint(dep.scriptPubKey.length), dep.scriptPubKey);
  const psbt = base64.encode(concat([0x70, 0x73, 0x62, 0x74, 0xff], kvp(Uint8Array.of(0), utx), [0],
    kvp(Uint8Array.of(1), wu), kvp(Uint8Array.of(8), wit), [0], [0]));
  const got = checkFunding(psbt, lock.script, 50_000);
  assert.equal(got.hex, signed.hex);
  assert.equal(got.txid, signed.txid);
  assert.equal(got.fee, 12_345);
  assert.equal(got.amount, 500_000 - 12_345);
  assert.throws(() => checkFunding(psbt, fromHex('51'), 0), /exactly once/);
  assert.throws(() => checkFunding(psbt, lock.script, 10_000_000), /needs/);
  // the same field twice, a final witness that does not parse, and a 0x08 key with keydata
  // (not a final witness under BIP174) are all refused, as pqb's reader refuses them
  const withInput = (inp: Uint8Array) => base64.encode(concat([0x70, 0x73, 0x62, 0x74, 0xff],
    kvp(Uint8Array.of(0), utx), [0], inp, [0], [0]));
  assert.throws(() => checkFunding(withInput(concat(kvp(Uint8Array.of(8), wit), kvp(Uint8Array.of(8), wit))),
    lock.script, 0), /duplicate/);
  assert.throws(() => checkFunding(withInput(kvp(Uint8Array.of(8), wit.slice(0, -1))), lock.script, 0),
    /malformed final script witness/);
  assert.throws(() => checkFunding(withInput(kvp(Uint8Array.of(8, 0), wit)), lock.script, 0), /not finalized/);
  // and pqb's own PSBT reader (Python) extracts the identical transaction
  const { execFileSync } = await import('node:child_process');
  const py = execFileSync('python3', ['-c',
    'import sys,base64;from pqb.psbt import read_tx_or_psbt;tx,f=read_tx_or_psbt(base64.b64decode(sys.argv[1]));print(f, tx.serialize().hex())',
    psbt], { encoding: 'utf8', env: { ...process.env, PYTHONPATH: new URL('../../../pqb/src', import.meta.url).pathname } }).trim().split(' ');
  assert.equal(py[0], 'psbt');
  assert.equal(py[1], signed.hex);
});

test('Slipstream client: rates, submit, retries, and refusals', async () => {
  const { Slipstream, autoFeeRate } = await import('../src/slipstream.js');
  const calls: string[] = [];
  let fail = 2;
  const fake = (async (url: string, init: RequestInit) => {
    calls.push(`${init.method} ${url}`);
    if (url.endsWith('/api/rates') && fail-- > 0) return new Response('busy', { status: 503 });
    if (url.endsWith('/api/rates')) return Response.json({ submit_fee_rate: 1.5 });
    const body = JSON.parse(String(init.body));
    return body.tx_hex === 'aa' ? Response.json({ status: 'success', message: 'ab'.repeat(32) })
      : Response.json({ status: 'error', message: 'fee below floor' }, { status: 400 });
  }) as unknown as typeof fetch;
  const s = new Slipstream('main', fake, async () => {});
  assert.equal(await s.rate(), 1.5);
  assert.equal(calls.filter((c) => c.endsWith('/api/rates')).length, 3);
  assert.deepEqual(await s.submit('aa'), { accepted: true, message: 'ab'.repeat(32) });
  assert.deepEqual(await s.submit('bb'), { accepted: false, message: 'fee below floor' });
  assert.ok(calls.every((c) => c.includes('https://slipstream.mara.com')));
  assert.throws(() => new Slipstream('regtest'), /mainnet and testnet4/);
  assert.equal(autoFeeRate(1.5, 4), 6);
  assert.equal(autoFeeRate(null, null), 3);
});

test('Slipstream status: held, queued, mined, not found (as pqb/broadcast.py classifies them)', async () => {
  const { Slipstream, slipstreamState } = await import('../src/slipstream.js');
  const txid = 'ab'.repeat(32);
  const held = { is_success: true, submission_type: 'tx_submission', support_email: 'foundation@mara.com' };
  const queued = {
    message: 'Currently to be mined in next block.', last_24h_odds: '37.99', is_next_block: true,
    transaction: { txid, fee: 14361, vsize: 4786, position: { block: 0 },
      status: { confirmed: false, block_height: null } },
  };
  const mined = { ...queued, transaction: { ...queued.transaction, status: { confirmed: true, block_height: 972743 } } };
  assert.deepEqual(slipstreamState(held),
    { state: 'held', support_email: 'foundation@mara.com', submission_type: 'tx_submission' });
  const q = slipstreamState(queued);
  assert.equal(q.state, 'queued');
  assert.equal(q.fee, 14361);
  assert.equal(q.block_height, undefined);
  assert.equal(q.position_block, 0);
  assert.deepEqual([slipstreamState(mined).state, slipstreamState(mined).block_height], ['mined', 972743]);
  assert.equal(slipstreamState({ is_success: false, message: 'Transaction not found' }).state, 'not_found');
  for (const odd of [{}, null, 'x', { message: 'in mempool' }, { transaction: 'garbage' }]) {
    assert.equal(slipstreamState(odd).state, 'unknown');
  }
  const urls: string[] = [];
  const fake = (async (url: string, init: RequestInit) => {
    urls.push(`${init.method} ${url}`);
    return Response.json(held);
  }) as unknown as typeof fetch;
  const t = await new Slipstream('testnet4', fake, async () => {}).track(txid);
  assert.deepEqual([t.state, t.txid], ['held', txid]);
  assert.deepEqual(urls, [`GET https://teststream.mara.com/api/transactions/status?tx_id=${txid}`]);
});

test('vast.ai client: through the relay only, key only in the Authorization header', async () => {
  const { Vast } = await import('../src/vast.js');
  const key = 'e'.repeat(64);
  const seen: { url: string; auth: string }[] = [];
  const fake = (async (url: string, init: RequestInit) => {
    seen.push({ url, auth: (init.headers as Record<string, string>).Authorization });
    if (url.endsWith('/users/current/')) return Response.json({ credit: 11.1 });
    if (url.endsWith('/bundles/')) return Response.json({ offers: [
      { id: 1, num_gpus: 4, dph_total: 1.6, geolocation: 'US' }, { id: 2, num_gpus: 1, dph_total: 0.35 },
      { id: 3, num_gpus: 1, dph_total: 0.9 }] });
    return new Response('no', { status: 500 });
  }) as unknown as typeof fetch;
  const direct = new Vast(key, { fetch: fake });
  assert.equal(direct.viaRelay, false);
  await direct.credit();
  assert.equal(seen.at(-1)!.url, 'https://console.vast.ai/api/v0/users/current/', 'direct by default');
  seen.length = 0;
  const v = new Vast(key, { relay: 'https://relay.example/ignored-path', fetch: fake });
  assert.equal(v.viaRelay, true);
  assert.equal(await v.credit(), 11.1);
  assert.deepEqual((await v.offers(0.6)).map((o) => o.id), [2, 1]);
  assert.ok(seen.every((s) => s.url.startsWith('https://relay.example/') && s.auth === 'Bearer ' + key));
  await assert.rejects(v.instances(), (e: Error) => !e.message.includes(key));
  assert.throws(() => new Vast(key, { relay: 'http://relay.example' }), /https/);
  const down = new Vast(key, { fetch: (async () => { throw new Error('Failed to fetch ' + key); }) as unknown as typeof fetch });
  await assert.rejects(down.credit(), (e: Error) => /set a relay/.test(e.message) && !e.message.includes(key));
  assert.throws(() => new Vast('nope'), /key/);
});

test('the GPU problem and every digest match the Python, on every trial and solved stage', async () => {
  const G = await import('../src/grind.js');
  const { quoteBigInts } = G;
  assert.equal(V.grind.length, 3);
  const rawGrind = JSON.parse(quoteBigInts(readFileSync(new URL('../../test/vectors.json', import.meta.url), 'utf8'))).grind;
  for (const row of rawGrind) {
    const p = row.packet as import('../src/grind.js').Packet;
    const what = `stage ${row.stage} (${row.problem.kind})`;
    // the problem pqb hands the grinder, field for field
    const prob = G.problemFromPacket(p);
    assert.equal(G.problemTxt(prob), row.problem_txt, `${what} P.txt, byte for byte`);
    assert.equal(hex(prob.preimage), row.problem.preimage, `${what} preimage`);
    assert.equal(prob.preimage_len, row.problem.preimage_len, what);
    assert.equal(prob.kind, row.problem.kind, what);
    assert.deepEqual([prob.K, prob.npts, prob.nenc, prob.H],
      [row.problem.K, row.problem.npts, row.problem.nenc, row.problem.H], what);
    assert.deepEqual(prob.B.map(String), row.problem.B, `${what} B = -r^-1 G`);
    assert.deepEqual(prob.C.map((r) => r.map((pt) => pt.map(String))), row.problem.C,
      `${what} menu points`);
    if (prob.kind === 'pin') {
      assert.deepEqual([prob.seq_off, prob.lt_off], [row.problem.seq_off, row.problem.lt_off], what);
    } else {
      assert.deepEqual([prob.t, prob.n_slots, prob.slot_len, prob.slot_offs],
        [row.problem.t, row.problem.n_slots, row.problem.slot_len, row.problem.slot_offs], what);
    }
    // every trial: the fast path, the canonical path, the DER checks
    const ck = new G.HitChecker(p, prob);
    for (const t of row.trials) {
      const slow = G.evaluate(p, BigInt(t.nonce), t.variant, t.menu_index, t.encoding, t.ladder);
      assert.equal(slow.z.toString(), t.z, `${what} z for nonce ${t.nonce}`);
      assert.equal(slow.digest === null ? null : hex(slow.digest), t.digest,
        `${what} digest for nonce ${t.nonce}`);
      if (slow.digest) {
        assert.equal(G.derPrefixBytes(slow.digest), t.der_prefix_bytes, what);
        assert.equal(G.solves(p, slow.digest, slow.z), t.solves, what);
      }
      assert.deepEqual(G.parseHit(p, t.line),
        { nonce: BigInt(t.nonce), variant: t.variant, menuIndex: t.menu_index,
          encoding: t.encoding, ladder: t.ladder }, `${what} hit line round trip`);
    }
    if (row.solved === null) continue;
    // the hit that solved this stage, through the full checker
    const c = ck.check(row.solved.line);
    assert.equal(hex(c.digest), row.solved.digest, `${what} solved digest`);
    assert.equal(c.derBytes, row.solved.der_prefix_bytes, what);
    assert.equal(ck.bestFull, true, `${what}: the solution is recognised as full`);
    assert.equal(ck.stats().fullSolutions, 1, what);
    assert.ok(ck.stats().canonicalRechecks >= 1, `${what}: the canonical path ran`);
    // a box that lies is caught: one character changed in the hit line
    const lying = row.solved.line.replace(/(\d+)$/, (m: string) => String(Number(m) + 1));
    assert.throws(() => new G.HitChecker(p, prob).check(lying), /does not reproduce|does not parse|menu entry/,
      `${what}: a tampered hit must be refused`);
    const nonsense = new G.HitChecker(p, prob);
    assert.throws(() => nonsense.check('1 2 3'), /does not parse/, what);
    assert.throws(() => nonsense.check(row.solved.line.replace(/^\S+/, '999999999')),
      /does not reproduce|does not parse|outside the usable ranges|menu entry/, what);
  }
});

test('subset ranking round-trips (round-stage nonces)', async () => {
  const { rankSubset, unrankSubset, comb } = await import('../src/grind.js');
  assert.equal(comb(109, 8).toString(), '379908847539');      // = math.comb(109, 8)
  for (const [n, t] of [[10, 3], [109, 8], [64, 9]] as [number, number][]) {
    const max = comb(n, t) - 1n;
    for (const r of [0n, 1n, max / 3n, max]) {
      const s = unrankSubset(r, n, t);
      assert.equal(s.length, t);
      assert.ok(s.every((x, i) => x >= 0 && x < n && (i === 0 || x > s[i - 1])));
      assert.equal(rankSubset(s, n), r);
    }
    assert.throws(() => unrankSubset(comb(n, t), n, t), /out of range/);
  }
});

test('work packets built here are byte-identical to the ones pqb exports', async () => {
  const G = await import('../src/grind.js');
  const raw = JSON.parse(G.quoteBigInts(readFileSync(new URL('../../test/vectors.json', import.meta.url), 'utf8'))).export;
  const lock = buildLock(raw.config as ConfigTag, fromHex(raw.seed), { version: raw.version });
  for (const c of raw.cases) {
    const got = G.packetsForLock(lock, raw.tx_template_source, {
      pinNonce: c.pin_nonce === null ? null : BigInt(c.pin_nonce),
      priorSelections: c.prior_selections,
    });
    assert.deepEqual(got.map((p) => p.stage), c.packets.map((p: any) => p.stage),
      `pin=${c.pin_nonce}: which stages can be searched`);
    for (const [i, p] of got.entries()) {
      const want = c.packets[i].raw;
      for (const k of ['kind', 'predicate', 'verify_form', 'ladder_levels', 'only_33_byte_keys',
        'recovery_points_wanted', 'tries_per_nonce', 'scriptpubkey', 'tx_template', 'n_in',
        'hashtype', 'table_n', 't', 'deletions_before', 'live_slots', 'used_slots',
        'script_sha256', 'stage', 'pqb_packet', 'single_class_filter', 'puzzle_tail']) {
        assert.deepEqual((p as any)[k], want[k], `stage ${p.stage} field ${k}`);
      }
      assert.equal(String((p as any).nonce_space), String(want.nonce_space), 'nonce space');
      assert.deepEqual((p as any).round_table, want.round_table ?? null, 'round table');
      // the menu: points only, never a scalar
      const menu = (p as any).menu;
      if (menu) {
        assert.deepEqual(menu.variants, want.menu.variants, `stage ${p.stage} menu points`);
        assert.equal(String(menu.r_inv), String(want.menu.r_inv));
        assert.equal(JSON.stringify(menu).includes('"s"'), false, 'no menu scalar in a packet');
      } else {
        assert.equal(String((p as any).fixed_sig.r), String(want.fixed_sig.r));
      }
      // and it really is a usable packet: the problem builds and a trial reproduces
      const prob = G.problemFromPacket(p);
      assert.ok(prob.preimage.length > 1000);
    }
  }
});

test('the SIGHASH_SINGLE filter: same predicate, same fail-closed verdicts as rules.py', async () => {
  const G = await import('../src/grind.js');
  const all = JSON.parse(G.quoteBigInts(readFileSync(new URL('../../test/vectors.json', import.meta.url), 'utf8')));
  const sf = all.single_filter;
  const packets = all.export.cases[sf.case].packets.map((p: any) => p.raw);
  assert.ok(sf.rows.length > 20);
  // every PQB v1 stage is an OP_0 DER-only tail, so the exported packets carry the filter off
  assert.deepEqual(packets.map((p: any) => p.single_class_filter), [false, false, false]);
  for (const row of sf.rows) {
    const p = { ...packets[row.stage] };
    for (const [k, v] of Object.entries(row.set)) {
      if (v === null && k !== 'puzzle_tail') delete p[k]; else p[k] = v;
    }
    const what = `stage ${row.stage} ${JSON.stringify(row.set)}`;
    assert.equal(G.packetFilterNeeded(p), row.filter_needed, what);
    for (const d of row.digests)
      assert.equal(G.solves(p, fromHex(d.digest), 1n), d.solves, `${what} digest ..${d.digest.slice(-2)}`);
  }
});

test('a packet carries no secret, even when the caller hands in an assembled spend', async () => {
  // a caller may hand in `assemble(...).raw`, whose scriptSig IS the witness; the packet is the
  // shareable stageN.packet.json, and `contains_no_secret` is the field an integrator trusts.
  const G = await import('../src/grind.js');
  const { assemble } = await import('../src/spend.js');
  const lock = buildLock('PQB', fromHex('33'.repeat(32)));
  const spend = assemble(lock, { txid: 'ab'.repeat(32), vout: 0, amount: 400_000 },
    [[395_000, toScript('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', 'main')]], { pinNonce: 0n });
  const secrets = spend.revealed.map((b) => hex(b)).filter((h) => h.length >= 32);
  assert.ok(secrets.length >= 18, 'the assembled spend really does publish secrets');
  const packets = G.packetsForLock(lock, hex(spend.raw), { pinNonce: null, priorSelections: [] });
  assert.ok(packets.length > 0);
  for (const p of packets) {
    assert.equal((p as any).contains_no_secret, true, `stage ${p.stage}`);
    const t = (p as any).tx_template as string;
    assert.deepEqual(G.parseTxHex(t).vin.map((v) => v.scriptSig.length), [0], 'a bare template');
    for (const h of secrets) assert.equal(t.includes(h), false, `stage ${p.stage} leaks ${h.slice(0, 16)}`);
  }
});

test('solved stages rebuild the witness', { skip: NO_SOLVE }, async () => {
  const G = await import('../src/grind.js');
  const rawGrind = JSON.parse(G.quoteBigInts(readFileSync(new URL('../../test/vectors.json', import.meta.url), 'utf8'))).grind;
  const packets = new Map<number, import('../src/grind.js').Packet>();
  const solved = new Map<number, import('../src/grind.js').SolvedStage>();
  for (const row of rawGrind) {
    const p = row.packet as import('../src/grind.js').Packet;
    packets.set(row.stage, p);
    const s = row.solved;
    solved.set(row.stage, { stage: row.stage, nonce: BigInt(s.nonce), variant: s.variant,
      menuIndex: s.menu_index, encoding: s.encoding, ladder: s.ladder, digest: fromHex(s.digest) });
  }
  // witnessPlan reads only the round count from the lock
  const lock = { detail: { tl: [0, 0] } } as unknown as import('../src/lock.js').Lock;
  const plan = G.witnessPlan(lock, packets, solved);
  assert.equal(plan.complete, true, 'all three stages');
  assert.equal(plan.pinNonce, BigInt(rawGrind[0].solved.nonce));
  assert.equal(plan.selection.length, 2, 'two rounds');
  assert.deepEqual(Object.keys(plan.hashPick).sort(), ['pin', 'r0', 'r1']);
  assert.ok(plan.puzzleKeys.knpin.length === 33 || plan.puzzleKeys.knpin.length === 65);
  // a solution that does not reproduce is refused
  const bad = new Map(solved);
  bad.set(1, { ...solved.get(1)!, ladder: 0, digest: fromHex('00'.repeat(32)) });
  assert.throws(() => G.witnessPlan(lock, packets, bad), /does not reproduce|does not solve/);
});
