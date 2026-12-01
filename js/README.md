# @pqb/core

pqb's PQB (Post-Quantum Bitcoin) vaults in TypeScript, byte for byte the same as the Python
reference: same scripts, same seeds, same spending transactions.

PQB is a hybrid signature scheme: a vault spends only with a hash-based one-time signature (the
HORS witness, which a quantum computer cannot forge) AND an ordinary ECDSA co-signature (which an
attacker without a quantum computer cannot forge). The locking script carries only the co-signing key's
HASH160; the key itself is derived from the vault seed.

| Module | What it does |
|---|---|
| `lock` | `buildLock(config, seed)`: the vault's script, with the real puzzles, sha256, `raw()` descriptor and script hashes. One configuration, `PQB`; the result records the script it was built with (`lock.version`) and is always rebuilt from that. |
| `keys` | BIP39, BIP32, BIP85, Electrum seeds. `Root.fromMnemonic`, `Root.fromElectrumSeed`, and `Root.fromXprv` (roots only: an account xprv is refused). `child(root, N)` gives BIP85 child N. `childFromNode(key, chainCode, N)` does the same from the BIP85 node at `m/83696968'/39'/0'/24'`. `vaultSeed(childEntropy, config, network, LATEST_VERSION)` binds a seed to the PQB script on one network. |
| `spend` | `assemble(lock, funding, outputs, opts)`: the withdrawal. It runs FindAndDelete and the legacy sighash, recovers the keys, resolves the table indices by executing the script, and signs the ECDSA co-signature over the whole script (`cosigSign`: RFC 6979, low S, SIGHASH_ALL only; any other hashtype is refused). It checks the derived co-signing key against the HASH160 in the locking script first. `pinFields` handles the pinning nonce. |
| `deposit` | `depositAddress(seed, network)` and `sweep(seed, utxos, outScript, feeForVsize)`: an ordinary P2WPKH address any wallet can pay, and its signed sweep into the vault. The fee is a function of the signed size, so it settles on the real vsize. |
| `psbt` | `fundingTemplate(vaultScript, amount)` and `checkFunding(signedPsbt, vaultScript, min)`: funding from a PSBT wallet that fills inputs. `checkFunding` refuses a PSBT that pays the vault other than exactly once, or whose fields are duplicated or malformed. |
| `slipstream` | `Slipstream`: the Slipstream API, the default direct-to-miner route for vault transactions, which ordinary nodes don't relay. |
| `vast` | `Vast(key, { relay? })`: vast.ai's API, direct by default. A browser needs `relay` (see `../pqb/relay`), because vast.ai admits only its own web origin. `credit`, `offers`, `instances`, `instance`, `rent`, `setLabel`, `logLines`, `destroy`: what `fleet` needs, and no SSH. |
| `grind` | The puzzle search from the caller's side: `packetsForLock` (the work packets), `problemFromPacket` (what the CUDA grinder reads), `HitChecker` (re-derives every hit; a sample also through the slow canonical path), and `witnessPlan` (solved stages back into a witness). |
| `fleet` | `Fleet`: rent RTX 4090s on vast.ai and grind one stage, through the vast.ai API alone, with no SSH, so it works from a browser. Work rides in `env`, results come back through the log endpoint, control through the instance label, and every box carries a dead-man switch. Boxes are destroyed on every path. |

The cryptography comes from audited libraries only (`@noble/curves`, `@noble/hashes`,
`@scure/base`), pinned exactly, with a committed lockfile.

## How it is kept identical to the Python

`tools/js_vectors.py` writes `test/vectors.json` from the Python implementation, and
`make js-vectors-check` fails if the committed copy drifts. `npm test` checks:

- **Scripts:** all 7 reference scripts, including the published artefact's Core-measured
  hash (`c921210b…bc1c`), and each one's co-signing key and HASH160.
- **Keys and seeds:** BIP85 children and seed bindings; the BIP85 specification vectors; the 24
  BIP39 reference vectors; Electrum seeds against Electrum 4.8.2.
- **Spending transactions:** 6 assembled withdrawals, varying the selection, menu picks, ladder picks,
  pinning nonce and puzzle keys, down to each stage's sighash, FindAndDelete count and revealed
  secrets, and the co-signature's sighash and signature byte for byte.
- **Deposits:** deposit addresses and a signed sweep, RFC 6979 signatures included.
- **Funding PSBTs:** pqb's Python PSBT reader extracts the identical transaction.
- **Clients:** Slipstream and vast.ai against fakes.

`PQB_REGTEST=1 node --test dist/test/regtest.int.test.js` has Bitcoin Core (regtest,
started by `pqb node up`) mine a withdrawal only this library assembled.

## Not here yet

- **A real GPU grind driven from here.** The fleet is tested against a fake vast.ai enforcing the
  measured limits, and the end-to-end test grinds a test vault with the puzzle stages stubbed (a
  ~2^16 partial solve). The real 2^46 search on rented cards has only been driven by
  `pqb cloud grind` (Python).

## Use

```ts
import { Root, child, vaultSeed, buildLock, depositAddress, LATEST_VERSION } from '@pqb/core';
const root = Root.fromMnemonic(words);                 // or Root.fromXprv(rootXprv)
const { entropy } = child(root, 0);                    // BIP85 child #0
const seed = vaultSeed(entropy, 'PQB', 'main', LATEST_VERSION);
const lock = buildLock('PQB', seed);                   // lock.descriptor, lock.script ...
// lock.detail.cosig holds the co-signing key: never log it
const { address } = depositAddress(seed, 'main');
```

This is the same vault `pqb new --bip85 - --index 0` makes
from the same words. Never log `seed` or `lock.detail`: they are the spending authority.
