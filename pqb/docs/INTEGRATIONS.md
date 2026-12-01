# Using a vault from the wallets and tools you already have

A pqb vault can't have an address. It is a 4,696-byte bare legacy script: P2SH caps redeem scripts
at 520 bytes, and segwit and taproot don't have FindAndDelete, which the construction depends on.
So no wallet's "Send to" box will take one. Ordinary tools *can* build and sign transactions with
any output script, track any script by its hash, and pass PSBTs around, and that covers everything
a vault needs:

| need | standard | pqb |
|---|---|---|
| pay into it | a raw output script; BIP174 PSBT | `pqb fund --request DIR` / `--import FILE` |
| watch it | `raw()` descriptor (BIP385), Electrum scripthash, Esplora `/scripthash` | `pqb watch` |
| spend it | BIP174 PSBT with PSBT_IN_FINAL_SCRIPTSIG | `pqb sign --psbt FILE` |
| broadcast it | miner-direct: MARA Slipstream's public API | `--via slipstream\|file` |

Both of a vault's transactions obey every **consensus rule** and break **relay policy rules**: the
funding transaction pays a bare multi-kilobyte script, and the spending transaction spends one. A default node or
a public explorer refuses both (`scriptpubkey`, `bad-txns-nonstandard-inputs`). Never broadcast
either from an ordinary wallet; let pqb send it, so it records what happened.

---

## Funding it from another wallet

```console
$ pqb fund --request ./req --amount 0.01
```

pqb reads mainnet and testnet4 from mempool.space, which sees your IP address and your scripts;
`--esplora URL` or `--node URL` uses your own server or node instead. A vault knows its network.
Commands use the vault `pqb new` made last; `--vault NAME` picks another (`pqb list` shows them). Options may go before or
after the subcommand.

This writes `funding-request.json` (the script, its descriptor, both script hashes), an unfunded
transaction, a PSBT template (`funding.psbt`), and the same output in Electrum's `script(...)`
syntax. Sign it in any of:

- **A PSBT wallet that fills inputs.** Load or paste `req/funding.psbt` (base64). It has the vault
  output and one placeholder input; the wallet picks its own inputs, adds change and signs. Save the
  signed PSBT without broadcasting it. It is byte-identical to `@pqb/core`'s `fundingTemplate`.
- **Bitcoin Core.** Run `fundrawtransaction $(cat req/unfunded.hex) '{"fee_rate": 5}' false`, then
  `signrawtransactionwithwallet`. Core picks the inputs and adds change. Use a `fee_rate` at or
  above Slipstream's current floor: `fund --import` refuses anything lower before it sends.
  Run Core on the same network, for example `-testnet4`.
- **Electrum (GUI).** Paste `req/electrum-payto.txt` into the Send tab's "Pay to" field and put the
  amount in the Amount field (on the Pay-to line itself Electrum reads it in the wallet's display
  unit). Sign, then export the signed transaction without broadcasting it. pqb checks that the
  script survives Electrum's re-encoding byte for byte, and refuses to write the file if it would
  not. `electrum payto` on the command line does **not** accept `script(...)`, so use the GUI.

Then hand it back:

```console
$ pqb fund --import signed.hex --via slipstream
```

`--via node` and `--via file` are the alternatives to `--via slipstream`.

The import accepts raw hex or a finalized PSBT. It refuses a transaction that pays the vault more
than once, or less than 14,565 sats (Core's dust threshold for its 4,696-byte output).

**Hardware wallets:** HWI documents that Trezor refuses arbitrary output scripts and that Coldcard
signs only single-key and multisig. Pay a [deposit address](#a-deposit-address-any-wallet-can-pay)
instead: any wallet, hardware wallet or exchange can.

## Watching it

```console
$ pqb watch                     # mempool.space
$ pqb --node URL watch          # your node
$ pqb watch --record
```

`--record` adopts a funding output found on chain.

`watch` prints the three standard ways to look up a script, so a vault needs no custom indexer:
- the vault's `raw(<script>)#checksum` descriptor;
- its Electrum scripthash: sha256 of the script, byte-reversed;
- its Esplora scripthash: sha256 of the script, not reversed (checked against mempool.space,
  where the reversed form returns an empty history).

It records the funding confirming and the spending transaction being mined. The spending transaction's txid is third-party
malleable, so a spending transaction with a different txid but identical outputs still counts. It raises an alert
if the output is spent by anything else, and warns if the vault has been paid twice.

Bitcoin Core can watch a vault without pqb and without keys:

```console
$ bitcoin-cli createwallet pqwatch true true "" false true
$ bitcoin-cli -rpcwallet=pqwatch importdescriptors '[{"desc": "raw(...)#...", "timestamp": "now"}]'
```

## Spending it as a PSBT

`pqb sign --psbt spend.psbt` also writes the spending transaction as a BIP174 (version 0) PSBT:
- the vault input is finalized (PSBT_IN_FINAL_SCRIPTSIG), with the funding transaction as its UTXO;
- three proprietary fields (identifier `pqb`) carry the script's sha256, the configuration, and a
  warning;
- Bitcoin Core's `decodepsbt` reads all of it, and `finalizepsbt` extracts exactly the transaction
  pqb built. The tests check both.

It carries the whole witness. Until it is mined, treat it like a signed transaction, and publish it
only through `pqb broadcast`, which locks the vault first.

The spending transaction can't take other inputs after the grind: the grind fixes the pinning nonce, and every
input's SIGHASH_ALL signature covers the finished transaction.

## Broadcasting: `--via`

**Only a miner-direct route works for a vault.**

- **Bitcoin Core refuses both transactions.** The funding is refused `scriptpubkey` (a bare
  NONSTANDARD output), the spending transaction `bad-txns-nonstandard-inputs`.
- **Core with `-acceptnonstdtxn=1`** (test networks only) relays the funding but still refuses the
  spending transaction: `mempool-script-verify-flag-failed (Signature is found in scriptCode)`. That is the
  CONST_SCRIPTCODE relay policy flag, and every vault spending transaction trips it, because FindAndDelete is the
  construction. Under Core's `VerifyScript` a PQB spending transaction also fails STRICTENC (the fixed hashtype
  bytes), CLEANSTACK and NULLFAIL. `-acceptnonstdtxn` relaxes none of them.
- **Libre Relay** doesn't help either. Its current source (`libre-relay-v30.2-2`) still sets
  CONST_SCRIPTCODE and still rejects NONSTANDARD outputs and inputs.
- **MARA Slipstream's published mempool policy** lists `CONST_SCRIPTCODE: Disabled`, scriptSig
  push-only up to 10 kvB, and 3,991,000 WU. **It accepts PQB transactions, the locking transaction and the spending transaction,
  and approves them automatically**. It is the route pqb uses by default.

| route | what happens |
|---|---|
| `slipstream` | [MARA Slipstream](https://slipstream.mara.com) through its public, unauthenticated API ([OpenAPI](https://slipstream.mara.com/docs/)): `POST /api/transactions`, after the vault is locked and the bytes are in `outbox/`. Mainnet and testnet4 (`teststream.mara.com`). The fee rate must be at least `submit_fee_rate` from `/api/rates`. MARA mines about 5 % of blocks: expect hours |
| `generateblock` | regtest only: mined into a block on your node |
| `file` | the raw transaction in `outbox/`, for a miner you know, or to paste into the Slipstream web form |
| `node` | `sendrawtransaction` on `--node`. Works only for the funding, only on test networks, and only with `-acceptnonstdtxn`. Nothing Core-derived accepts the spending transaction |

On mainnet and testnet4, `fund` and `broadcast` use Slipstream unless you pass `--via`. On regtest
the default is `generateblock`. Elsewhere you must choose.
- **Funding:** before sending, `fund` works out the transaction's fee rate from its inputs'
  previous outputs, and refuses it, with nothing sent, if the rate is below Slipstream's live floor.
- **Spending transaction fee:** `grind export --fee-sats auto` prices the spending transaction at the higher of that floor and
  the next-block rate, times 1.5. The size is an upper bound derived from the locking script
  (`Spend.vsize_bound`: 65-byte keys where a stage accepts them, the longest co-signature, menu
  entry and stack index): 1,581 vB for a spending transaction to a P2WPKH address, so 1,581 sats at 1 sat/vB.
- **Status:** `watch` shows what Slipstream reports for anything submitted and not yet confirmed,
  classified from `GET /api/transactions/status`: `held` (accepted for MARA's manual review, no
  `transaction` field yet; approval usually within 1-3 business days, questions to the
  `support_email` it returns), `queued` (approved, in MARA's mempool, with odds and fee),
  `mined` (`transaction.status.confirmed`), `not_found`. `fund` and `broadcast` ask once right
  after submitting and explain a hold. `watch --follow [--interval SECS]` polls until the funding
  and any spending transaction are confirmed and prints a timestamped line per change; the vault journal records
  `slipstream-held`, `slipstream-approved` and `slipstream-mined` the first time each is seen.
  `pqb slipstream status TXID [--follow]` (read-only, `--network main|testnet4`) does the same
  for any transaction, such as a deposit refund. `--json` carries the state.

```console
$ pqb --network testnet4 slipstream status TXID
$ pqb watch --follow --interval 300
```

For a spending transaction, the vault locks *before* any route can expose the bytes, and a second broadcast is
refused whichever route the first took. If Slipstream refuses a transaction or can't be reached,
the vault stays locked and the exact bytes stay in `outbox/`. Retry with those, never with a new
witness. `pqb grind export` warns when the fee is below Slipstream's live floor; that is the last
moment the fee can change.

## Without a node

The whole flow works without a node: by default pqb uses mempool.space, or `--esplora URL` (your
own server). That covers export, sign, watch, and broadcast via Slipstream or a
file. pqb decodes destination addresses itself (base58, bech32, bech32m), tested against the
BIP173/BIP350 vectors. Plain `http://` is refused except for a server on localhost.

---

## Vault seeds from your wallet (BIP85)

A vault is a deterministic function of its 32-byte seed and its puzzle kind, so
a seed derived from a BIP32 root makes that root the vault's backup. `pqb new` uses your master
seed, `~/.pqb/seed`, as the root; `--bip85` uses your wallet's, so the wallet's mnemonic is the
backup:

```text
child #N    = BIP85, BIP39 application, English, 24 words:  m/83696968'/39'/0'/24'/N'
vault seed  = HMAC-SHA256(child #N, "pqb/vault-seed|hybrid|PQB|v1|real|<network>")
```

The child is the application BIP85 devices implement: per their documentation a Coldcard derives
it on the device and a Jade exposes it (not yet checked on a real device). Its 24 words are what
such a device shows for index N. The HMAC binds a seed to the PQB script on one network, so "vault #0"
on regtest never shares secrets with "vault #0" on mainnet; the same seed under another script
would reuse every preimage. The vault seed then derives everything else, the hash-based secrets
and the ECDSA co-signing key of PQB's hybrid signature, each under its own label.

```console
$ pqb new --bip85 -
(type or paste the mnemonic, then Ctrl-D)
$ pqb vaults scan --bip85 - --count 10
```

- **The chain is checked.** `new` takes the next index not used by a local vault and asks the
  chain (mempool.space by default) whether it was ever used. If the chain cannot be reached, off
  regtest:
  - `new` refuses, because it cannot check that the index was never used. `--no-index-check`
    overrides that when you are sure.
  - `vaults scan` fails.
  - `restore` rebuilds the vault without finding its bitcoin.
  - `restore-unlock` refuses for a funded vault, and only warns otherwise.
- **Input.** The root comes in on stdin (`-`) or from a file, never argv. It can be:
  - a BIP39 mnemonic. Its passphrase comes from `--passphrase`, which prompts, or from
    `$PQB_BIP39_PASSPHRASE`, never an argument;
  - an Electrum seed, with `--seed-type electrum` (stated, not guessed, because a phrase can pass
    both checks);
  - a ROOT xprv;
  - the 24 child words a device showed (`--bip85-words`).
- **Handling the words.** Typing them at the prompt keeps them off disk. If you use a file, keep it
  on encrypted or offline storage and delete it afterwards: it is your whole wallet.
- **Account-level xprvs are refused.** An account's xpub is often shared, and a quantum computer
  turns an xpub back into its private key.
- **`new` refuses an index that was ever paid.** It is an old vault, perhaps a spent one;
  `restore` is the way back to it.
- **Security.** Every step is hardened, so no address, xpub or account key of the wallet says
  anything about the vault, even to a quantum computer. It adds one assumption: the wallet's root
  (its mnemonic, or its root xpub) stays private.
- **Checked** against the BIP85 and BIP39 reference vectors, and against Electrum 4.8.2 for
  Electrum seeds.

## Restoring

```console
$ pqb restore                                 # every used vault of ~/.pqb/seed
$ pqb restore --index 0                       # one of them
$ pqb restore --bip85 - --index 0             # one from a wallet's mnemonic
$ pqb --vault main-0 restore-unlock
```

`restore` rebuilds the vault and finds its bitcoin by script hash. A restored copy cannot know whether its original ever sent a
withdrawal: one may still be waiting at a miner, invisible on chain, and a new grind would produce
a different witness, a second set of secrets. So a restored vault will not fund, grind, sign or
broadcast until someone attests that none was sent. That is `restore-unlock`, a typed phrase, and
it refuses when the chain shows the bitcoin already moved.

A script the chain shows was paid and is now empty is marked withdrawn for good. Telling "spent"
from "never used" needs the script's history: Esplora gives it, and so does Bitcoin Core's
`scanblocks` on a node with `-blockfilterindex=1`, which `pqb node up` sets. Without either, pqb
says it cannot tell.

## A deposit address any wallet can pay

```console
$ pqb deposit                    # all of it: address + QR, wait, sweep
$ pqb deposit address            # an ordinary bc1q... address + QR
$ pqb deposit status             # what has arrived
$ pqb deposit sweep --wait 60
$ pqb deposit refund --to ADDRESS
```

- **The address** is an ordinary P2WPKH address whose key is derived from the vault's seed, so the
  same backup (master seed or mnemonic) recovers it. Hardware wallets and exchanges can pay it.
- **The QR code.** `deposit address` draws a BIP21 payment request (`bitcoin:ADDRESS`) in the
  terminal for a phone wallet to scan. `--amount SATS` puts an amount in it; `--no-qr` leaves it
  out. The encoder is built in (`qr.py`) and checked module for module against OpenCV's.
- **The sweep.** `deposit` (or the single step `deposit sweep`) moves the first confirmed payment into the vault through
  `fund --import` unchanged: the same checks, mainnet confirmation, route and record. It is
  signed with RFC 6979 nonces and a final sequence (no RBF).
- **Its cost.** The vault output is a ~4.7 kB script, so the sweep costs about what a direct
  funding costs (~4,800 sats at 1 sat/vB).
- **Between payment and sweep** the bitcoin sits at an ordinary address, as quantum-resistant as
  any address whose public key is unrevealed.
- **Refunds** of later payments are ordinary transactions, so any node relays them. The sweep pays
  the vault's bare script, so it goes to a miner directly.

### It cannot be forgotten

The deposit key is `HMAC-SHA512(vault seed, "pqb/deposit-key/v1")`, so the address is a function
of the vault's seed and its network. For a seed-backed vault, **your wallet's mnemonic is all you
need to find it again**:

- `pqb restore` prints the deposit address and what it holds, every time, and records it in the
  rebuilt folder.
- `pqb address --json` derives it from the seed, with no file to lose.
- `pqb vaults scan` shows the deposit balance of every vault number it checks.

`tests/test_bip85.py` pays a deposit address, deletes the vault folder, restores from the mnemonic
alone, and sweeps the money into the vault. On regtest the whole path has run end to end: a wallet
paid the address, it was swept, restored, unlocked and spent, and a second payment was refused,
then refunded.

### Why not a "Nick's method" address?

A Nick's-method address has no private key: pick a signature and a message hash, recover the one
public key that makes them valid, and pay its address. Only that signature can spend it. That
sounds ideal for funding a vault, an address any wallet can pay whose bitcoin can only move into
the vault, but the signature must exist **before** the funding does, and a Bitcoin signature
commits to the input it spends.

- Under SIGHASH_ALL, NONE and SINGLE the sighash changes with the funding outpoint, so nothing can
  be signed for a payment nobody has made yet.
- The one exception is the legacy SIGHASH_SINGLE bug, where the "hash" is the constant 1. A
  signature over it commits to nothing: not the outpoint, not the destination, not the amount.
  Anyone who saw it could send the bitcoin anywhere, and it has to be published to be used. That is
  strictly worse than an ordinary key, which only the seed holder can use.
- `ANYPREVOUT` (BIP118) would remove the outpoint commitment properly. It is not active.

`tests/test_deposit_design.py` pins all of this.

## @pqb/core: the TypeScript library (`js/`)

The vault in TypeScript, for browser wallets:
- **Scripts:** the l1 generator, for PQB.
- **Keys:** BIP39, BIP32, BIP85 and Electrum seeds.
- **Spending:** withdrawal assembly (FindAndDelete, the legacy sighash, key recovery, and index
  resolution by executing the script), deposit addresses and sweeps.
- **Funding:** the PSBT template and checks, and a Slipstream client.
- **Grinding:** work packets, the GPU problem, hit checking, the witness plan, and a vast.ai fleet.

It uses audited primitives only (`@noble/curves`, `@noble/hashes`, `@scure/base`), pinned exactly,
with a committed lockfile.

**Byte-identical to the Python** (`make js-test`), against vectors the Python writes
(`tools/js_vectors.py`; `make js-vectors-check` keeps them current):
- all 7 reference scripts, including the published artefact's Core-measured hash;
- 6 assembled withdrawals, varying selection, menu and ladder picks, pinning nonce and puzzle keys,
  down to every stage's sighash;
- the signed deposit sweep, with its RFC 6979 signatures.

**Bitcoin Core mined a withdrawal only the TypeScript assembled**
(`PQB_REGTEST=1 node --test js/dist/test/regtest.int.test.js`), on regtest, with the puzzle stages
stubbed for the test. See [js/README.md](../../js/README.md).

## Status

- **Mainnet.** A vault was locked in `7bad128d…` (block 975,813) and spent in `0b2b0ea1…`
  (block 975,838). Commands ask for a typed acknowledgement first unless given `--accept-mainnet-risk`.
- **Slipstream.** pqb uses Slipstream's public, unauthenticated API, whose contract is inferred
  from the OpenAPI document and live calls. It approves PQB locking and spending transactions automatically.
- **Other clients.** Sparrow and bitcoinjs-lib are untested. The PSBT is standard BIP174.
- **Hardware wallets.** Trezor and Coldcard cannot fund the vault output (see above); pay a deposit
  address. BIP85 child words have not been checked on a real device.
- **Restore** rests on a typed attestation, and **a deposit** sits at a single-key address until
  swept.
