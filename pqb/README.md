# pqb

pqb builds PQB (Post-Quantum Bitcoin) outputs: Bitcoin outputs whose spending transaction needs a hybrid
signature scheme, one-time hash secrets (which quantum computers don't break) AND an ordinary ECDSA
co-signature. A forger needs both. It works under the consensus rules live on mainnet today, with
no fork.

```
pip install -e .
pqb new --testnet               # first run also creates ~/.pqb/seed
pqb deposit                     # address + QR, waits for the payment, moves it into the vault
pqb watch --follow              # until the vault is mined
pqb spend --to ADDRESS          # rents GPUs, signs, broadcasts
```

For mainnet, drop `--testnet`. `new` derives a vault from your master seed (`~/.pqb/seed`: back
it up) with a 4,696-byte locking script carrying the real anti-replay puzzles. A PQB
vault was locked and spent on mainnet in blocks 975,813 and 975,838. The public keys in a spending transaction's witness are
recovered from fixed signatures and the transaction: their discrete logs exist but nobody knows
them, and breaking them gains a quantum attacker nothing, because a forgery still has to redo the
hash puzzles. The one key that belongs to someone, the ECDSA co-signing key, keeps out an attacker
without a quantum computer however many hash-based witnesses are public.

---

## Status

1. **On mainnet: locked and spent.** Locking transaction
   [`7bad128d…`](https://mempool.space/tx/7bad128d9968b6256977061ea896b838fd2564a51d1dd6ecc9c95bc4c0d66788) (block 975,813), spending transaction
   [`0b2b0ea1…`](https://mempool.space/tx/0b2b0ea10d58adf4e35e6010ad345d53ff0c40b75ef0c9b5d6082223b1611757) (block 975,838).
   A vault's transactions break relay policy rules (the spending transaction fails CONST_SCRIPTCODE, STRICTENC,
   CLEANSTACK and NULLFAIL), so ordinary nodes don't relay them and pqb sends them directly to a
   miner. On **regtest** (bitcoind v31.1.0) the test suite funds and spends vaults in real
   blocks, and byte-flip negative controls are rejected at exactly the expected opcodes. Those test
   vaults have the puzzle stages stubbed out, because no test can run the grind; pqb never builds
   such a script for you, and refuses to fund one off regtest.

2. **Spending needs the grind, and it has been done at full scale.** Every vault pqb builds
   carries the real anti-replay puzzles: three hash-to-DER stages, and Core rejects the spending transaction with
   `Non-canonical DER signature` until all three are solved. That is a 2⁴⁶ grind per stage, about
   8.0 RTX 4090-hours in all, which `pqb cloud grind` runs on rented GPUs: about $3 expected,
   typically 10-30 minutes on the default fleet. The mainnet spending transaction above is a full-scale one.

3. **The security argument is checked against Core:** 32 full-scale scripts through Bitcoin Core's own `VerifyScript` (24 of them in
   this repo's regression), and more than 20,000 Core runs of attempted attacks.

`pqb regress` re-derives all 24 published artefacts. `pqb doctor` tells you which oracle answered.
Every number `pqb cost` prints names its source.

---

## Five minutes

You need Python 3.9+. Docker gives you a throwaway regtest node. You don't need a GPU until you
spend.

```console
$ pip install -e .
$ pqb node up                  # a disposable regtest bitcoind
$ pqb new --network regtest    # a vault in ~/.pqb/vaults/regtest-0
$ pqb inspect                  # what the script does, section by section, in English
$ pqb inspect --witness        # what each of the 62 scriptSig items is for
$ pqb cost                     # what a lock and spend cost, and where each number came from
$ pqb fund --amount 0.001      # fund the vault from the node's wallet, miner-direct
$ pqb grind export --to ADDRESS --fee-sats auto   # the puzzle search, bound to your spend
$ pqb cloud plan --gpus 16     # what the grind costs on rented GPUs (rents nothing)
```

From there, `pqb cloud grind` solves the three stages, `pqb sign` assembles the witness and
`pqb broadcast` publishes it, once; `pqb spend --to ADDRESS` does all of that in one command.
[docs/GETTING-STARTED.md](docs/GETTING-STARTED.md) walks through a first vault on testnet4; the
mainnet locking and spending transactions above used the same steps.

---

## The three tricks, and the co-signature

No new opcodes. The three tricks below make the hash-based half of the signature; the last
section is the ECDSA half. [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md) has the long version.

### The transaction mints its own key

`OP_CHECKSIG` checks a signature against *this* transaction. Normally the key is fixed in the
script and the spender supplies a fresh signature. Here the **signature is fixed in the script**
and the spender supplies the **key**.

ECDSA key recovery: given a signature and the message it signs, you can compute the public key
that would verify it, and there are only two. So the script holds a 33-byte **fingerprint of the
exact spending transaction**, and nobody chooses it.

### HORS

Quantum computers weaken hash functions but don't break them. The script carries a **one-time
hash-based signature**: a table of 109 hash commitments. You spend by revealing preimages, 8 in the
first round and 9 in the second. You know every preimage; an attacker who watched one spending transaction knows
only those 17. If a forged transaction needs a different selection, they are stuck. This uses
`OP_HASH160` and `OP_EQUALVERIFY`.

### FindAndDelete

The fingerprint is a 32-byte hash and the selection is small numbers, and **Bitcoin Script cannot
take a byte out of a hash**. There is no substring or slice opcode, and arithmetic opcodes refuse
inputs longer than 4 bytes. That is what makes this hard, and why the grind exists.

The workaround: in pre-segwit scripts, `OP_CHECKSIG` **deletes the signature from the copy of the
script it hashes** (FindAndDelete). Store dummy signatures next to the commitments. Pick entries 7,
41 and 88 and those dummies are deleted, so the fingerprint changes. Swap the entries and the
fingerprint changes; change the fingerprint and the entries must change. The three
`sighash stage N` lines `pqb sign` prints are the same transaction hashed three times, with
different dummies deleted each time.

Anti-replay is a **puzzle**: the fingerprint, hashed, must *itself* be a valid DER signature. That
happens about once in 2⁴⁶ tries, so the spender **grinds**. The grind contains no secret, so it can
run on rented GPUs.

### A hybrid signature

Right after the depth guard the script runs an ordinary pay-to-public-key-hash check,
`OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIGVERIFY`, against a key derived from the vault
seed. Everything after it is ANDed with it, so a spending transaction needs a valid ECDSA signature over the whole
transaction (`SIGHASH_ALL`) **and** the hash-based witness. Each half covers the other's threat:

| attacker | ECDSA half | hash-based half | the spending transaction |
|---|---|---|---|
| classical, has seen one spending transaction | ~2¹²⁸ | ~2¹²⁸ | ~2¹²⁸ |
| classical, has seen several spending transactions of one script | ~2¹²⁸ | falls with every witness | ~2¹²⁸ |
| quantum | broken by Shor once the key is public | Grover 64.05 bits | Grover 64.05 bits |

Only the key's HASH160 is in the script, so the key itself is unknown until the first spending transaction. The
co-signature costs 4 of the 201 opcodes and about 107 bytes of scriptSig, and nothing in the grind.

### Constraints

| | |
|---|---|
| **legacy script only** | `FindAndDelete` does not exist in segwit, and `CLEANSTACK` inside a witness script is a consensus rule rather than a relay policy rule, which closes that door independently |
| **4,696 bytes of script** | too big for P2SH, whose redeem script must fit in a 520-byte push. There is no address: you pay to a bare `scriptPubKey` |
| **breaks relay policy, both ways** | both transactions obey every consensus rule. A bare multi-kilobyte output breaks relay policy rules, so **the funding transaction is not relayed either**, and the spending transaction fails four relay policy script flags (`CONST_SCRIPTCODE`, `STRICTENC`, `CLEANSTACK`, `NULLFAIL`). Both are sent directly to a miner |
| **new outputs only** | there is no way to retrofit protection onto a UTXO that already exists |

---

## The numbers

Per protected UTXO:

| | PQB |
|---|---|
| locking script | 4,696-byte bare `scriptPubKey`, 199/201 opcodes, peak stack 307/1000 |
| shape | 2 rounds over one shared table of 109 entries, revealing 8 then 9; menus of 12/16/16 signatures |
| unlock | 1,426-byte scriptSig, 62 items, when the puzzle keys are compressed (the 17 selection indices are 1-3 byte pushes, so it moves by a few bytes with the subset). A recovered key in the pinning or round-0 stage may also come out uncompressed or hybrid-encoded (65 bytes, 32 B more each), so fees are sized on a worst case derived from the locking script: 1,581 vB for a spending transaction to a P2WPKH address |
| security | hash-based half: 2¹²⁸·¹¹ classical, Grover 64.05 bits (NIST Category 1 is 64). ECDSA co-signature: ~2¹²⁸ classical, at any number of public witnesses |
| grind | about $3 (8 RTX 4090-hours); five measured runs cost $1.06–$3.79, mean $1.98. Typically 10-30 minutes on the default fleet |
| on chain | 6,303 vB for locking transaction plus spending transaction: 6,303 sats at 1 sat/vB |
| **total** | **about $3 of grind, plus the chain fees** |

**Hours in this README are real RTX 4090 hours.** `pqb cost` prints the research's frozen cost
model, which is conservative: 22.8 GPU-hours in its own unit (RTX 4070 SUPER hours priced at a
4090's $0.30; a real 4090 is about 1.97× faster, so about 11.6 4090-hours) for $6.85. Its per-try costs are extrapolated from a CPU
kernel; the 8.0 comes from the CUDA grinder's measured rates and the same search model.

PQB is the only configuration pqb builds: there is no row to pick and no parameter to turn.
[docs/CONFIGURATION.md](docs/CONFIGURATION.md) explains every parameter and where each number came
from.

### QSB

PQB builds on StarkWare's **QSB** (Quantum-Safe Bitcoin), first spent on mainnet in block
964,199 (26 August 2026). PQB's locking script is 4,696 bytes, under half of QSB's
9,923-byte script, and it adds an ECDSA co-signature. StarkWare's grinding contest (September 2026) cut
QSB's grind to $60; PQB's costs ~$3, 20× cheaper. QSB's mined spending transactions also break
relay policy rules (STRICTENC, CLEANSTACK).

---

## The library

```python
import pqb
from pqb import grind

lock = pqb.Lock.new('PQB')        # 32 random bytes of seed, and its locking script
print(lock.scriptpubkey_hex)          # fund this. There is no address
print(lock.sha256, lock.opcodes, len(lock.script))

# after the grind: the solved stages decide the selection, the picks and the puzzle keys
plan = grind.witness_plan(lock, grind_dir)
spend = pqb.Spend.assemble(lock, funding, outputs, pin_nonce=plan['pin_nonce'],
                           selection=plan['selection'], menu_pick=plan['menu_pick'],
                           hash_pick=plan['hash_pick'], puzzle_keys=plan['puzzle_keys'])
report = spend.verify()
print(report['verify_script'], report['find_and_delete_nfound'], report['rules_failed'])
```

| | |
|---|---|
| `Config` | a published configuration and its measured numbers. You pick one; you do not design one |
| `Lock` | a configuration plus a seed. Builds the script; knows what it can and cannot be used for |
| `Spend` | an assembled witness. Knows what it publishes and what that costs |
| `Vault` | a locking script on disk, plus the append-only journal that enforces broadcast-once |

`pqb.Oracle` and `pqb.Node` are there when you want to be explicit about who answers "is this
valid".

### The seed

Every HORS preimage, every Lamport ladder preimage, every menu scalar and the ECDSA co-signing key
come out of 32 bytes, each derived under its own label so none can be computed from another. Lose
the seed and the bitcoin is unspendable; leak it and the bitcoin is stolen. There are two ways to
get one:

- **From your master seed** (`pqb new`, the default). `~/.pqb/seed` holds 32 random bytes as a
  BIP32 root seed; vault #N's seed is BIP85 child N of it, bound to one script and one network,
  exactly as for a wallet below. That one file restores every vault (`pqb restore`).
- **A new random seed.** `Lock.new()` draws it from `secrets.token_bytes`. It has no passphrase,
  no derivation path and no recovery. `pqb init` writes it `0600` with a warning at the top of the
  file, and reads `$PQB_SEED` or `$PQB_SEED_FILE` in preference if you keep it elsewhere.
- **Derived from your wallet** (`pqb new --bip85 -`, or `pqb init --bip85`). It is BIP85 child N of your wallet's root,
  bound to one script and one network, so the wallet's mnemonic restores it (`pqb restore`). See
  [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md#vault-seeds-from-your-wallet-bip85).

The research generators derive that material from a **hard-coded constant**, which is right for an
artefact whose job is to reproduce a published `sha256` and fatal for a script anybody funds. pqb
threads a seed through them (declared patches, see `_research/PROVENANCE.md`) and refuses to hand
out a funding target for a public-seed locking script. A seeded build has the *same* opcode count, script
length and peak stack as its frozen twin, so every published cost and security number carries over.
`tests/test_reproduction.py` asserts that.

---

## The CLI

```
pqb doctor                       what oracles and tools you have
pqb configs / cost / rules       the numbers and the rules
pqb inspect [CONFIG]             explain a script in human terms
pqb regress                      re-derive all 24 frozen research artefacts

pqb new [NAME] [--testnet]       a vault from your master seed (~/.pqb/seed, made on first run)
pqb new --bip85 -                ...from your wallet's mnemonic instead (BIP85)
pqb list                         the vaults in ~/.pqb/vaults
pqb deposit                      address + QR, wait for the payment, move it into the vault
pqb spend --to ADDRESS           grind export, cloud check, cloud grind, sign, broadcast; resumable
pqb spend --local --to ADDRESS   ...grinding on this Mac's own GPU (Apple silicon), nothing rented
pqb init [--vault DIR]           a vault with a new random seed, in a folder of your choice
pqb vaults scan [--bip85 -]      which vault numbers of your seed (or wallet) hold bitcoin
pqb restore [--index N]          rebuild your vaults from ~/.pqb/seed (--bip85 -: a wallet's)
pqb restore-unlock               attest it never sent a withdrawal, so it may sign
pqb deposit address | status | sweep | refund   `deposit` one step at a time; refund a later payment
pqb address                      the funding target (and why there is no address)
pqb fund --amount 0.001          fund it from a node's wallet (regtest), miner-direct
pqb fund --request | --import    fund it from a PSBT wallet, Bitcoin Core, Electrum
pqb watch                        the vault through your node or any Esplora (mempool.space)
pqb watch --follow               ...until it confirms: Slipstream review, approval, mining
pqb grind export --to ADDRESS    the puzzle search, bound to the spend you will make
pqb grind run | verify           run it anywhere; check it here
pqb grind gpu-problem | gpu-import  hand a packet to the CUDA grinder; bring its hits back
pqb grind local [--bench]        every stage on this Mac's GPU (Metal); resumable
pqb cloud plan | grind           ...or on rented GPUs: priced, capped, every hit re-checked
pqb cloud test | status | cleanup  try one box; see spend; kill anything left running
pqb sign --to ADDRESS            assemble the witness
pqb sign --psbt FILE             ...and also write it as a standard PSBT
pqb check [--deep] / verify      the rules, and what Core says
pqb broadcast                    publish it. Once
pqb broadcast --via slipstream   miner-direct, through Slipstream's public API
pqb slipstream status TXID       where any transaction stands at Slipstream (read-only)
pqb status                       vault state and the append-only journal
pqb node up | down | status      a disposable regtest bitcoind
```

`--vault NAME` picks a vault in `~/.pqb/vaults` (`$PQB_HOME/vaults`); a path (`--vault
~/old/v0`) uses that folder. With one vault, commands use it. A vault knows its network, and pqb
reads mainnet and testnet4 from mempool.space unless you give `--node URL` or `--esplora URL`;
regtest uses the docker node (`pqb node up`).

A vault is one script and one spending transaction, and pqb keeps it that way: `init` refuses a second locking script in a
directory that already has one, `fund` refuses a second output to the same script, `sign` refuses a
witness that would publish a different set of secrets from the one already recorded, and
`broadcast` locks the vault before the transaction leaves the machine rather than after.

Exit codes: `0` means a consensus oracle accepted it, `1` means a rule failed, `2` means pqb
checked everything it could and no consensus engine looked at the result.

---

## The grind

Each stage ends in a puzzle: the recovered public key, hashed, must be a valid DER signature, about
2⁻⁴⁶ per try. Pinning searches a 2⁶¹ transaction nonce (`nSequence` and a past-time `nLockTime`,
millions of expected solutions). Once it lands, the transaction is **pinned** and the rounds search
over *which table entries to delete*, the only remaining way to move the sighash. If a round finds
nothing, the whole thing re-pins (`1/q^R` in the cost model).

**Every operation in that search is public**: script, transaction, legacy sighash, FindAndDelete,
key recovery, hashing. The HORS preimages that authorise the spending transaction never enter it; they only *open*
commitments when the witness is built. So the packets contain no secrets and the grind can run on
rented GPUs. Your machine checks an answer with **one key recovery and one hash**.

```console
$ pqb grind export
  stage 1 (round)        NOT EXPORTED -- needs a stage-0 solution
  stage 2 (round)        NOT EXPORTED -- needs a stage-0 solution
  stage 0 (pinning)      stage0.packet.json, search space 2^61.2, menu points 12/12

$ pqb grind run grind/stage0.packet.json --partial 2
  tries per nonce        72 = 2 recovery points x 3 encodings x 12 menu x 1 ladder
  searched               48,457 tries in 0.4 s = 114,123 tries/s
  best digest            301d4c189a74b580822c86264b22bdfe82d2f6a356b9aa07da6b24113c5f082d
  DER prefix             2 bytes

$ pqb grind verify grind/stage0.result.json
  recomputed digest      301d4c189a74b580822c86264b22bdfe82d2f6a356b9aa07da6b24113c5f082d
  matches the claim      yes
  consensus-valid DER    no -- not a spendable solution
  SINGLE-class filter    not needed: OP_0 DER-only tail, the hashtype byte is never read
```

Packets are bound to the transaction you will broadcast, so `export` needs `--to` and `--fee-sats`
and refuses before the vault is funded. The pinning solution is a signature hash of those exact
destinations; change one and every solution is void. Round packets wait until stage 0 has a
verified nonce, because until then the transaction is not pinned. Round 1 also waits for round 0:
the rounds share one table, and round 1 may only pick what round 0 left (2^40.9 subsets). Export
again after each stage lands. `pqb sign` then builds the witness from the results, and
`pqb grind gpu-problem` / `gpu-import` hand any packet to the CUDA grinder in
[`../grinder`](../grinder/README.md) ([docs/OUTSOURCING.md](docs/OUTSOURCING.md), "On a GPU").

`--partial 2` asks for two bytes of DER structure instead of the five a valid signature needs:
about 2¹⁶ tries rather than 2⁴⁶, so you can watch the pipeline work. `tests/test_grind.py` pins it
against the research's own independent partial solve: searching `nLockTime` against a real
full-scale script, the first digest with two bytes of DER structure is at 133050. If this repo's
sighash, key recovery, serialisation or hashing were off by a byte, that number would differ.

### Menu points

Most of the speed comes from the **menu**: one elliptic-curve multiplication yields K candidate
keys, because all K menu signatures share an `r` and differ only in `s`. A grinder that gets
nothing from the menu is 98× slower (by the research cost model, $672 instead of $6.85), which
rules it out. So "the search is
public" needs a footnote.

The grinder does not need the menu **scalars**. It needs the K precomputed points

```
A_j = (r⁻¹ s_j) R        so that        P_j = A_j + (n - r⁻¹ z) G
```

Recovering `s_j` from `A_j` is a discrete log. **pqb exports menu points, never menu scalars**, so
no secret leaves the vault in any mode. `--menu-points N` exports fewer if you want more margin,
and the tool prints the cost of the trade both ways:

```
  research-model grind   22.82 GPU-hours = $6.85
  with one menu point    2238 GPU-hours = $671.52  (98x slower)

  A grinder who later solves that discrete log AND sees your published spend would gain the full
  menu width: Grover 58.26 instead of 64.05, a loss of 5.79 bits.
```

`tests/test_grind.py` asserts that no HORS preimage, ladder preimage, menu scalar or seed appears
anywhere in an exported packet.

The reference grinder in this repo is pure Python: correct, resumable, and slow on purpose, at
around 10⁵ tries/s per process. The tuned CUDA grinder is [`../grinder`](../grinder/README.md),
which `pqb cloud` runs on rented cards.

### On rented GPUs

```console
$ pqb cloud plan                                # rents nothing
  ...
  total                  ... on 44 instances = 23.5 RTX 4090-equivalents, $8.11/h ($0.346 per 4090-hour, storage included)
  ...
  expected work          8.0 4090-hours, re-pins included
  expected cost          $2.77  (+ $0.32 boot, ~2.4 min a box)
  50% / 90% / 99%        $2.57 / $5.65 / $10.18   (luck: each stage is a lottery)

$ pqb cloud grind --max-usd 9                   # asks for "yes" before renting anything
  19:46:51  stage 0 SOLVED in 6m39s: digest 301d020d30d29105..., verified from the vault
  19:50:52  stage 1 SOLVED in 4m01s: digest 301d02041bc58875..., verified from the vault
  19:56:10  stage 2 SOLVED in 5m18s: digest 301d020d68274de2..., verified from the vault
  19:56:11  destroying 44 instance(s)
  instances              all destroyed (checked with vast.ai)

$ pqb sign && pqb broadcast --accept-node-as-oracle
```

Digests and times above are illustrative. A spending transaction costs about $3 (8 RTX 4090-hours); five measured runs cost $1.06–$3.79, mean $1.98,
typically in 10-30 minutes. By
default `cloud grind` picks the fastest fleet whose expected cost is within
50 % of the cheapest single box (`--over 50`); `--gpus` asks for a number of RTX 4090-equivalents
instead.

The boxes get each stage's *GPU problem* (a sighash preimage, the menu as curve points, a digest
prefix) and nothing else: no seed, no preimage, no menu scalar. Every prefix hit they return
(millions per run) is re-derived locally before it counts. A box whose hits don't reproduce, whose
hit count falls short of the work it reports, or whose card runs below 60 % of its model's
measured rate is destroyed and replaced. Stages run in order on the same boxes. The pin's space (~2⁶¹) is effectively
unlimited, so each card searches it at random; a round's finite space is enumerated once, in chunks
of subset ranks handed to each GPU through a queue, and only a round whose whole space holds no
solution sends the spending transaction back to re-pin (21% of the time in round 0, 5.9% in round 1). Every instance is
destroyed on success, failure, Ctrl-C and at the cap; a later run from the same vault destroys
anything a killed one left running and resumes its round where it stopped, and `pqb cloud cleanup`
finds the rest. Details and measured rates: [docs/OUTSOURCING.md](docs/OUTSOURCING.md),
"On rented RTX 4090s".

### From the wallet you already use

A vault has no address, but ordinary tools handle everything else. Any wallet can fund it
(`pqb fund --request` for Bitcoin Core and Electrum). Core watches it with a `raw()` descriptor,
and any Electrum or Esplora server tracks it by script hash (`pqb watch`). The spending transaction is a standard
PSBT (`pqb sign --psbt`), and it reaches a miner through Slipstream, pqb's default direct-to-miner
route, or as a file (`--via`); no ordinary node, Libre Relay included, relays either vault transaction. Vault seeds can
come from the wallet you already back up (BIP85), and an ordinary deposit address lets any wallet,
hardware wallet or exchange fund a vault.

`../js` (@pqb/core) is the same vault in TypeScript, byte for byte, co-signature included, and
Bitcoin Core mines a withdrawal it assembles (on regtest, puzzle stages stubbed for the test).
[docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) has the details.

---

## The rules

`pqb rules` prints them and `pqb check` enforces the first set. `pqb broadcast` refuses to run
while any of them fails.

### Correctness, checked against the script bytes

| | |
|---|---|
| **Every check is read** | Every stage terminates in a VERIFY-form opcode, or in the script's last opcode. A boolean left on the stack is not a check, and relay policy can't catch it: the empty signature is a soft failure under every flag set that exists, and `NULLFAIL` explicitly exempts it. The one exception is the pinning puzzle, a declared DER-only check whose result nothing reads: `DERSIG` hard-fails a bad digest before the result exists, so its `false` is left on the stack rather than spending an opcode on `OP_DROP`. And the last round ends the script in `OP_CHECKMULTISIG`, not `OP_CHECKMULTISIGVERIFY OP_1`: its result is the final stack item, which consensus already requires to be true, so it is enforced the same way, one byte shorter. Anywhere but last, that opcode is QSB's defect |
| **Fetches consume, indices are bounded** | Every FindAndDelete (dummy-signature) fetch is `OP_ROLL`. `OP_PICK` may appear only as `OP_DUP OP_PICK <const> OP_ROLL <rung> OP_EQUALVERIFY OP_ROLL`: it copies a commitment immediately bound by `OP_EQUALVERIFY`, and the next `OP_ROLL` at the same index consumes the dummy signature directly under it. Every table dummy signature is immediately followed by its commitment, and no 20-byte push or under-table item parses as strict DER. Every index is bounded by the `OP_DEPTH` guard or an `OP_MIN` clamp. Anywhere else `OP_PICK` copies rather than consumes, so one revealed preimage reaches 2ᵗ deletion sets |
| **FindAndDelete removes exactly `t`** | FindAndDelete removed exactly `t` entries per round. It matches only the exact minimal push encoding. Any other encoding deletes nothing, the round binds no entropy, and the script still verifies. With the `OP_PICK` selection, `t` deletions prove `t` *distinct* openings only together with the strict-DER check on the table: a re-selected commitment hands its neighbour to `OP_CHECKMULTISIG` as a signature, and DERSIG fails it only because that neighbour is not DER |
| **Hard-coded signatures are `SIGHASH_ALL`** | Every hard-coded signature ends in plain `SIGHASH_ALL`. All 256 hashtype bytes are accepted at consensus, so this byte is what pins the sighash mode |
| **No `SINGLE`-class puzzle digest where it counts** | No puzzle solution in the `SIGHASH_SINGLE` family (last byte `& 0x1f == 3`) on any stage whose sighash is computed and whose check result matters. A solved digest becomes a hashtype byte, and there one in 32 is demonstrated theft (filtering costs 0.0459 bits). It does not apply to an `OP_0` DER-only tail, and every PQB stage has one: Core rejects the empty pubkey before it reads the hashtype byte |
| **No idle witness slot** | Every witness slot does something. The selection gadget is clamp-free, so a spare slot leaks `t` bits, and the depth guard only *counts* items |
| **Independent menu secrets** | Menu entries are K independent, byte-length-identical secrets, with commitments in a different hash family from every HORS rung. An arithmetic-progression menu is published in full by any two revealed entries, 12.00 SEC bits, measured exhaustively |
| **Exact co-signature template** | The co-signature is exactly `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIGVERIFY`. Without the `OP_DUP` the hash and the signature are checked on two copies of a key, and a forger supplies the owner's key for one and his own for the other. Core accepts that forgery. Without the VERIFY form a failed signature only pushes false |
| **Co-signature signs `SIGHASH_ALL`** | The co-signature signs `SIGHASH_ALL`, low-S, DER, with the committed compressed key. No opcode is left to pin its hashtype, so the signer does: a `SIGHASH_SINGLE` signature on an input with no matching output signs the constant 1, and would be a valid co-signature for every output locked to the same script |
| **DER-only tails never read the hashtype** | Every DER-only puzzle tail is `OP_0 OP_CHECKSIG`, its result dropped by `OP_DROP` or (the pinning stage only) the single result nothing reads. Checked against the script bytes and the generator's manifest. This is what lets the `SINGLE`-class check and the grinder keep `SIGHASH_SINGLE`-class digests there. Any other tail keeps the filter on |

Each has a working negative control in `tests/test_rules.py`: the research generators keep
switches for injecting the real defects, and each rule is tested on a script that has one.

### Operational

**Broadcast once. Never replace-by-fee.** This is a theorem. A second witness reveals a second set
of HORS preimages, and no configuration in this family survives that at any price: measured, PQB's
hash-based half falls from 64.05 to 44.94 Grover bits, far below Category 1. The ECDSA co-signature
keeps an attacker without a quantum computer at ~2¹²⁸, but a quantum attacker has the co-signing
key from the first spending transaction, so against the threat PQB exists for, a second witness is as fatal as
ever. The vault writes an append-only journal and a `SPENT-DO-NOT-REUSE` marker; either is enough
to refuse. There is no `--force`, and `tests/test_vault.py` fails if anybody adds one. The one way
past it is `pqb authorize-second-witness`: typed, journaled, once per vault, and only after a miner
has explicitly refused the first witness. Anyone who holds both witnesses has the script at 44.94
Grover bits. Before locking, `broadcast` requires the funding output to be confirmed and unspent,
and on mainnet a local VerifyScript. Retry a failed or dropped submission with
`pqb broadcast --resubmit`, which sends the identical bytes and reveals nothing new.

**The fee has to be right the first time.** RBF is the usual repair and is fatal here. The research
answer is to fund a `SIGHASH_ALL|ANYONECANPAY` variant so a stranger repairs the fee by *adding an
input*. That is a different scriptPubKey, chosen irrevocably at funding time, and the shipped
generators hardcode `0x01`, so **pqb emits the `0x01` variant only**. The six ACP conditions are in
[docs/OPERATING-RULES.md](docs/OPERATING-RULES.md).

**Never chain anything off the spending transaction before it confirms, and never CPFP.** The txid is third-party
malleable at every hashtype, effectively without limit: every scriptSig push and numeric slot has
more than one consensus-valid encoding (MINIMALDATA and SIGPUSHONLY are relay policy rules only).

**Miner-direct submission is mandatory, and it is also the mitigation.** The transaction never
enters a default mempool, so pinning, replacement cycling and fee dilution can't reach it. If this
family is ever made relayable, the operational analysis has to be redone.

**Budget for exactly one accident.** One extra published HORS preimage costs PQB 6.49 SEC bits
(3.24 Grover), leaving 60.81 Grover bits, below Category 1.
[docs/OPERATING-RULES.md](docs/OPERATING-RULES.md) has the numbers.

**This protects new outputs only.** Move bitcoin into a vault while ECDLP still holds, while an
ordinary signature is still safe to make.

---

## Oracles

pqb never says "verified" without saying by whom. `pqb doctor` reports which of these you have, and
cross-checks them against each other on a real full-scale script.

| oracle | what it is | what it settles |
|---|---|---|
| **a real node** | `pqb node up` gives you a disposable regtest bitcoind in about five seconds | everything: serialisation, consensus, mineability |
| **Core, linked** | included `sxlab` and `t03lab`: Core's own `VerifyScript`, `SignatureHash`, `FindAndDelete` and `GetOp` behind JSON on stdin. `pqb doctor` prints the file it runs | the script, without a node |
| **Python** | Bitcoin Core's own Python test framework for the sighash, plus a faithful re-implementation of its opcode walk | enough to build and assemble. **Not a consensus check** |

The checker is included for macOS (Apple silicon and Intel) and Linux (x86_64 and ARM). To compile
it yourself instead, run `src/pqb/_research/lab/build.sh /path/to/built/bitcoin` and export
`PQB_SXLAB` and `PQB_T03LAB`. Those replace the included copy, and `pqb doctor` prints the paths.

Without a checker, pqb builds and assembles a spending transaction with the Python oracle and will not broadcast
on that alone. When a checker is available, `pqb doctor` diffs the two on a 4,696-byte script:

```
  legacy sighash         MATCH
  opcode walk            MATCH (199 vs 199)
```

---

## Reproduction

```console
$ pqb regress --fast     # generator + hashes + the elision audit, ~6 seconds
$ pqb regress            # all 24 research rows through Bitcoin Core, ~10 minutes
```

```
PASS  24 rows, 0 checks failed
```

The 24 rows are frozen scripts from the design search, under the names they were built with. PQB
takes its parameters from one of them and builds it with the co-signature and its script
options: OP_0 puzzle-tail keys, r = 1 in the pinning menu, a final OP_CHECKMULTISIG, a
PICK+ROLL HORS table and no menu sentinels. `tools/freeze_published.py` checks that the research
row still reproduces its frozen hash, and that PQB's own published artefact is the one at
`c921210b…bc1c`.

`src/pqb/_research/` holds the research generators, runners, cost model and regression **vendored
verbatim**, with two mechanical transformations: a path shim, and declared patches that thread a
seed through the key material. `tools/vendor.py --check` re-derives the whole directory and diffs
it, so an undeclared hand edit shows up immediately. `_research/PROVENANCE.md` says what each file
is trusted for.

The published numbers are frozen in `src/pqb/data/published.json` by `tools/freeze_published.py`,
which records the source of every field; `--check` re-derives it. The live cost model agrees with
the frozen research table to 0.015%, and the frozen figures are asserted to satisfy
`grind + chain == total`.

---

## Layout

```
src/pqb/            the library and the CLI
  configs.py            the published configuration and its measured numbers
  lock.py               the configuration plus a seed: the locking script
  spend.py              witness assembly, and what a witness publishes
  grind.py, gpu.py      the puzzle search, work packets, cheap verification, the CUDA bridge
  vault.py              storage, the journal, the broadcast-once and restore interlocks
  bip85.py, seedcli.py  wallet-derived seeds, restore, vault scans, deposit addresses
  chain.py, address.py  node / Esplora backends, addresses and script hashes
  broadcast.py          getting a vault transaction to a miner (Slipstream, a file)
  psbt.py               funding and spending PSBTs, bounds-checked
  qr.py                 the deposit address's QR code (no dependency)
  vast.py, fleet.py, cloudcli.py   `pqb cloud`: the rented GPU fleet
  rules.py              the rules, as executable checks
  explain.py            `inspect`: turning the generator's own byte roles into English
  oracle.py             who says it is valid, and how much authority they have
  node.py               bitcoind, over docker exec or HTTP
  cost.py, cli.py       the numbers, and the command line
  _research/            VENDORED. The frozen research code. See PROVENANCE.md
relay/                  the optional vast.ai relay for browser wallets (relay/README.md)
docs/                   the long-form documentation (below)
tools/                  vendor.py, freeze_published.py, js_vectors.py: all re-derivable, checkable
tests/                  the Python tests, including node and Electrum-server integration, opt-in slow ones

and beside pqb/, in the same repository:
../js/                  @pqb/core: the TypeScript library (js/README.md)
../grinder/             the CUDA grinder `pqb cloud` builds on rented GPUs
../whitepaper/          the PQB whitepaper (PQB.pdf)
```

```console
$ make test          # the Python suite (~2 minutes with docker)
$ make test-all      # adds the full 24-row regression through Core and the full partial-solve scan
$ make js-test relay-test js-vectors-check   # TypeScript, relay
```

`make test` also runs without `lab/sxlab` and without docker; it skips more and says so.

---

## Documentation

| | |
|---|---|
| [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md) | the walk-through, with the script in front of you: the three tricks, why every stage ends in VERIFY, and what the grind pays for |
| [`docs/CONFIGURATION.md`](docs/CONFIGURATION.md) | what every parameter of the shipped configuration means, and where each published number came from |
| [`docs/OPERATING-RULES.md`](docs/OPERATING-RULES.md) | the rules about *using* it, the two theorems, the six ACP conditions, and a checklist |
| [`docs/GETTING-STARTED.md`](docs/GETTING-STARTED.md) | a first vault on testnet4, from nothing to funded to restored |
| [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) | standard tools (Bitcoin Core, Electrum, PSBT, Esplora, Slipstream); wallet-derived seeds (BIP85), restore, deposit addresses; the TypeScript library |
| [`js/README.md`](../js/README.md), [`relay/README.md`](relay/README.md) | the TypeScript library's API; the optional relay |
| [`docs/OUTSOURCING.md`](docs/OUTSOURCING.md) | the grind protocol: packet format, trust model, and how to write a faster grinder |
| [`src/pqb/_research/PROVENANCE.md`](src/pqb/_research/PROVENANCE.md) | what is vendored, from where, and what each file is trusted for |

---

## Credit

- **Robin Linus**, *Binohash* (February 2026), the underlying idea. He also suggested four of PQB's
  optimisations: the empty (`OP_0`) puzzle-tail key, `r = 1` in the pinning menu, ending the script
  in `OP_CHECKMULTISIG`, and enumerating each round's space instead of sampling it.
- **Avihu Levy / StarkWare**, [*Quantum-Safe Bitcoin Transactions*](https://github.com/avihu28/Quantum-Safe-Bitcoin-Transactions),
  the construction PQB builds on and improves, and the first QSB spending transaction on mainnet.
- **Bitcoin Core.** `src/pqb/_research/_vendor/test_framework/` is theirs, MIT, verbatim.

## Licence

MIT. See `LICENSE`.

## Reporting a problem

The interesting security issues are with the *construction*: an attack, a rule this repo enforces
that it should not, or a rule it does not enforce that it should. Report privately as described
in [SECURITY.md](../SECURITY.md).
