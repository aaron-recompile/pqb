# Getting started: a first vault on testnet4

This takes you from nothing to a funded, backed-up, restorable vault on **testnet4**.
**Unaudited research code.** Read [SECURITY.md](../../SECURITY.md) before you
put value in one.

A vault is one output and one spending transaction. Its seed comes from your master seed, `~/.pqb/seed` (or from
a wallet you already back up), so that one file restores it. Funding works from any wallet.
Withdrawing rents GPUs, typically for 10-30 minutes (step 5).

The quickstart has been run start to finish on testnet4: locking transaction [`e9dea368…`](https://mempool.space/testnet4/tx/e9dea3688c866c04f8d9ecc55e3a94997871547221dba5162ae1c6a2055abb7e) (block 161,786), spending transaction
[`159bc8d7…`](https://mempool.space/testnet4/tx/159bc8d725813b5f77ba93f82f6d94fe0cc0d9f3a32ccf2f740b0afdc9bf14de) (block 161,874).

## 0. What you need

- **pqb:** `git clone https://github.com/fireblocks-labs/pqb && cd pqb`, then
  `python3 -m venv .venv && . .venv/bin/activate && pip install -U pip && pip install -e ./pqb`,
  then `pqb doctor`.
- **testnet4 bitcoin** from a testnet4 faucet, in any wallet.
- **A chain backend.** By default pqb reads testnet4 and mainnet from mempool.space, which sees
  your IP address and your scripts. `--node URL` (or `--esplora URL`) on any command uses your own
  node or server instead.
- **Bitcoin Core's script checker, included** for macOS (Apple silicon and Intel) and Linux
  (x86_64 and ARM). `pqb doctor` says `core-linked` and prints the file it is using. `sign`,
  `verify` and `broadcast` run Core's VerifyScript before anything is published. A mainnet spending transaction
  refuses to start without it. On testnet4, `broadcast --accept-node-as-oracle` lets the network
  be the judge instead.

## 1. Create a vault

```console
$ pqb new --testnet
```

- The first run creates your **master seed**, `~/.pqb/seed` (one line of hex, mode 600; set
  `$PQB_HOME` to keep it elsewhere). Every vault is a BIP85 child of it: vault #0, #1, ... bound
  to PQB and to its network.
- The vault lives in `~/.pqb/vaults/testnet4-0`. `pqb list` shows your vaults. With one vault,
  commands use it; with several, add `--vault NAME`.
- pqb checks the explorer and refuses an index that was ever paid (use `pqb restore` for those).

**From a wallet you already back up instead.** `pqb new --testnet --bip85 -` derives the vault
from your wallet's BIP39 mnemonic (typed on stdin, never on the command line; `--seed-type
electrum` for an Electrum seed, `--passphrase` to be asked for a BIP39 passphrase). The same
mnemonic and index under a different configuration name give a different script, so restore a
vault with the tool that made it.

## 2. Fund it

```console
$ pqb deposit
```

It shows an ordinary `tb1q...` address and a QR code. Pay it **once**, 40,000 sats or more. pqb
waits for a confirmation and then sweeps the payment into the vault, sent directly to a miner.
Ctrl-C stops waiting; `pqb deposit` again picks up from there. The single steps are `deposit
address`, `status`, `sweep` and `refund --to ADDRESS` (for a second payment).

The vault must hold at least 14,565 sats **after** the sweep pays its fee: that is Bitcoin Core's
dust threshold for its 4,696-byte output. Writing that ~4.7 kB output costs about 4,800 sats at
1 sat/vB. pqb pays the live minimum of its default miner route with some headroom (about
14,500 sats today), hence the 40,000. The withdrawal itself is only ~1.5 kB.

The deposit address comes from the vault's seed, so the master seed finds it again: `pqb restore`
prints it and what it holds, even if you lose the folder before sweeping.

**From Bitcoin Core or Electrum, in one transaction:** `pqb fund --request req/` writes a PSBT,
an unfunded transaction for Core and a Pay-to line for Electrum; sign it there **without
broadcasting**, then `pqb fund --import signed.psbt`. [INTEGRATIONS.md](INTEGRATIONS.md) has the
details.

**Then wait for the vault funding to confirm:**

```console
$ pqb watch --follow          # one line per change
```

pqb sends both transactions directly to a miner; by default that is MARA Slipstream, which mines
about 5 % of mainnet blocks, so expect a confirmation within hours. `watch --follow` reports each
step: held for review, approved (queued), mined. `pqb slipstream status TXID` asks about any
transaction.

## 3. Back up

Back up `~/.pqb/seed` as you would a wallet's recovery phrase: it recovers every vault, and anyone
who has it can spend them. (For a vault made with `--bip85`, the wallet's mnemonic is the backup.)
A copy of the vault folder is optional until a withdrawal starts. Its journal is your evidence if
you ever restore and have to attest that no withdrawal was sent (step 4).

## 4. Restore it (a drill)

Wait until `watch` shows the funding confirmed. Then rebuild vault #0 into a separate folder:

```console
$ pqb restore --testnet --index 0 --vault ./drill
```

- **It rebuilds the identical script** and finds its bitcoin. If the chain shows the vault was paid
  and is now empty, it marks the vault withdrawn for good.
- `pqb restore --testnet` without `--index` rebuilds every vault of the master seed that the chain
  shows was used, into `~/.pqb/vaults`. That is the recovery after losing the computer.
- **The restored copy signs nothing** until you run `restore-unlock` and type
  `no withdrawal of this vault was ever sent`. A withdrawal could be waiting at a miner, invisible
  on chain, and a second one would reveal a second set of secrets.
- **Keep one live copy.** For this drill, do **not** unlock `./drill`: withdraw from
  `testnet4-0`, and delete `./drill` afterwards. Two unlocked copies of one vault is exactly the
  mistake the attestation exists to prevent. After a real loss the restored copy is the only one,
  and you unlock it: `pqb restore-unlock`.

`pqb vaults scan --testnet` lists which vault numbers the master seed has used
(`--bip85 -` for a wallet's).

## 5. Withdraw

You need:
- **A vast.ai API key** in `$VAST_API_KEY`, in a file named by `$PQB_VAST_API_KEY_FILE`, or in the
  vast.ai CLI's `~/.config/vastai/vast_api_key` (mode 600).
- **An SSH key** (`~/.ssh/id_ed25519`, `~/.ssh/id_rsa` or `$PQB_SSH_KEY`) added to your vast.ai
  account.
- **The CUDA grinder's sources**, the repository's [`grinder/`](../../grinder/README.md). pqb finds
  them in the checkout (`grinder/` beside `pqb/`); otherwise set `$PQB_CUDA_GRINDER` or pass
  `--grinder DIR` to `cloud`.

`pqb cloud check` reports all three. [OUTSOURCING.md](OUTSOURCING.md) ("On rented RTX 4090s") has
the details.

```console
$ pqb spend --to ADDRESS
```

It shows the amount, the destination, the fee and the expected cost, asks once, then runs the
steps below. If it stops (Ctrl-C, a budget too small, a held transaction), run it again: each step
runs only if the vault has not done it yet. Once the grind is exported the destination and fee are
fixed, and `spend` refuses a different `--to`. The single steps, if you want them:

```console
$ pqb grind export --to ADDRESS --fee-sats auto
$ pqb cloud check
$ pqb cloud plan --max-usd 20                 # the expected cost; rents nothing
$ pqb cloud grind --max-usd 20
$ pqb sign
$ pqb verify                                  # Core's VerifyScript, with the checker
$ pqb broadcast --accept-node-as-oracle       # testnet4 without the checker
```

- **Cost:** about $3 (8 RTX 4090-hours); five measured runs cost $1.06–$3.79, mean $1.98.
  Typically 10-30 minutes. `spend --max-usd N` caps it (default 20).
- **Fleet size:** by default `cloud` picks the fastest fleet whose expected cost is within 50 % of
  the cheapest single box (`--over 50`), mixing GPU models by price per unit of work. `--gpus 16`
  asks for 16 RTX 4090-equivalents instead, whatever they cost.
- **Nothing is rented before `grind`.** `plan` shows the price and your chance of finishing under
  the cap.
- **Safety net:** every box destroys itself if this computer stops polling it for 30 minutes.
  Solved stages are kept, so a stopped grind continues where it left off.
- **One way only:** a vault broadcasts once, ever, and the fee cannot be raised afterwards.
- **What has been shown:** every stage verifies in Bitcoin Core (in tests, with the puzzle stages
  stubbed), and the grind pipeline is tested end to end with partial solves. A full-scale spending transaction
  with the real puzzles was mined on mainnet in block 975,838.

## Where next

- [INTEGRATIONS.md](INTEGRATIONS.md): every wallet path in detail.
- [OPERATING-RULES.md](OPERATING-RULES.md): the rules for using a vault, and why the fee matters
  so much.
