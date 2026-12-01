# Operating rules

The correctness rules are about the script, and `pqb check` enforces them. These are about how you
*use* it. Two are theorems rather than advice. `pqb rules` prints a short version.

---

## Broadcast once. Never replace-by-fee. THEOREM

A one-time hash-based signature is one-time. A second witness under the same script reveals a
second set of HORS preimages, and the forger's reachable set grows by roughly `C(2t, t)` per round.
Measured:

| | Grover now | after a second witness | lost |
|---|---|---|---|
| PQB | 64.05 | 44.94 | 19.11 |

That is well below NIST Category 1, and so is every other point on the frontier the research
measured: **no configuration in this family survives a second witness at any price.** This was
proven exhaustively at `R = 2`, not estimated, and no fee, configuration or parameter buys it back.

PQB is a hybrid signature scheme, and the theorem is about its hash-based half. After a second
witness the two halves compose like this:

| attacker | ECDSA co-signature | hash-based half | the spending transaction |
|---|---|---|---|
| without a quantum computer | ~2¹²⁸ | falls with every witness | ~2¹²⁸ |
| with a quantum computer | broken: the key is public from the first spending transaction | Grover 44.94 | **Grover 44.94** |

The co-signature keeps out an attacker without a quantum computer whatever has been published. It
does nothing against the attacker PQB exists to stop, so **a second witness is as fatal as ever,
and the rule is exactly as strict.**

In practice you would produce a second witness by trying to bump a fee, or by paying a locking script twice:
every payment to one locking script is a separate output under the same script, and spending each one is
another witness.

### How pqb enforces it

- `Vault.arm_broadcast` appends to `journal.jsonl` (opened `O_APPEND`, never rewritten) *before*
  the transaction leaves the machine, so a crash mid-submission still locks the vault.
- It also drops a `SPENT-DO-NOT-REUSE` file, so the state survives losing the journal and is
  visible in `ls`.
- Either one present makes `assert_not_broadcast` raise `AlreadyBroadcast`, which `sign` and
  `broadcast` both call first.
- There is no `force`, `override` or `unsafe` parameter anywhere in the library or the CLI, and
  `tests/test_vault.py::test_no_pqb_api_takes_an_escape_hatch` fails if somebody adds one.
- The one exception is a separate, typed command, `pqb authorize-second-witness`. It allows exactly
  one more witness, once per vault, only after a miner has explicitly refused the first, and it is
  journaled. Toward anyone who saw both witnesses, it costs the full drop in the table above.

Before the vault locks, `broadcast` checks what can be known in advance, because a submission that
fails after locking costs the bitcoin:

- the witness spends the recorded funding output, and that output is on chain, **confirmed** and
  unspent (otherwise a funding tx that was malleated, replaced or never mined would receive the
  secrets while the real output still needs a witness);
- on mainnet via Slipstream or a file, a linked Core `VerifyScript` accepted the witness
  (`--accept-node-as-oracle` is refused there, because no node of yours judges it first);
- via Slipstream, the fee still clears Slipstream's live floor.

**If your spending transaction has not confirmed, wait.** Miner-direct submission keeps it out of every default
mempool, so nothing can pin it and nobody can outbid it.

**If a submission failed, was dropped, or a reorg undid it, resend the same bytes:**
`pqb broadcast --resubmit [--via ...]`. The same txid is the same witness, so it reveals nothing
new. It refuses anything else.

---

## The fee has to be right the first time

Since a stuck spending transaction cannot be replaced, the research's answer is to set `SIGHASH_ALL|ANYONECANPAY` **at
funding time**, so a too-low fee is repaired by a stranger *adding an input* rather than by you
re-signing. Under `0x81` the legacy serialiser stops committing to five things, and no third party
can redirect a satoshi, change any committed field, force a second witness, or invalidate the
honest transaction. It costs **0.000 security bits**: every `0x81` twin reproduces its `0x01`
original's SEC, Grover, DER trials, GPU-hours, bytes, opcodes, peak stack and scriptSig length
exactly.

**`0x81` is a different scriptPubKey**, fixed irrevocably at funding time, not a spend-time flag.

**pqb does not emit it.** The shipped generators hardcode `0x01` in `big_sig()` and
`der_sig(..., ht=1)`; changing that re-emits every artefact and invalidates the frozen regression
golden. This repo emits the `0x01` variant only.

So the spending transaction's fee is final once its grind is exported: `pqb grind export` binds every work packet
to the exact destinations and fee you named, and warns when the fee is below the live floor. Change
either afterwards and the solutions you paid GPU time for are void.

If you do implement the ACP variant, six conditions attach, and none of them is cosmetic:

1. **Every signature the script *evaluates* must end in `0x81`.** Audit by evaluation, not by
   scanning script bytes, because committed menus put signatures in the scriptSig. The minimum
   audit is build, verify at one input, *and verify with one input added*.
2. **Fix or avoid `big_sig()`'s hardcoded `b'\x01'`, and sign the co-signature `0x81` too.** The
   co-signature is a signature the script evaluates, and `pqb check` refuses a co-signature that
   is not `SIGHASH_ALL`. An ACP variant has to widen that check to exactly `0x01` or `0x81`, never
   more.
3. **No SINGLE-class hashtype byte on any signature whose sighash is computed and whose check
   result matters.** There it is demonstrated theft, and ACP hands the attacker the input index
   that makes it reachable. A DER-only puzzle tail on an empty (`OP_0`) pubkey whose result is
   dropped or never read is not such a signature: Bitcoin Core rejects the empty key before it
   reads the hashtype byte, so that byte selects nothing. `pqb check` verifies the tail, and
   OUTSOURCING.md, "Where the SINGLE filter applies", has the details. Everything else, the co-signature
   included, stays `0x01` or `0x81`.
4. **`nVersion = 1` and `nLockTime = 0`, chosen at grind time.** Both are committed at every
   hashtype, both are free, and together they close the only two consensus-level delay vectors an
   added input can create. The cost: pqb's pinning nonce is `nLockTime` (1.2 × 10⁹ past UNIX times)
   times `nSequence` (2³¹ values). With `nLockTime` pinned to 0, `nSequence` alone is 2³² nonces,
   which holds 0.004 to 0.03 expected pinning solutions for the recommended rows: not enough. An
   ACP spending transaction needs another nonce, and the candidate is an `OP_RETURN` output carrying 8 bytes
   (about 20 vB, after the scriptCode, so the midstate is unaffected).
5. **Nothing may be chained off the spending transaction's outputs before it confirms, and never CPFP.** The txid
   is malleable by construction.
6. **Input-addition is monotone, so over-payment is irreversible.** The only repair for a too-*high*
   fee changes an output, which is a second witness, which is fatal.

---

## Never chain anything off the spending transaction before it confirms. Never CPFP.

The txid is third-party malleable at every hashtype. Three variants with three txids were measured,
but that is a floor: every scriptSig push and every numeric slot has more than one consensus-valid
encoding (MINIMALDATA and SIGPUSHONLY are relay policy rules, not consensus rules), so a miner or
relayer can produce effectively unlimited txids for the same spending transaction. Anything you build on the
unconfirmed output can be invalidated that way, and CPFP is exactly that. `pqb broadcast` prints
this warning with the txid every time.

---

## Miner-direct submission is mandatory, and it is also the mitigation

**Consensus rules** are the rules every node enforces on blocks; a transaction must satisfy them to
be mined at all. **Relay policy rules** are each node's own rules about what it forwards to its
peers. Both of a vault's transactions obey every consensus rule and break several relay policy
rules: the spending transaction's script fails four relay policy script flags, and a bare multi-kilobyte output
breaks relay policy too, so **the funding transaction is not relayed either**. With a node as the
chain backend, `pqb fund` (and `pqb broadcast` on regtest) offers the transaction to the mempool
first and shows you the rejection before handing it to a miner.

**The test chains don't help.** `-acceptnonstdtxn=1` is refused on mainnet but allowed on signet,
testnet3/4 and regtest (`node/mempool_args.cpp:101-104`), and it does relax `IsStandardTx`, so a
node started with it **will** relay the funding transaction. It does not relax the script flags:
`PolicyScriptChecks` uses a `constexpr STANDARD_SCRIPT_VERIFY_FLAGS` (`validation.cpp:1136`) that
no option touches, so `CONST_SCRIPTCODE`, `STRICTENC`, `CLEANSTACK` and `NULLFAIL` still reject
**the spending transaction**, on every chain and every recent version.

So a PQB spending transaction goes directly to a miner. On regtest that is `generateblock`. On mainnet and
testnet4 pqb uses MARA Slipstream by default (`teststream.mara.com` on testnet4), and any miner
can take the bytes (`--via file`). That is why pqb offers mainnet, testnet4 and regtest and nothing else: signet and
testnet3 have no public route to a miner, so a locking script made there could be funded and never opened. If
you have your own arrangement on another chain, `--via file` writes the bytes out for you.

This is also a defence. A transaction that never enters a default mempool cannot be pinned,
replacement-cycled or fee-diluted. **If this family is ever made relayable, the operational
analysis has to be redone**, starting with the ACP decision.

---

## Budget for exactly one accident

One HORS preimage published beyond the intended set multiplies the forger's accepted selections,
and the cost is the log of that factor. For PQB it is log₂(9·10) = **6.49 SEC bits** (3.24
Grover), measured exhaustively at the shipped parameters over 12,012 Core runs.

| | Grover now | after one extra preimage |
|---|---|---|
| PQB | 64.05 | 60.81 |

60.81 is still far beyond any machine, but it is no longer Category 1. Nothing on the research
frontier stays at Category 1 after an accident without paying for it, and PQB does not buy that
margin. If your setup has any chance of leaking a preimage (a backup that got read, a half-finished
spending transaction on a machine you no longer trust), that is the exposure you carry.

There is no second accident to budget for: a second published witness costs 19 bits, not 3.

---

## This protects new outputs only. THEOREM

There is no in-place protection for a UTXO that already exists. No script can be attached to an
output already locked by an ordinary key, and no covenant reachable under today's rules can force a
future spending transaction to pay into one of these scripts.

Protecting bitcoin means *moving* it, which means making an ordinary ECDSA signature. **You have to
do it while ECDLP still holds.**

---

## A checklist

Before funding:

- [ ] `pqb check` passes with no failures
- [ ] the seed is somewhere you would keep a private key, not only in the vault directory
- [ ] you have decided the fee and understand it is final
- [ ] you know the funding transaction breaks relay policy rules too, and how it will get mined

Before broadcasting:

- [ ] `pqb verify` shows `VerifyScript ACCEPTED` from a real oracle, not the Python fallback
- [ ] `find_and_delete_nfound` equals `t` for every round
- [ ] you know where you will submit miner-direct before you publish anything
- [ ] you accept that this is the only attempt

After broadcasting:

- [ ] nothing is chained off the outputs until it confirms
- [ ] the vault, the journal and the `SPENT-DO-NOT-REUSE` marker are kept, not tidied away
