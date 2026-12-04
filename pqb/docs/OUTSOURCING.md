# Outsourcing the grind

The expensive part of a spending transaction is a 2⁴⁶ search, and it contains no secret. This is the protocol:
what goes out, what comes back, what it costs, and how to write a faster grinder.

---

## Shape

```
  secure device                         hardware you do not trust
  -------------                         -------------------------
  pqb grind export     --------->   stageN.packet.json
                                        (script, tx template, nonce range, menu POINTS)

                                        search: sighash -> recover -> serialise -> hash -> DER?

  pqb grind verify     <---------   stageN.result.json
  one key recovery                      (a nonce and four small integers)
  one hash
```

Finding a solution is 2⁴⁶ tries; checking one is a key recovery and a hash. The HORS preimages that
authorise the spending transaction never enter the search. They are needed only to *open* the commitments once the
witness is built.

---

## Per stage

`pqb grind export` needs `--to` and `--fee-sats`, and refuses before the vault is funded.
Every packet is bound to the transaction you are going to broadcast, because the pinning solution
is a signature hash of those exact destinations. Change one afterwards and every solution is void.

**Stage 0, pinning.** The transaction is not yet fixed, so the search runs over transaction nonces.
The space has to hold solutions, not just tries. One nonce buys `m·K·H` = 72 puzzle attempts,
each passing with probability 2⁻⁴⁵·⁴²⁶ (no `SIGHASH_SINGLE` filter here: see "Where the SINGLE
filter applies" below). `nLockTime` alone gives 2³² nonces, which is 0.007 expected solutions: the
pinning stage would fail more than 99% of the time.

The pinning nonce covers about 2⁶¹·² values, split across two fields that are both committed at
every hashtype and both sit *after* the scriptCode in the legacy sighash preimage:

```
nLockTime = 500,000,000 + (nonce mod 1,200,000,000)   UNIX time, 1985-11-05 .. 2023-11-14
nSequence = 0x80000000  + (nonce div 1,200,000,000)   0x80000000 .. 0xfffffffd, spending input
```

`nSequence` is never final, so `nLockTime` is always enforced and every value has to be final
already: values at or above 500,000,000 are compared with median-time-past, and the largest is
years in the past (`pqb grind export` checks the node's clock agrees). Under `nVersion = 2`,
BIP68 would read `nSequence` as a relative lock, so bit 31, the disable flag, is always set. No
bytes are added, the fee does not move, and the outputs are exactly the ones you named. These are
exactly the "usable pin z-blocks" the GPU grinder (`grinder/`) enumerates, so every GPU hit is a
pqb nonce.

| | tries per nonce | p per try | expected pinning solutions, 2³² | 2⁶¹·² |
|---|---|---|---|---|
| PQB | 72 | 2⁻⁴⁵·⁴²⁶ | 0.0065 | 3.9 × 10⁶ |

Rejected alternatives: `nVersion` sits before the scriptCode, so every nonce would rehash the whole
multi-kilobyte preimage. A fee tweak cannot reach 2⁴⁸ (that many satoshis is more than exists) and
changes the fee you named. An `OP_RETURN` nonce output works and is the fallback if `nLockTime`
must stay 0, as in the ACP variant that `OPERATING-RULES.md` describes, but it adds about 20 vB and an
output you did not ask for.

**Stages 1..R, rounds.** Once pinning lands, the transaction is **pinned** and cannot move. The only
remaining way to change the signature hash is FindAndDelete, so a round searches over *which `t`
table entries to delete*. `C(109, 8) ≈ 2³⁸·⁵` for `PQB` round 0.

The rounds share one table, and round 0 consumes its picks with `OP_ROLL`, so round 1 chooses from what is left: `C(101, 9) ≈ 2⁴⁰·⁹` for `PQB`. That is why rounds
are exported one at a time. `pqb grind export` writes round r only once stage 0 and every
earlier round have a verified solution, pins its template at the solved nonce, and lists the table
slots still available in `live_slots`.

If a round finds nothing in its whole space, the entire thing re-pins. That is the `1/q^R` factor
in the cost model, and why the recommended rows have `n` chosen so `q` is close to 1.

Inner loop, per nonce:

```
z          = legacy sighash of the (possibly FindAndDelete'd) script
B          = (n - r⁻¹ z) · G                       one elliptic-curve multiplication
for each recovery-point variant v:                 2 or 4
  for each menu point A[v][j]:                     K
    P      = A[v][j] + B                           one point addition
    for each accepted encoding e of P:             1 or 3
      for each ladder option h in [0, H):          H
        digest = ladder_hash(e, h)
        if is_strict_der(digest) and not (filter and (digest[-1] & 0x1f) == 3):   SOLVED
```

`filter` is the packet's `single_class_filter`: off for every PQB stage (see "Where the SINGLE
filter applies").

`m · K · H` puzzle attempts for one curve multiplication, where `m` is recovery points ×
encodings. `pqb grind run` prints the breakdown:

```
  tries per nonce        72 = 2 recovery points x 3 encodings x 12 menu x 1 ladder
```

---

## Menu as points

All K menu signatures share the same `r` and differ only in `s`. Key recovery is

```
P_j = r⁻¹(s_j R - zG) = (r⁻¹ s_j) R  +  (n - r⁻¹ z) G
                        \___________/    \___________/
                         A_j, fixed        B_z, one per nonce
```

so the grinder needs the K **points** `A_j`, not the K scalars `s_j`. Recovering `s_j` from `A_j` is
a discrete log.

**pqb never exports a menu scalar.** A stage with no menu exports its hard-coded `(r, s)`, a
constant already in the script bytes. `tests/test_grind.py` asserts that no HORS preimage, Lamport
preimage, menu scalar or seed appears anywhere in an exported packet.

### Disclosure cost

A packet holds no secret, and a grinder who cannot compute discrete logs gets nothing from it that
helps a forgery. A grinder who *later* solves the discrete log (the adversary this construction
exists to defend against) *and* sees your published spending transaction would gain the full menu width in their
forgery search, the same quantity the exposure law charges for an arithmetic-progression menu:

| | Grover now | with the menu known to a forger | lost |
|---|---|---|---|
| PQB | 64.05 | 58.26 | 5.79 |

The other end of the trade:

| | grind, all menu points | grind, one menu point | factor |
|---|---|---|---|
| PQB | 22.82 GPU-h ($6.85) | 2,238 GPU-h ($672) | 98× |

GPU-h here is the published unit, RTX 4070 SUPER hours priced at a 4090 rate. Divide by 1.97 for
real RTX 4090-hours: 22.82 is about 11.6 by the research model (the fleet planner, at measured
rates, expects 8.0; see "Rounds are finite" below).

`--menu-points N` picks a point between them. The default is all of them, because $672 of grind
for 6 bits of conditional margin is not a trade most people want.

---

## Packet format

`stageN.packet.json`, one JSON object. Everything in it is public.

| field | meaning |
|---|---|
| `pqb_packet` | the packet layout number, currently `3` (per-stage `single_class_filter` and `puzzle_tail`). A `2` still loads and is read as filter-on; a `1` searched `nLockTime` only and is refused |
| `config`, `script_sha256` | which row and which script this is for |
| `scriptpubkey` | the full locking script, hex |
| `stage`, `kind` | stage index, and `"pinning"` or `"round"` |
| `tx_template` | the spending transaction, serialised; for pinning, at nonce 0 |
| `n_in`, `hashtype` | input index and sighash type (always `1`) |
| `nonce_field` | `"nSequence+nLockTime"` for pinning, `"subset_rank"` for a round |
| `nonce_encoding` | for pinning, how a nonce maps to `nLockTime` and input `n_in`'s `nSequence` (above) |
| `tries_per_nonce` | `m · K · H` for the menu points actually in the packet |
| `nonce_start`, `nonce_count`, `nonce_space` | the range to search, and the whole space (about 2⁶¹·² for pinning) |
| `predicate` | `sha256`, `ripemd160`, `sha1`, `hash160` or `hash256` |
| `ladder_levels`, `sha1_chain` | the hash ladder: `H = 2**ladder_levels` |
| `only_33_byte_keys` | true when `OP_SIZE <33> OP_EQUALVERIFY` restricts the encoding |
| `recovery_points_wanted` | 2 or 4 |
| `verify_form` | true when the stage ends in `OP_CHECKSIGVERIFY`, which also needs the solved `(r, s)` to yield a recoverable key |
| `single_class_filter` | `true`: reject `digest[-1] & 0x1f == 3`. `false` only when the stage's digest goes to an `OP_0 OP_CHECKSIG` whose result is dropped or never read (see "Where the SINGLE filter applies"); every PQB stage. A missing or non-boolean value means `true` |
| `puzzle_tail` | when `single_class_filter` is `false`: `{checksig_offset, pubkey: "OP_0", result: "dropped" \| "unread"}`. A consumer re-checks it against `scriptpubkey`: `OP_0` at `checksig_offset - 1`, `OP_CHECKSIG` at `checksig_offset`, and `OP_DROP` after it for `dropped` (`unread` is allowed for the pinning stage only). If anything disagrees, filter. `pqb.rules.packet_filter_needed` is the reference |
| `menu` | `{r, r_inv, disclosed, total, variants: [{add_n, odd, points: [hex...]}]}`, uncompressed 65-byte points |
| `fixed_sig` | `{r, s}` when the stage has no menu |
| `table_n`, `t`, `round_table`, `deletions_before` | for a round: the dummy-signature table and what to delete. `table_n` counts the live slots |
| `live_slots`, `used_slots` | for a round: the table indices it may pick, and the ones earlier rounds consumed |
| `pin_nonce` | for a round: the stage-0 nonce its template is pinned at |

### Subset ranking

A round's nonce is the lexicographic rank of a `t`-subset of `range(table_n)`, so a range means the
same thing to everybody and two grinders never collide. Position `k` in the subset means table
entry `live_slots[k]`. `pqb.grind.unrank_subset(rank, n, t)` is the reference implementation,
seven lines of combinadics, and `rank_subset` is its inverse.

### Result format

```json
{
  "pqb_result": 3,
  "packet_sha256": "...",
  "stage": 0,
  "solution": {"nonce": 4294968974, "variant": 0, "menu_index": 4, "encoding": 1,
               "ladder": 0, "digest": "301d4c18...", "der_prefix_bytes": 2,
               "nlocktime": 1194968974, "nsequence": 2147483651},
  "searched": 48457, "elapsed_seconds": 0.42, "rate_per_second": 114123.0
}
```

Five small integers and a digest. A pinning result also spells out the two transaction fields its
nonce sets, and a round result the table indices it deletes (`selection`). `pqb grind verify`
recomputes the digest from the vault's own scalars and refuses anything that does not reproduce,
that belongs to a different packet, or that is for a different script.

`pqb sign` builds the witness from the results: the pinning nonce, each round's selection, each
stage's menu entry and ladder option, and each stage's puzzle key in the exact encoding and
recovery point the grinder solved (compressed, uncompressed or hybrid-encoded; recid 0 to 3; a
hybrid-encoded key draws a warning from `pqb check`, because the STRICTENC relay policy flag
rejects it), and finally the ECDSA co-signature (`SIGHASH_ALL`, low-S, RFC 6979) after checking that the
co-signing key's HASH160 is the one in the locking script. It re-verifies every result first, refuses any
transaction other than the packets' template, and checks that the assembled spending transaction's sighash at
every stage is the one that was searched. With no `--to`, it pays the outputs and fee the packets
name.

---

## On a GPU

The grinder is the CUDA program in the repository's [`grinder/`](../../grinder/README.md). `pqb`
translates between its problem format and a packet:

```console
$ pqb grind gpu-problem grind/stage0.packet.json          # writes stage0.gpu.json and .txt
$ grind --problem grind/stage0.gpu.json --hits hits.txt --seconds 3600 --candidate-dir candidate/
$ pqb grind gpu-import grind/stage0.packet.json hits.txt  # re-derives every hit
```

The problem holds the legacy-sighash preimage, the menu as points and `B = -r⁻¹G`: no scalar, no
preimage. `gpu-problem` recomputes sampled z-blocks from the problem and compares them with
pqb's own sighash before writing it. The grinder reports digests that start `30 1D 02` (the 24-bit
prefix of a 32-byte StrictDER signature), about 2²¹ per full solution, and `gpu-import` re-derives
every one from the packet and keeps a full solve if there is one. A hit that does not reproduce is
an error.

Run that way, the grinder draws at random, which is right for the pin (its ~2⁶¹ nonces are never
exhausted) but wastes work on a round, whose space is finite. For a round, give it a queue:

```console
$ grind --problem grind/stage1.gpu.json --hits hits.txt --seconds 3600 --candidate-dir candidate/ \
        --queue q.txt --done done.txt
```

`q.txt` holds `lo hi` lines, half-open ranges of *prefix ranks*: a prefix is a (t-1)-subset of the
round's first n-1 live slots, numbered lexicographically, and covers its completions by every
later slot, so prefix ranks partition the round and `@space {"prefixes": N}` (N = C(n-1, t-1))
says how many there are. The grinder searches exactly the queued ranges, each subset once, appends
each finished range to `done.txt` after its hits are flushed, and on restart skips what `done.txt`
records. Ranges can be appended while it runs. A third-party grinder that splits `[0, N)` among
its cards this way, and reports both the hits and the finished ranges, has searched the round when
the last range is done: no hit means the round is empty and the spending transaction re-pins.
[`grinder/README.md`](../../grinder/README.md) has the details.

`tests/test_gpu.py` runs a short version of this against any grinder binary named by
`PQB_GPU_GRINDER` (and `PQB_GPU_CANDIDATE`). [`grinder/README.md`](../../grinder/README.md) and
the whitepaper's Appendix C have the NVIDIA rates.

### On an Apple-silicon Mac

[`grinder/metal/`](../../grinder/metal/) is the same grinder for the GPU of an Apple-silicon Mac:
the same problem files, flags, queue and hits, so `gpu-import` takes its hits unchanged. pqb
builds it with the Xcode command-line tools the first time it is needed and keeps it in
`~/.cache/pqb/grinder/`.

```console
$ pqb spend --local --to ADDRESS     # the whole withdrawal on this Mac's GPU, nothing rented
$ pqb grind local                    # the grind alone: every stage, re-pins, resumable
$ pqb grind local --bench            # this GPU's rate per stage kind, and a whole spend's time
```

An M1 Pro (14-core GPU) runs 240 M, 293 M and 168 M trials per second on the pin and the two
rounds, about 1/25 of an RTX 4090: a whole spending transaction's grind is about 8 days there, against about $3 and
10-30 minutes on rented GPUs. An M2 Pro (16-core GPU) runs 280 M, 326 M and 207 M, about 1/21 of
an RTX 4090 and about 7 days. `grind local` first runs the known-answer self-test a rented box
runs, then works exactly like `pqb cloud grind`: every hit re-derived here, each round's subsets
searched once, a re-pin when a round is empty. Ctrl-C keeps the solved stages and a round's
searched part, in the same ledger `pqb cloud grind` resumes from, so a grind begun on the Mac can
finish on rented GPUs. `tests/test_metal.py` checks the kernels against pqb's own arithmetic on
every stage kind.

---

## On rented RTX 4090s

`pqb cloud` runs the CUDA grinder on vast.ai and does everything above for you: it exports
each round when the previous stage lands, turns packets into problems, re-derives every hit and
verifies each solution from the vault. It needs a vast.ai API key (`$VAST_API_KEY`, a file named by
`$PQB_VAST_API_KEY_FILE`, or the vast.ai CLI's own key file), an SSH key on that account, and
the CUDA grinder sources (the repository's `grinder/`, found automatically in a checkout, or
`$PQB_CUDA_GRINDER`). Nothing else: no Docker, no CUDA toolkit on this machine. `pqb spend --to
ADDRESS` runs `cloud check` and `cloud grind` for you as part of a withdrawal; the commands below
are the same steps by hand.

```console
$ pqb cloud offers                              # what is for rent, cheapest per GPU
$ pqb cloud test --gpus 1 --max-usd 1           # one box, each stage for 90 s, ~$0.10
$ pqb cloud plan  --max-usd 20                  # the rest of this vault's grind, priced
$ pqb cloud grind --max-usd 20                  # every remaining stage, then `pqb sign`
$ pqb cloud grind --gpus 16 --max-usd 20        # a fixed size: 16 RTX 4090-equivalents
$ pqb cloud status                              # spend so far; anything still running
$ pqb cloud cleanup                             # destroy what this vault's fleets left
```

**How big a fleet.** Every offer of every benchmarked GPU model is priced per 4090-hour of work
(its $/h over its measured speed), and the cheapest work is rented first, mixing models when that
is cheapest. By default (`--over 50`) the fleet is the fastest one whose expected cost is within
50 % of what the remaining work would cost on the single most cost-effective box. `--gpus N` asks
for N RTX 4090-equivalents instead, whatever they cost. At 16 RTX 4090s a PQB grind is about
8.0/16 ≈ 30 minutes plus boot.

**Which offers.** Only hosts whose driver supports the image's CUDA version (vast.ai's
`cuda_max_good`, 12.6 for the default image): an older driver makes the container fall back to
CUDA forward compatibility, which GeForce cards lack (2 of 98 boxes failed that way on 2026-11-14,
under the old 12.4 floor). Hosts in China are skipped by default (`--exclude-countries`, default
`CN`; `""` rents anywhere): 8 of the 12 rented there that day never finished pulling the image,
against 12 of 86 elsewhere.

**What a box gets.** The grinder as one prebuilt binary (`grinder/bin/`, sha256 pinned in
`grinderbin.PREBUILT` and checked on the box before it runs; [`grinder/README.md`](../../grinder/README.md)
has the reproducible recipe), four shell scripts (an onstart guard, the stage start,
the poll, the dead-man switch), two self-test problems from a fixed public test locking script, and one
problem per stage: nothing derived from the seed except curve points and the sighash preimage. The API key never leaves this
machine: boxes are reached over SSH, and cannot rent, list or destroy anything.

**What comes back, and how it is checked.** One prefix hit (`30 1D 02`, 24 bits) per ~2²⁴ tries,
about 350 a second per card. `grind.evaluate` costs ~2 ms for a round hit, too slow for a fleet,
so `gpu.HitChecker` recomputes each digest from the locally built problem (itself checked against
pqb's sighash) in ~0.07 ms. The first 20 hits of every stage, one in 2,000 after that, and
every hit that parses as DER at all also go through `grind.evaluate`, and a disagreement stops
the run. A solution is then verified from the vault's scalars before it is written.

**Which boxes are retired.**
- A box whose card is not the one rented.
- A box whose uploaded binary does not hash to the pinned sha256, or whose grinder fails at
  startup. The binary is built for sm_75/80/86/89/90 plus compute_89 PTX, never `-arch=native`
  (which falls back to sm_52 when nvcc does not know the card); Blackwell cards (RTX 5090) are not
  rented unless `--image` is CUDA 12.8 or later. Boxes rent the ~90 MB `-base` image; only when no
  prebuilt binary matches the sources do they rent `-devel`, and then the first box builds and
  self-tests it once and the others get its binary (if that build fails, each builds its own).
- A box that fails the self-test: before any work, every GPU runs the grinder on a fixed prefix
  range of two public problems (one per round kernel, at an 8-bit gate) and must report exactly
  the hits pqb computes for them.
- A box whose grinder reports a batch `@lost` (its hits did not all reach the disk).
- A box whose SSH does not answer within 5 minutes of renting (8 with the `-devel` image). After
  2.5 minutes it stops counting toward the fleet's size, so its replacement rents in parallel
  rather than after the timeout. On 2026-11-14 (4 GB `-devel` image plus a per-box build) healthy
  boxes took 56-520 s, median 156 s, from renting to a self-tested grinder, and 20 of 98 never
  came up within 8 minutes.
- A card below 60 % of its model's measured rate after 45 s.
- A hit that does not reproduce.
- Fewer hits than the work the box reports (6σ + 50). Surplus hits are not a fault: a box
  cannot make up a hit that re-derives. A poll reads the logs before the hits files, so every
  batch it reports comes with all its hits; the reverse order made boxes look short (the 2-4 %
  "shortfalls" behind several retirements before 2026-11-14).
- A box that does not answer 8 polls in a row. After 3, a round box's chunks go to the others.
  When most of the fleet is not answering (failed or still timing out), that is this machine's
  network, and no box is held to it; pqb then asks vast.ai which boxes still exist, writing off
  the ones whose dead-man switch fired while this machine slept. That allowance ends after 5
  minutes in which vast.ai answers and the boxes do not.
- A box that answers but one of whose GPUs, holding work, has logged nothing for 90 s (or three
  chunk-times, if longer): its grinder is gone (the GPU fell off the bus, the container restarted),
  and its chunks go to the others.
- A poll carries at most 4 MB, however far behind a box is (an 8-GPU box unpolled for minutes holds
  far more); a box that is behind catches up over the next polls, and crediting waits for it.

Each retired box is destroyed and replaced, up to `--spares`, from offers vast.ai lists now (the
fleet asks again every 2 minutes while it is short; the list the plan was made from goes stale
within minutes) and no dearer per 4090-hour than 10 % over the dearest box of the plan, so a
fleet that loses boxes does not drift onto dear offers from a stale list. Only a fleet with no box left takes
whatever is cheapest.

**Rounds are finite, so a round can be empty.** Round 0 of PQB holds a usable solution with
p = 0.79 and round 1 with p = 0.94. The fleet searches each round once, end to end: it splits
the space into 4,096 chunks of prefix ranks (`fleet.RoundLedger`), keeps each GPU's queue about
75 s ahead through `--queue`, and credits a range once the box reports it done and its hits are
in (the same poll, since the logs are read first); once every chunk is handed out it polls every
5 s, so the last chunks of an empty round are credited promptly; a dead box's unfinished chunks go back to the pool. A round that has been searched to the
end without a solution holds none, and the spending transaction re-pins: 21% of the time in round 0, 5.9% in
round 1. On average a round costs `1 - e^-λ` times the `1/p` tries of one solution, empty rounds
included. All told a PQB spending transaction is about **8.0 RTX 4090-hours** (7.98) at the measured
fleet rates (median 6.5, 90th percentile 15.4, 99th about 28.5): about $3 (8 RTX 4090-hours); five measured runs cost $1.06–$3.79, mean $1.98,
typically 10-30 minutes. Enumerating matters: drawing subsets at random and
giving up at a cost-optimal cutoff would cost 11.6 hours by the same model. No PQB stage needs the
`SIGHASH_SINGLE` filter (each is an `OP_0` DER-only tail; see "Where the SINGLE filter applies"),
which keeps another 4% off.

The research model searches the same way (the published 22.8 GPU-hours, in the research's own
unit, convert to about 11.6 4090-hours); it is higher because its per-try costs are extrapolated
from a CPU kernel rather than measured on the CUDA one. `pqb cloud plan` prints the expected cost, the 50/90/99 % spread from a
Monte Carlo of the same model, and the chance of finishing under your cap.

**Measured rates.** The CUDA kernel on rented RTX 4090s (16 cards on 11 vast.ai instances at
$0.36-0.42 per GPU-hour, every prefix hit re-derived locally). The kernel's work per try depends on
the stage, not on which table entries a spending transaction picks, so these are the rates `pqb cloud plan` prices
with:

| stage | per 4090, fleet mean | range across hosts | single-box test | card sweep |
|---|---|---|---|---|
| pin | 5.61 G tries/s | 4.77-6.25 | 6.01 | 5.93 |
| round 0 | 6.14 G | 5.43-6.76 | 6.49 | 6.37 |
| round 1 | 4.30 G | 3.36-4.99 | 4.85 | 4.70 |

Hosts vary by up to 30 %, so a fleet averages 4-9 % below the best cards.

**Nothing waits on the slowest box.** Starting a stage is one SSH command per box (stop the old
stage, upload the problem, queue the first chunks, launch the grinders), and starts, polls and
destroys all run in parallel; commands to one box share one SSH connection, so a 60-box fleet
does not sit idle while the starts go out one by one.

**Where a run's money goes.** Five runs on the default fleet (vast.ai, November 2026, ~40-50
instances, ~21-24 RTX 4090-equivalents) cost $1.84 (18 min), $2.01 (14 min), $1.06 (9 min),
$1.19 (8.5 min) and $3.79 (30 min, one re-pin): mean $1.98. Most of the bill is work; the rest is every
box billing through boot (~2.5 min) and the boxes that never come up, which the fleet avoids with
a shipped, checked grinder binary (no build on the box), a driver filter, a 5-minute boot timeout
with replacements rented in parallel after 2.5 minutes, hosts that failed skipped for three days,
and replacements from fresh offers capped in price. Boot and failures cost in proportion to the
fleet's $/h, not the work, so the default `--over 50` fleet pays about half of what `--gpus 40`
does for them. What is left is vast.ai's own start-up: each image gets an SSH layer built on the host (an apt-get of ~100 packages for the
small `-base` image), and in three one-box tests only 4 of 14 boxes were up within
5 minutes, whatever the image (`-base`, `-devel`, `vastai/base-image`): 114, 290, 296 and 463 s.
Each report's `boot_seconds` per box is the number to watch.

**If this machine sleeps or dies**, each box ends itself. A dead-man switch destroys the box when
the controller has not polled for 30 minutes (`--deadman-minutes`), or when the fleet's cap-derived
deadline passes. It uses the instance key vast.ai pre-installs in every box, never pqb's key. It
was tested on a real box by killing the controller with SIGKILL.

**Ending.** The teardown destroys every box before it writes any report, and waits at most two
minutes on vast.ai before naming what may still run. Ctrl-C during it warns and lists what is
left; a further Ctrl-C abandons it (`pqb cloud cleanup` then finds the rest). A full solution found
in the last poll before the run ended is written by the teardown.

**What a killed run leaves.** Each run labels its instances with a name of its own (time plus
random bits). A box whose create call failed on this side (a timeout, a 5xx, Ctrl-C) but which
vast.ai rented anyway is found by that label: used if it is the offer just tried, otherwise
destroyed, and the teardown destroys anything still carrying the label. Its onstart guard destroys
it if no controller reaches it within 20 minutes, and re-arms the dead-man switch after a
container restart. The next `pqb cloud grind` from the same vault destroys anything an earlier run
recorded that is still running, and resumes a round from the ranges it had credited (saved in
`cloud/` by packet digest, never once a solution is in), so a crash costs the work in flight, not
the round. It destroys only instances still carrying the unique label their row recorded, and if
the recorded run stamped `cloud/alive.json` within the last 15 minutes (a copy of the vault may be
running elsewhere), it asks first. Only one run per vault at a time on one machine: a second one,
and `pqb cloud cleanup`, refuse while it runs. Each box's host key is kept per instance, since
vast.ai reuses addresses.

---

## Faster grinders

The reference implementation is `pqb/grind.py:search`. Pure Python at about 10⁵ tries/s per
process, slow on purpose: it exists to be correct and readable, and to be the thing your GPU kernel
is checked against.

**Profile before optimising.** In the research's model the sighash dominates and elliptic-curve
work is 4% to 11%. A tuned PQB kernel is the other way round, because PQB gets
only 72 to 192 tries per curve multiplication: the grinder's profiles put EC at about 60% of
pin, 47% of round 0 and 69% of round 1.

**The midstate saves less than you would hope.** A SHA-256 midstate makes every 64-byte block
*before* the first mutated byte free. For the pinning stage the mutated bytes are `nSequence`, just
after the scriptCode, and `nLockTime`, at the very end, so almost everything is free. Iterate
`nLockTime` innermost and only the final block changes. For a round stage the first deleted signature
sits about **9% into the script**, so roughly 90% of a multi-kilobyte preimage has to be re-hashed
every attempt. Correcting for this raised the published grind figures by 3% to 15%.

Putting the deletable bytes at the *end* of the script would fix it, and it is not a reorder: the
deletion pattern is matched by content, and Bitcoin removes *every* copy, so a second late copy
does not help. Making it work means redesigning how a table entry is tied to its index, which is a
security change, and it would return slightly less than the correction it offsets, so it was
left alone.

**Where the SINGLE filter applies.** A solved digest is used as a signature, so its last byte
becomes a hashtype, and one in 32 lands in the `SIGHASH_SINGLE` class. The rule: no
SINGLE-class hashtype on any signature whose sighash is computed and whose check result matters.
On such a signature it is demonstrated theft (at `nIn >= nOut` the legacy sighash is the constant
1, so the same scriptSig spends into any transaction), and filtering costs 0.0459 bits.

A DER-only puzzle tail is not such a signature when its pubkey is empty. `<digest> OP_0
OP_CHECKSIG` fails in Bitcoin Core's `CheckECDSASignature` on the invalid (empty) pubkey *before*
the hashtype byte is read or `SignatureHash` is called, so the byte selects nothing and the result
is a constant false, which PQB then drops (rounds) or never reads (pinning). DERSIG, which is
consensus, still checks the encoding first. Every PQB stage is such a tail, so PQB packets
carry `single_class_filter: false` and keep SINGLE-class solutions, 4% less grind. A VERIFY-form
stage, or a DER-only stage with a real pubkey (`der_pk33=True` pushes G), keeps the filter. pqb
decides this per stage from the script with `rules.filter_needed`, which `pqb check` verifies. It
fails closed: any doubt means filter. Legacy only: do not port the filter to segwit, where the bug it
guards against does not exist.

### Checking a kernel

```python
from pqb import grind
d = grind.ladder_digest('sha256', levels, sha1_chain, serialised_key, option)
assert grind.parse_strict_der(d) is not None
```

and against the research's own independently produced partial solve: searching `nLockTime` against
a real full-scale script, recovering from the gadget signature `(r, s) = (2, 3)` and hashing the
compressed key, the first digest with two bytes of DER structure is at **`nLockTime = 133050`**,
digest `301d6cdd…4560`. `tests/test_grind.py` pins it. If any part of your pipeline is wrong by a
byte, that number will be different.

Full-scale solves of all three stages have run on rented NVIDIA cards with the CUDA grinder, and
the spending transaction was mined on mainnet in block 975,838.
