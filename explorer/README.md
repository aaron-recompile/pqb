# PQB Explorer

A block explorer for post-quantum Bitcoin transactions, built on the mempool.space API. It covers
outputs that can only be spent by revealing hash preimages, which a quantum computer can't forge,
under today's consensus rules. It supports two schemes:

- **PQB** (Post-Quantum Bitcoin), the one configuration pqb ships. Every spending transaction needs a hash-based
  one-time signature and an ordinary ECDSA signature by the owner, so a forger has to break both.
- **QSB** (Quantum-Safe Bitcoin), StarkWare's hash-based scheme and the first one spent on mainnet.

The display name is one constant, `SCHEME.name` in `src/pq/brand.ts`. The template bundle
(`npm run templates`) holds only the shipped configuration, so other research configurations
found on chain aren't recognised.

```
npm ci               # installs vgpu (pinned, from the lockfile)
npm run dev          # builds, serves http://127.0.0.1:8080/
```

The one runtime dependency is [vgpu](https://vgpu.sh) (vercel-labs/vgpu, pinned at 0.5.0), for the
animated WebGPU backdrop. Hashing, secp256k1, the Script interpreter and the UI are all in-repo.
The build needs esbuild; the tests need nothing, since Node 23.6+ strips the TypeScript itself.

---

## What it shows

A post-quantum locking script is a bare 4.7 to 9.9 kB scriptPubKey with no address. Its spending transaction carries a
1.2 to 1.5 kB scriptSig of recovered public keys, HORS preimages and selection indices (plus, for
PQB, the owner's ECDSA signature and public key). mempool.space shows an `unknown` output and a
wall of hex. PQB Explorer decodes it:

| page | |
|---|---|
| **Home** | the latest post-quantum transactions (funding and spending transactions, newest first), totals for unspent and spent UTXOs, the blocks that hold post-quantum transactions, and whether the index is current |
| **Transaction** | the usual view (status, fee, sizes, a flow diagram, inputs and outputs), plus, for each post-quantum input, a summary and tabs: watch the spending transaction, stage map, stages, secrets, decompiled code, unlocking script, a step-through debugger, relay policy, and a review of the checks. The stages tab shows each stage's signature hash, the ECDSA co-signature (key, HASH160, hashtype, DER, low-S), what FindAndDelete deleted, the recovery point used, and each puzzle digest with its DER structure coloured. The debugger shows the stack at every opcode, what each step consumed and produced, and each signature check in plain words, with jumps between stages, checks and secrets |
| **Locking script** | the address page for a locking script, at `/address/pqb1…` (see Locking script addresses below): balance, history, and a warning if the locking script was funded twice or has a second witness. The script itself (configuration, security, an anatomy bar, and a disassembly with the role pqb's generator gave every byte) is on the transaction that funds it |
| **Block** | header facts, a scan of the raw block for post-quantum activity, the transaction list |
| **Address** | for an ordinary address: its *quantum exposure* (key in the output, key revealed by a spending transaction, or still hidden behind a hash) |
| **Decode** | paste a locking script or raw transaction and read it locally, for example a locking script before you fund it |
| **Compare** | PQB and QSB side by side: security, cost at today's fee and price, sizes |
| **How it works** | the threat, the locking script, the puzzle, the rounds, the hybrid signature, and a glossary |

Search takes a txid, block height or hash, an address (including `pqb1…` locking script addresses), or raw hex.

### How it recognises a locking script

1. **PQB.** `tools/export_templates.py` builds the PQB script (real and elided puzzles) with
   throwaway random seeds, checks that the opcode/push-length skeleton doesn't
   depend on the seed, and exports the generator's role for each token. A skeleton match labels a
   stranger's script byte for byte. The sha256 of the frozen research test vector is recognised
   too, and flagged as spendable by anyone.
2. **QSB.** A structural decoder: pinning puzzle, then per round a table of HASH160 commitments,
   9-byte dummies, a hard-coded round signature, selections, puzzle, CHECKMULTISIG.
3. **Anything else** renders as an ordinary transaction.

The mainnet vault (locking script `7bad128d…`, spending transaction `0b2b0ea1…`) is matched as PQB and is in
`src/pq/known.ts` and `test/fixtures/`.

### How it explains a spend

The browser re-executes the input with an interpreter transcribed from Bitcoin Core's
`EvalScript`/`VerifyScript` (legacy sighash, FindAndDelete, secp256k1 verification and key
recovery, all in-repo). It runs once with the mainnet block flags (consensus rules) and once per
relay policy flag, to list every relay policy rule the spending transaction breaks. Each trace step records which
stack items it consumed and produced, by object identity, so a statement like "witness item #34
opened table entry 19 via OP_HASH160" comes from the execution, not from pattern matching.

The verdicts are pqb's rules, as far as bytes and a trace can check them:

- the ECDSA co-signature is exactly `OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIGVERIFY`, and
  in a spending transaction its key matches the locking script's HASH160 and it signs SIGHASH_ALL
- every check is enforced, apart from the puzzle stages the generator declares DER-only
- dummy signatures are fetched by OP_ROLL, OP_PICK appears only in the bound commitment-copy form,
  and every index is bounded
- FindAndDelete removed exactly t entries per round
- hard-coded signatures carry the right hashtype
- no puzzle digest is in the SIGHASH_SINGLE class
- the script is inside the consensus caps
- the locking script is not built from the public research seed
- one witness per locking script, and no locking script reuse
- puzzles are elided only on regtest
- whether the script depends on NULLFAIL

Two of pqb's checks, that every witness slot does something and that the menu secrets are
independent, need the seed or Core mutation runs, so the explorer does not claim them.

This is a re-execution, not a consensus oracle. For a confirmed transaction, the block is the
final word.

---

## What is on chain

| network | what | |
|---|---|---|
| mainnet | QSB funding `43d8d42e…` (958,306) and spending transaction `305a24ff…` (964,199): the first post-quantum spending transaction on mainnet | 201/201 opcodes |
| mainnet | QSB dry-run funding `ff70bb30…` (949,973), never spent | |
| mainnet | QSB funding `1378dd5c…` (969,054) and spending transaction `fb46f609…` (969,183) | |
| mainnet | PQB funding `7bad128d…` (975,813) and spending transaction `0b2b0ea1…` (975,838) | 4,696-byte script |
| testnet4 | PQB funding `cab358a3…` (161,350) | 4,696-byte script |
| regtest | PQB funding `d6ac5e28…` and spending transaction `32ddded6…`, mined on a throwaway regtest node (puzzle stages stubbed) | 4,696-byte script, 199/201 opcodes, peak stack 307, 17 HORS + 3 menu secrets, the ECDSA co-signature over SIGHASH_ALL |

The shipped mainnet index (`index/mainnet.json`) goes up to block 970,621. The deployed Worker's
cron keeps its own copy current.

---

## Networks

The network selector covers mainnet and testnet4 (mempool.space, with community mirrors as
fallbacks). Regtest shows up only
when the explorer is served from localhost, though its routes work if typed. The Node indexer's
`--api` flag takes any mempool.space or Esplora-compatible endpoint: https, or plain http on
localhost.

### Regtest: exploring pqb's own node

pqb's regtest node is a bare bitcoind. `npm run bridge` serves the Esplora subset the explorer
uses, straight from bitcoind RPC, on `http://127.0.0.1:8999/api`, the regtest network's default.

```console
$ cp .env.example .env    # fill in, or export the variables
$ BITCOIND_RPC_URL=http://127.0.0.1:18443 BITCOIND_RPC_USER=… BITCOIND_RPC_PASSWORD=… npm run bridge
$ BITCOIND_COOKIE=~/.bitcoin/regtest/.cookie npm run bridge
$ BITCOIND_DOCKER=pqnode BITCOIND_RPC_USER=… BITCOIND_RPC_PASSWORD=… npm run bridge   # no published port
```

Credentials come only from the environment or the node's cookie file. In docker mode the password
reaches `bitcoin-cli` over stdin (`-stdinrpcpass`), never argv. The bridge indexes the chain in
memory (fine for regtest) and answers CORS only for loopback origins.

### The index

The home page lists post-quantum transactions from the index (served by the Worker from KV, or
`index/<network>.json` locally) merged with the built-in registry in `src/pq/known.ts`.

```console
$ npm run index -- --network mainnet --blocks 500
$ npm run index -- --network regtest --api http://127.0.0.1:8999/api
```

The indexer fetches one raw block per height, newest first, then fills gaps down to the network's
start height (`START` in `src/pqindex/sync.ts`); `--blocks` caps a run. Outputs are classified
directly. A spending transaction is found because it spends an indexed locking script, or because its scriptSig has the
right shape and a prevout lookup confirms it. Runs are resumable. Mainnet blocks are 1 to 2 MB and
mempool.space rate-limits, so a run paces itself (`--pace`, 1.5 s a block by default) and backs
off on 429s.

---

## Development

```
npm test             # 68 tests (the GPU ones skip without an adapter)
npm run build        # dist/, a static site (see "Hosting" below)
npm run templates    # re-export pqb templates (needs ../pqb)
```

| | |
|---|---|
| `src/lib` | bytes, SHA-256 / SHA-1 / RIPEMD-160, secp256k1 (verify and recover only) |
| `src/btc` | script, transactions and blocks, DER predicates, legacy sighash and FindAndDelete, the interpreter |
| `src/pq` | templates (generated), classifier, QSB decoder, spending-transaction analysis, block scanner, exposure |
| `src/app` | the browser app: API client, pages, components |
| `src/node` | the indexer and the regtest bridge (never shipped to the browser) |
| `test/core/` | Bitcoin Core's `script_tests.json` and `sighash.json`, copied from Core 31.99 |

The tests:

- The interpreter against all 1,123 non-witness cases in Core's `script_tests.json`: same verdict
  and same error name on every one.
- The legacy sighash against all of Core's `sighash.json`, and FindAndDelete against every case
  in Core's `script_tests.cpp`.
- Both real spending transactions, checked against independent records (mempool.space weights, pqb's
  manifest), and a real-puzzle PQB locking script built by pqb from a random seed.
- Negative controls: one wrong preimage fails at its EQUALVERIFY, one flipped key bit fails the
  multisig, a moved nLockTime fails pinning, a flipped bit in the ECDSA co-signature fails its
  CHECKSIGVERIFY, and a different owner key fails the HASH160 binding.
- The block scanner on the real block 964,199.
- The XSS and URL boundaries.

`src/pq/templates.gen.ts` is generated; do not edit it. pqb's `_research/` tree is read, never
modified.

---

## The backdrop (vgpu)

`src/app/fx/backdrop.wgsl` is a WGSL module that imports `@vgpu/wgsl-std` (simplex fbm,
Voronoi, hash, ACES tone mapping). `build.ts` resolves it with vgpu's `resolveShader()` into
`backdrop.wgsl.gen.ts`, and the browser renders it with vgpu's `init` / `surface` / `effect` /
`frameLoop` at reduced resolution and 40 fps. It is loaded lazily after the first page render,
dims on detail pages, draws one static frame under `prefers-reduced-motion`, and falls back to a
CSS gradient without WebGPU.

`build.ts` bundles the app with esbuild into `dist/app/main-<hash>.js`. The backdrop is a
dynamic import, so vgpu lands in its own chunk and isn't fetched before the first page renders.
Scripts and stylesheets are named after a hash of their contents and referenced from index.html,
so the Worker serves them as `immutable`. `npm run shaders:render` renders the shader headless
with `vgpu/node` into PNGs, and `test/fx.test.ts` checks its pixels.

## Locking script addresses

A locking script is 4.7 to 9.9 kB, too big for any Bitcoin address type (P2SH caps redeem scripts
at 520 bytes; SegWit and Taproot drop FindAndDelete). So the explorer names a locking script with a
**lookup address** instead: bech32m of a 5-bit type and the script's sha256, with its own prefix.

| | mainnet | testnet4 | regtest |
|---|---|---|---|
| PQB | `pqb1q…` | `tpqb1q…` | `rpqb1q…` |
| QSB | `pqb1p…` | `tpqb1p…` | `rpqb1p…` |

It is about 64 characters, checksummed like a SegWit address, and not payable: ordinary wallets
reject the unknown prefix, so nobody can send to a script they can't build. Fund a locking script by paying
to the full script. It resolves to the script hash that the lookup APIs already index:
mempool.space/Esplora `/api/scripthash/<hash>` (`/txs`, `/utxo`) and Electrum servers
(`blockchain.scripthash.*`, byte-reversed). The prefixes are constants (`LOCK_ADDRESS` in
`src/pq/brand.ts`); the encoder is `src/pq/lockaddr.ts`.

## Hosting

The public site is <https://pqbexplorer.com>. To run your own copy on
Cloudflare (one Worker, one KV namespace, a cron trigger), see
[Deploying to Cloudflare](#deploying-to-cloudflare) below and [worker/README.md](worker/README.md).

URLs are real paths in mempool.space's style: `/tx/<txid>`, `/block/<hash or height>`,
`/address/<address>`, with `/testnet4/…` and `/regtest/…` prefixes for other
networks. A post-quantum locking script's page is `/address/<locking script address>` (below). Old `#/…` links, and
links by bare script hash, redirect.

That means the host must serve `index.html` for any path that is not a file (the usual
single-page-app fallback). `npm run dev` does this; on nginx it is `try_files $uri /index.html;`,
on Netlify or Vercel a catch-all rewrite. The app must be served from the site root.

## Deploying to Cloudflare

`wrangler.toml` ships with a **placeholder** KV namespace id. The namespace holds the index the
cron keeps current; its id is an identifier, not a secret, but it belongs to one Cloudflare
account, so every deployer creates their own:

```sh
npm ci && npm run build
npx wrangler login                          # your own Cloudflare account
npx wrangler kv namespace create INDEX      # prints: id = "<32 hex characters>"
```

Put that id into `wrangler.toml`, replacing `REPLACE_WITH_YOUR_KV_NAMESPACE_ID`:

```toml
[[kv_namespaces]]
binding = "INDEX"
id = "<the id wrangler printed>"
```

Then `npx wrangler deploy`. Optionally seed the index with the shipped files instead of waiting
for the cron to backfill (`npx wrangler kv key put --binding INDEX --remote mainnet --path
index/mainnet.json`, and the same for `testnet4`). If you track your own id in a fork,
keep it out of pull requests to this repository. The cron needs the Workers Paid plan; details in
[worker/README.md](worker/README.md). Nothing in the Worker needs a secret or an API key.

Serve it from your own domain rather than `workers.dev`. Blocklists often refuse `workers.dev`
wholesale, and since those rules usually spare the top-level document, you get a blank page:
the HTML loads but every module and stylesheet is refused. `wrangler.toml` has the two commented blocks to fill in: a
`[[routes]]` entry per hostname with `custom_domain = true` (wrangler creates the DNS record and
manages the certificate), and `SITE_HOST` / `SITE_ALIASES` under `[vars]`, which make the Worker
301 every other name onto the canonical one.

## Security considerations

- **Untrusted input everywhere.** API responses are shape-checked before use (`src/app/api.ts`),
  and all markup goes through an escaping template (`src/app/html.ts`). Only internal routes (a path
  starting with a single `/`) and `https:` external links are emitted. A strict CSP allows scripts
  from self only, plus the hashed inline boot guard.
- **No secrets, no keys.** The explorer never signs anything. `secp256k1.ts` verifies and recovers
  public keys from public chain data only; its variable-time arithmetic leaks nothing, because
  there is nothing secret to leak. The template export discards its throwaway seeds and strips
  `seed` from every exported parameter set; a test checks this.
- **Crypto is in-repo, not a dependency.** The browser has no RIPEMD-160, and WebCrypto is
  async-only, which doesn't fit an interpreter loop. The hashes are checked against `node:crypto`
  and the whole stack against Core's vectors. This covers verification only: never reuse
  `secp256k1.ts` for signing.
- **Network.** https only, plus http on loopback for a local node or bridge. The dev server and the
  bridge bind to 127.0.0.1. The bridge reads RPC credentials from the environment or a cookie file,
  and warns if pointed at a non-loopback plain-http RPC.
- **What a verdict means.** "Re-executed: valid" means *this interpreter* accepted it.
  Recognition is by skeleton, which says the script has a configuration's shape, not that its
  commitments were generated honestly. The public-seed check catches the one known bad seed.
- **Supply chain.** One dependency, vgpu, pinned exactly (`.npmrc` sets `save-exact`) with
  `package-lock.json` committed; `npm audit` reports 0 vulnerabilities. Worth knowing: vgpu is
  young (first published 2026-05, v0.x) and has a single npm maintainer, though it is widely used
  (~440k downloads a month). Only its browser graph is shipped, vendored and served from this
  origin, so the CSP allows scripts from `self` only (plus the hashed inline boot guard).
  `.npmrc` sets `legacy-peer-deps` so its optional `three` peer is not installed: the explorer
  does not use `vgpu/three`. Scan with `npm audit` and `trivy fs .`.
