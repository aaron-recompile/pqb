# Deploying PQB Explorer

The whole backend is one Cloudflare Worker, one KV namespace and a cron trigger.

```
browser ──▶ Worker ──▶ static site (dist/, Workers static assets)
   │          └──────▶ /index/<network>.json  ◀── KV: one JSON document per network
   │                                                ▲
   │        cron, every 10 min: scan the new blocks ┘  (src/pqindex/sync.ts)
   │        …and a visit tops the index up if nothing has, for 21 min
   └──▶ mempool.space API, then community mirrors (and blockstream.info on mainnet) if it fails, re-checked in the browser
```

- **What's stored:** per network, the list of post-quantum locking scripts funded and spent, plus
  how far the scan has got. It's a few kilobytes. Nothing about visitors is stored.
- **Two triggers, not one.** The cron runs every 10 minutes; separately, a request for an index
  starts a background top-up (`ctx.waitUntil`) when nothing has indexed that network for 21
  minutes. Either alone keeps the index current, so one failing does not freeze it.
- **Health:** every run writes a row to `GET /index/health.json`: when it ran, whether it
  succeeded, blocks scanned, the chain tip, how far behind, and the error if it failed. The home
  page reads it and says so when the index falls behind. Check it first when the index looks
  stale:

  ```console
  $ curl -s https://<your-worker>/index/health.json
  {"mainnet":{"at":1791546052,"ok":false,"scanned":0,"ms":202458,"top":970621,"tip":null,
   "behind":null,"by":"cron","error":"Error: 522 from the API: error code: 522"}}
  ```

  That example is the real failure of 2026-10-09: mempool.space answered the Worker with 522 for
  two days, `tipHeight()` threw before any block was scanned, and the index sat 173 blocks behind
  while still reporting every block it had scanned. The fallback API and this health row are the
  fix: one endpoint refusing a datacentre's traffic now costs a retry, and a stalled indexer says
  so instead of looking complete.
- **Where scanning starts:**
  - Mainnet: block 949,973, which holds the first known post-quantum transaction (StarkWare's
    QSB dry run, May 2026).
  - testnet4: its block from 2026-03-30, a day before QSB was published.
  - Nothing before that is scanned.
- **How the scan works:**
  - Each block is downloaded raw from mempool.space and parsed.
  - Every output is classified: it is a PQB or QSB locking script (including QSB with the round-0 fix), or it isn't.
  - Spending transactions are matched against the indexed locking scripts.
  - A block is indexed as soon as it is mined. An orphaned block's entries are dropped when the
    transaction is re-checked against the chain on its own page (it shows as archived).
- **Regtest** isn't deployed. Locally, `npm run bridge` builds its index from your node with the
  same code.

## One-time setup

```sh
npm ci
npm run build
npx wrangler login
npx wrangler kv namespace create INDEX     # replace REPLACE_WITH_YOUR_KV_NAMESPACE_ID in wrangler.toml
npx wrangler deploy
```

This needs the Workers Paid plan ($5/month). Scanning a block takes around 100 ms of CPU, and
the free plan allows 10 ms per invocation. KV use (a dozen small writes every 10 minutes) stays
inside the included limits.

## Backfill

You have two options.

- **Let the cron do it.** It scans for up to 120 s per network per run, at no more than one block
  per ~1.5 s (public APIs rate-limit faster bulk downloads). From Cloudflare's network a raw
  mainnet block can take tens of seconds to download, so a run may manage only a few blocks:
  enough to keep up with the tip, far too slow to backfill the ~20,000 mainnet blocks since
  949,973. Upload a local backfill instead.
- **Run it locally, then upload.** A local backfill takes about 11 hours for mainnet at the same pace. It is resumable, and `--api` can point it at any Esplora, including your own node's:

  ```sh
  npm run index -- --network mainnet        # also testnet4; writes index/<network>.json
  npx wrangler kv key put --binding INDEX --remote mainnet --path index/mainnet.json
  ```

  The cron then continues from wherever the uploaded file stops.

## Local development

```sh
npm run build && npm run dev               # serves dist/, including dist/index/*.json
npm run index -- --network mainnet --blocks 50   # extend the local index a little
```
