# pqb relay

**Optional.** Command-line pqb and `@pqb/core` in Node call vast.ai directly, and need
no relay. A browser does: vast.ai only lets its own website read its answers, so the browser blocks
requests from any other origin, `null` included (confirmed in Chrome). This ~40-line
Cloudflare Worker adds CORS headers and nothing else. Point `@pqb/core`'s fleet at it with the
relay option.

- **Forwards eight endpoints only**, to `console.vast.ai` only: credit, offers, rent, list, show,
  label (how `@pqb/core`'s fleet keeps a box alive and stops it), logs (how a box's hits come
  back) and destroy. Anything else gets a 404 and never reaches vast.ai.
- **Stateless:** it stores nothing, writes no logs of its own, and has no dependencies.
  Cloudflare's request logging is turned off in `wrangler.toml`; turn it off in the dashboard
  too if you deploy by pasting.
- **An open CORS proxy for vast.ai:** any page can send any vast.ai key through it, and whoever
  can edit the Worker sees every key that passes. Keep the URL to yourself; never use someone
  else's relay.
- **Your key passes through it**, so deploy it on your own Cloudflare account.

## Deploy (either way)

**Dashboard, no tools:**
1. Cloudflare dashboard > Workers & Pages > Create > Worker. Name it `pqb-relay`.
2. Deploy the placeholder, then Edit code.
3. Replace everything with `worker.js`, and Deploy.

The URL is `https://pqb-relay.<your-subdomain>.workers.dev`.

**CLI:** `npx wrangler@4.132.0 login`, then `npx wrangler@4.132.0 deploy` in this directory (pinned; check the version before you run it).

Then disable request logs for the Worker (Settings > Observability), so no request is recorded
anywhere.

## Test

```console
$ node --test test.mjs
```

This runs against a fake upstream: CORS, the allowlist, and pass-through of the key. On
2026-09-29 the same code was also checked two more ways:

- run locally against the real vast.ai API (credit and offers read);
- deployed as a Worker, where Node read credit and offers through it.
