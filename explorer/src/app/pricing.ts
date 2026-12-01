// What a PQB lock and spend cost. Chain fees are priced at 1 sat/vB; the BTC price is mainnet's,
// whatever network is shown.

import { Api } from './api.ts';
import { html } from './html.ts';
import type { Html } from './html.ts';
import { DEFAULT_NETWORKS } from './networks.ts';
import { DATA, LATEST } from '../pq/templates.ts';

/** The fee rate every chain-fee figure uses, and the least the compare page accepts. */
export const FEE_FLOOR = 1;

/** Funding and spend, in vB: pqb's published chain footprint for the latest PQB version
 *  (published.json). Prices always quote the latest construction. */
export const PQB_CHAIN_VB: number = LATEST.cost!.chain_vb!;

/**
 * The grind: 8.0 RTX 4090-hours expected from pqb's fleet planner (fleet.expected_hours: measured
 * CUDA rates, each round's space enumerated once, re-pins included), at about $0.35 per 4090-hour
 * of work on the default fleet (measured $0.33-0.35 over five runs), plus about $0.37 of start-up
 * per run (every box billing through boot and build, ~2.5 min a box): about $3.1 expected.
 * published.json's `grind_usd` prices 4070 SUPER hours at 4090 rates, so it isn't used.
 */
export const PQB_GRIND_4090_HOURS = 8.0;
export const USD_PER_4090_HOUR = 0.35;
export const PQB_GRIND_STARTUP_USD = 0.37;

export interface Market {
  fee: number;              // sat/vB: always FEE_FLOOR
  usd: number;
}

let cached: { at: number; m: Market } | null = null;
let inflight: Promise<Market> | null = null;

/** The price (and the fixed fee rate), cached for a minute, with at most one request in flight. */
export function market(): Promise<Market> {
  if (cached && Date.now() - cached.at < 60_000) return Promise.resolve(cached.m);
  return (inflight ??= fetchMarket().finally(() => { inflight = null; }));
}

async function fetchMarket(): Promise<Market> {
  const main = new Api(DEFAULT_NETWORKS[0]);
  const prices = await main.prices().catch(() => null);
  const m: Market = {
    fee: FEE_FLOOR,
    usd: prices?.USD ?? DATA.assumptions.btc_usd,
  };
  if (prices?.USD) lastUsd = prices.USD;
  cached = { at: Date.now(), m };
  return m;
}

/** The last mainnet price seen; null until the first fetch returns. */
let lastUsd: number | null = null;

/** "$8.43" for an amount in sats, or '' when no live price is available. */
export function usdOf(sats: number): string {
  if (lastUsd === null) return '';
  const v = (sats / 1e8) * lastUsd;
  if (v === 0) return '$0';
  if (Math.abs(v) < 0.01) return '<$0.01';
  return v >= 1000 ? `$${Math.round(v).toLocaleString('en-US')}` : `$${v.toFixed(2)}`;
}

/** The same figure as a placeholder that fillUsd() fills in once the price lands. */
export function usdSpan(sats: number): Html {
  return html`<span class="usd" data-usd-sats="${String(sats)}">${usdOf(sats)}</span>`;
}

/**
 * Fill every placeholder under `root`. One with `data-usd-pre` is a whole text node (SVG labels
 * can't nest a span), rebuilt as prefix + separator + figure.
 */
export function fillUsd(root: ParentNode): void {
  if (lastUsd === null) return;
  root.querySelectorAll('[data-usd-sats]').forEach(el => {
    const d = (el as HTMLElement).dataset;
    const sats = Number(d.usdSats);
    if (!Number.isFinite(sats)) return;
    const usd = usdOf(sats);
    if (d.usdPre === undefined) { el.textContent = usd; return; }
    const filled = usd ? d.usdPre + (d.usdSep ?? ' ') + usd : d.usdPre;
    // the flow diagram's hover cards live in an attribute, not a text node
    if (d.usdAttr === 'tip') { el.setAttribute('data-tip', filled); return; }
    el.textContent = filled;
  });
}

export function pqbCost(fee: number, usd: number): { vb: number; sats: number; chain: number; grind: number; total: number } {
  const f = Math.max(FEE_FLOOR, fee);
  const sats = Math.ceil(PQB_CHAIN_VB * f);
  const chain = sats / 1e8 * usd;
  const grind = PQB_GRIND_4090_HOURS * USD_PER_4090_HOUR + PQB_GRIND_STARTUP_USD;
  return { vb: PQB_CHAIN_VB, sats, chain, grind, total: chain + grind };
}
