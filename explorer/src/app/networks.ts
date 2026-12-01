// Networks and their mempool.space-compatible (Esplora) API base URLs.

export interface Network {
  id: string;
  name: string;
  api: string;
  /**
   * Tried in order when `api` fails; free services do refuse datacentre traffic. Mempool mirrors
   * come before blockstream, which caps unauthenticated use per month.
   */
  fallbacks?: string[];
  /** where "view on mempool.space" links go */
  web: string | null;
  /** address HRP / base58 prefixes, for the exposure checker */
  hrp: string;
  color: string;
}

/**
 * No signet or testnet3: these transactions don't relay, so they go to a miner directly, and
 * MARA Slipstream runs only on mainnet and testnet4.
 */
export const DEFAULT_NETWORKS: Network[] = [
  { id: 'mainnet', name: 'Mainnet', api: 'https://mempool.space/api', fallbacks: ['https://mempool.emzy.de/api', 'https://mempool.ninja/api', 'https://blockstream.info/api'], web: 'https://mempool.space', hrp: 'bc', color: '#f7931a' },
  // blockstream.info/testnet is testnet3, so only the mempool.space mirrors stand in here
  { id: 'testnet4', name: 'Testnet4', api: 'https://mempool.space/testnet4/api', fallbacks: ['https://mempool.emzy.de/testnet4/api', 'https://mempool.ninja/testnet4/api'], web: 'https://mempool.space/testnet4', hrp: 'tb', color: '#5fd15c' },
  // `npm run bridge` serves this from a local bitcoind; any self-hosted mempool/esplora works too.
  { id: 'regtest', name: 'Regtest', api: 'http://localhost:8999/api', web: null, hrp: 'bcrt', color: '#8899aa' },
];

/**
 * Where a network's post-quantum index is: served next to the site (the Worker, or dist/index/
 * in local dev), except regtest, whose bridge builds it from the local node.
 */
export function indexUrl(net: Network): string {
  return net.id === 'regtest' ? `${net.api}/pq-index` : `/index/${encodeURIComponent(net.id)}.json`;
}

/** What the Worker's last cron run did, per network. Not served for regtest. */
export function healthUrl(net: Network): string | null {
  return net.id === 'regtest' ? null : '/index/health.json';
}

/** Regtest (`npm run bridge` on localhost) is offered only when the site itself is local. */
function servedLocally(): boolean {
  return typeof location !== 'undefined'
    && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
}

export function networks(): Network[] {
  return servedLocally() ? DEFAULT_NETWORKS : DEFAULT_NETWORKS.filter(n => n.id !== 'regtest');
}

export function getNetwork(id: string): Network {
  return networks().find(n => n.id === id) ?? networks()[0];
}

/** For the Node indexer's `--api` flag: https anywhere, plain http only on loopback. */
export function validApiUrl(u: string): string | null {
  let url: URL;
  try { url = new URL(u); } catch { return 'not a URL'; }
  if (url.protocol === 'https:') return null;
  if (url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) return null;
  return 'use https (plain http is allowed only for localhost)';
}
