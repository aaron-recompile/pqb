// Current network and API, and routing. URLs follow mempool.space: mainnet has no prefix
// (/tx/<txid>, /block/<hash|height>, /address/<address>), other networks are prefixed
// (/testnet4/tx/…, /regtest/…). A post-quantum lock has no address, so its page lives
// at /address/<lock address> (pqb1…, see src/pq/lockaddr.ts), the way an address would.

import { Api } from './api.ts';
import { getNetwork } from './networks.ts';
import type { Network } from './networks.ts';

let current: { net: Network; api: Api } | null = null;

export function use(netId: string): { net: Network; api: Api } {
  if (!current || current.net.id !== netId || current.net.api !== getNetwork(netId).api) {
    const net = getNetwork(netId);
    current = { net, api: new Api(net) };
  }
  return current;
}

const PREFIXED = ['testnet4', 'regtest'];
/** internal page name -> path segment */
const OUT: Record<string, string> = { configs: 'compare', learn: 'how-it-works', lock: 'address' };
/** path segment -> internal page name (old names still resolve) */
const IN: Record<string, string> = { compare: 'configs', 'how-it-works': 'learn', lock: 'address', configs: 'configs', learn: 'learn' };

export function route(net: string, path = ''): string {
  const [page, ...rest] = path.replace(/^\/+/, '').split('/');
  const seg = [OUT[page] ?? page, ...rest].filter(s => s !== '').map(s => encodeURIComponent(decodeURIComponent(s))).join('/');
  return (net === 'mainnet' ? '' : `/${encodeURIComponent(net)}`) + '/' + seg;
}

export function parseRoute(pathname: string): { net: string; page: string; arg: string } {
  const segs = pathname.split('/').filter(Boolean).map(s => { try { return decodeURIComponent(s); } catch { return s; } });
  const net = PREFIXED.includes(segs[0]) ? segs.shift()! : 'mainnet';
  const page = IN[segs[0] ?? ''] ?? segs[0] ?? '';
  return { net, page, arg: segs.slice(1).join('/') };
}

/** Old #/<net>/<page>/<arg> links, from before real paths. */
export function legacyHash(hash: string): string | null {
  if (!hash.startsWith('#/')) return null;
  const parts = hash.slice(2).split('/');
  const net = parts[0] || 'mainnet';
  return route(net, parts.slice(1).join('/'));
}

export function navigate(url: string, replace = false): void {
  if (url === location.pathname + location.search) return;
  if (replace) history.replaceState(null, '', url); else history.pushState(null, '', url);
  dispatchEvent(new Event('pq:navigate'));
}
