// Number, time and hex formatting.

export const fmtInt = (n: number | bigint): string => n.toLocaleString('en-US');

export function fmtBtc(sats: number | bigint): string {
  const s = BigInt(sats);
  const neg = s < 0n, a = neg ? -s : s;
  const whole = a / 100_000_000n, frac = (a % 100_000_000n).toString().padStart(8, '0');
  return `${neg ? '-' : ''}${fmtInt(whole)}.${frac}`;
}

export const fmtSats = (sats: number | bigint): string => `${fmtInt(sats)} sat`;

export function fmtUsd(x: number): string {
  if (!Number.isFinite(x)) return '-';
  return x >= 100 ? `$${x.toLocaleString('en-US', { maximumFractionDigits: 0 })}` : `$${x.toFixed(2)}`;
}

/** Clock skew we treat as "now" rather than as a timestamp from the future. */
const SKEW_S = 120;

/**
 * How long ago, from a block's stated timestamp.
 *
 * A block can claim a time ahead of the reader's clock. On mainnet that is a couple of minutes
 * of skew at most; on testnet4 it is routine and large, because the 20-minute rule lets miners
 * run the clock forward, and blocks there sit hours in the future. An age worked out from such a
 * timestamp is not just imprecise, it is a negative number, and clamping it to zero printed
 * "0s ago" on a block that is nothing of the sort. Past the skew allowance we stop claiming an
 * age and give the stated time instead, which is the only thing the chain actually told us.
 */
export function timeAgo(unix: number, now = Date.now() / 1000): string {
  const d = now - unix;
  if (d < -SKEW_S) return fmtTime(unix);
  if (d < 60) return 'just now';
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  const days = Math.floor(d / 86400);
  return days === 1 ? '1 day ago' : `${days} days ago`;
}

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

/**
 * An absolute time, written the way a person writes one rather than as an ISO stamp. Day before
 * month, because 09-10 reads as September to half the world. UTC, since that is the clock every
 * explorer quotes a block in. Built from the UTC getters rather than Intl, so every browser
 * renders the same string.
 */
export function fmtTime(unix: number): string {
  const d = new Date(unix * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()}, ${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())} UTC`;
}

export const short = (h: string, n = 8): string => (h.length <= 2 * n + 1 ? h : `${h.slice(0, n)}…${h.slice(-n)}`);

export const fmtBytes = (n: number): string => `${fmtInt(n)} B`;

export const plural = (n: number, w: string, p = w + 's'): string => `${fmtInt(n)} ${n === 1 ? w : p}`;
