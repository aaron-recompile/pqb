// secp256k1 for an explorer: verify, parse, and recover public keys. Nothing here signs or
// touches a private key. Every input is public chain data, so the variable-time BigInt
// arithmetic leaks nothing worth having.
//
// Semantics follow what Bitcoin Core's consensus path does with libsecp256k1:
//   - pubkeys: 33-byte 02/03, 65-byte 04, and the 65-byte hybrid-encoded public key 06/07 forms
//     all parse (secp256k1_ec_pubkey_parse); a hybrid-encoded key's parity must match y.
//   - signatures: lax-DER parsed, r or s >= n becomes invalid, and s is normalised to low-s
//     before verifying (CPubKey::Verify calls secp256k1_ecdsa_signature_normalize).

import type { Bytes } from './bytes.ts';
import { bigIntToBytes, bytesToBigInt, concat } from './bytes.ts';

export const P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
export const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

export type Point = { x: bigint; y: bigint } | null; // null = infinity
type Jac = [bigint, bigint, bigint];

export const G: Point = { x: GX, y: GY };

export const mod = (a: bigint, m = P): bigint => { const r = a % m; return r >= 0n ? r : r + m; };

export function inv(a: bigint, m = P): bigint {
  let [lo, hi] = [mod(a, m), m];
  let [x0, x1] = [1n, 0n];
  while (lo > 1n) {
    const q = hi / lo;
    [lo, hi] = [hi - q * lo, lo];
    [x0, x1] = [x1 - q * x0, x0];
  }
  if (lo === 0n) throw new Error('not invertible');
  return mod(x0, m);
}

function powmod(b: bigint, e: bigint, m: bigint): bigint {
  let r = 1n;
  b = mod(b, m);
  while (e > 0n) { if (e & 1n) r = (r * b) % m; b = (b * b) % m; e >>= 1n; }
  return r;
}

export function sqrt(a: bigint): bigint | null {
  const r = powmod(a, (P + 1n) / 4n, P);
  return (r * r) % P === mod(a) ? r : null;
}

export const onCurve = (x: bigint, y: bigint): boolean => mod(y * y - x * x * x - 7n) === 0n;

export function liftX(x: bigint, odd: boolean): Point {
  if (x >= P) return null;
  const y = sqrt(x * x * x + 7n);
  if (y === null) return null;
  return { x, y: (y & 1n) === (odd ? 1n : 0n) ? y : P - y };
}

function jdouble([X, Y, Z]: Jac): Jac {
  if (Y === 0n) return [0n, 1n, 0n];
  const S = mod(4n * X * Y * Y), M = mod(3n * X * X);
  const X3 = mod(M * M - 2n * S);
  return [X3, mod(M * (S - X3) - 8n * Y * Y * Y * Y), mod(2n * Y * Z)];
}

function jadd(a: Jac, b: Jac): Jac {
  if (a[2] === 0n) return b;
  if (b[2] === 0n) return a;
  const Z1Z1 = mod(a[2] * a[2]), Z2Z2 = mod(b[2] * b[2]);
  const U1 = mod(a[0] * Z2Z2), U2 = mod(b[0] * Z1Z1);
  const S1 = mod(a[1] * b[2] * Z2Z2), S2 = mod(b[1] * a[2] * Z1Z1);
  if (U1 === U2) return S1 === S2 ? jdouble(a) : [0n, 1n, 0n];
  const H = mod(U2 - U1), R = mod(S2 - S1);
  const H2 = mod(H * H), H3 = mod(H * H2);
  const X3 = mod(R * R - H3 - 2n * U1 * H2);
  return [X3, mod(R * (U1 * H2 - X3) - S1 * H3), mod(H * a[2] * b[2])];
}

const toJ = (p: Point): Jac => (p ? [p.x, p.y, 1n] : [0n, 1n, 0n]);
function fromJ([X, Y, Z]: Jac): Point {
  if (Z === 0n) return null;
  const zi = inv(Z), zi2 = mod(zi * zi);
  return { x: mod(X * zi2), y: mod(Y * zi2 * zi) };
}

/** a*A + b*B (Shamir's trick). */
export function mul2(a: bigint, A: Point, b: bigint, B: Point): Point {
  a = mod(a, N); b = mod(b, N);
  const JA = toJ(A), JB = toJ(B), JAB = jadd(JA, JB);
  let R: Jac = [0n, 1n, 0n];
  const bits = Math.max(a.toString(2).length, b.toString(2).length);
  for (let i = bits - 1; i >= 0; i--) {
    R = jdouble(R);
    const ba = (a >> BigInt(i)) & 1n, bb = (b >> BigInt(i)) & 1n;
    if (ba && bb) R = jadd(R, JAB);
    else if (ba) R = jadd(R, JA);
    else if (bb) R = jadd(R, JB);
  }
  return fromJ(R);
}

export const mul = (k: bigint, A: Point): Point => mul2(k, A, 0n, null);
export const add = (A: Point, B: Point): Point => fromJ(jadd(toJ(A), toJ(B)));

export type PubKeyForm = 'compressed' | 'uncompressed' | 'hybrid';

/** secp256k1_ec_pubkey_parse. Returns null for anything libsecp256k1 would refuse. */
export function parsePubKey(b: Bytes): { point: Point; form: PubKeyForm } | null {
  if (b.length === 33 && (b[0] === 2 || b[0] === 3)) {
    const p = liftX(bytesToBigInt(b.subarray(1)), b[0] === 3);
    return p ? { point: p, form: 'compressed' } : null;
  }
  if (b.length === 65 && (b[0] === 4 || b[0] === 6 || b[0] === 7)) {
    const x = bytesToBigInt(b.subarray(1, 33)), y = bytesToBigInt(b.subarray(33));
    if (x >= P || y >= P || !onCurve(x, y)) return null;
    if (b[0] !== 4 && (y & 1n) !== BigInt(b[0] & 1)) return null;
    return { point: { x, y }, form: b[0] === 4 ? 'uncompressed' : 'hybrid' };
  }
  return null;
}

export function encodePubKey(p: NonNullable<Point>, form: PubKeyForm = 'compressed'): Bytes {
  const x = bigIntToBytes(p.x, 32), y = bigIntToBytes(p.y, 32);
  if (form === 'compressed') return concat(Uint8Array.of((p.y & 1n) ? 3 : 2), x);
  if (form === 'uncompressed') return concat(Uint8Array.of(4), x, y);
  return concat(Uint8Array.of((p.y & 1n) ? 7 : 6), x, y);
}

/**
 * ecdsa_signature_parse_der_lax from Bitcoin Core's pubkey.cpp. Input excludes the sighash byte.
 * Returns null where the lax parser fails; r/s that overflow come back as 0 (then never verify).
 */
export function parseDerLax(sig: Bytes): { r: bigint; s: bigint } | null {
  let pos = 0;
  const len = sig.length;
  if (pos === len || sig[pos] !== 0x30) return null;
  pos++;
  if (pos === len) return null;
  let lenbyte = sig[pos++];
  if (lenbyte & 0x80) {
    lenbyte -= 0x80;
    if (lenbyte > len - pos) return null;
    pos += lenbyte;
  }
  const readInt = (): { v: Bytes } | null => {
    if (pos === len || sig[pos] !== 0x02) return null;
    pos++;
    if (pos === len) return null;
    let lb = sig[pos++];
    let ilen: number;
    if (lb & 0x80) {
      lb -= 0x80;
      if (lb > len - pos) return null;
      while (lb > 0 && sig[pos] === 0) { pos++; lb--; }
      if (lb >= 4) return null;
      ilen = 0;
      while (lb > 0) { ilen = (ilen << 8) + sig[pos]; pos++; lb--; }
    } else ilen = lb;
    if (ilen > len - pos) return null;
    const v = sig.subarray(pos, pos + ilen);
    pos += ilen;
    return { v };
  };
  const R = readInt();
  if (!R) return null;
  const S = readInt();
  if (!S) return null;
  const toScalar = (v: Bytes): bigint => {
    let i = 0;
    while (i < v.length && v[i] === 0) i++;
    if (v.length - i > 32) return 0n;       // overflow: libsecp gets an all-zero signature
    const x = bytesToBigInt(v.subarray(i));
    return x >= N ? 0n : x;
  };
  let r = toScalar(R.v), s = toScalar(S.v);
  if (r === 0n || s === 0n) { r = 0n; s = 0n; }
  return { r, s };
}

/** ECDSA verify, Bitcoin Core consensus semantics (lax DER, s normalised). */
export function verify(sigDer: Bytes, msg32: Bytes, pub: Bytes): boolean {
  const pk = parsePubKey(pub);
  if (!pk) return false;
  const sig = parseDerLax(sigDer);
  if (!sig || sig.r === 0n || sig.s === 0n) return false;
  const s = sig.s > N / 2n ? N - sig.s : sig.s;
  const z = mod(bytesToBigInt(msg32), N);
  const w = inv(s, N);
  const R = mul2(mod(z * w, N), G, mod(sig.r * w, N), pk.point);
  return R !== null && mod(R.x, N) === sig.r;
}

/**
 * Every public key that verifies (r, s) over msg32: P = r⁻¹(sR − zG) for each R with
 * R.x ≡ r (mod n). Two candidates, or four when r + n < p also lifts. This is the whole
 * "the transaction mints its own key" trick: the script fixes (r, s), the sighash fixes z.
 */
export function recover(r: bigint, s: bigint, msg32: Bytes): { point: NonNullable<Point>; xr: bigint; odd: boolean }[] {
  const out: { point: NonNullable<Point>; xr: bigint; odd: boolean }[] = [];
  if (r <= 0n || r >= N || s <= 0n || s >= N) return out;
  const z = mod(bytesToBigInt(msg32), N);
  const ri = inv(r, N);
  for (const xr of [r, r + N]) {
    if (xr >= P) continue;
    for (const odd of [false, true]) {
      const R = liftX(xr, odd);
      if (!R) continue;
      const Q = mul2(mod(-z * ri, N), G, mod(s * ri, N), R);
      if (Q) out.push({ point: Q, xr, odd });
    }
  }
  return out;
}
