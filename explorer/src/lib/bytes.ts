// Byte helpers shared by the browser app, the indexer and the regtest bridge.

export type Bytes = Uint8Array;

const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));

export function toHex(b: Bytes): string {
  let s = '';
  for (let i = 0; i < b.length; i++) s += HEX[b[i]];
  return s;
}

export function fromHex(h: string): Bytes {
  if (h.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(h)) throw new Error('invalid hex');
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

export function isHex(h: string, bytes?: number): boolean {
  return /^[0-9a-fA-F]*$/.test(h) && h.length % 2 === 0 && (bytes === undefined || h.length === bytes * 2);
}

export function concat(...parts: Bytes[]): Bytes {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function equal(a: Bytes, b: Bytes): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function reverse(b: Bytes): Bytes {
  return Uint8Array.from(b).reverse();
}

export function utf8(s: string): Bytes {
  return new TextEncoder().encode(s);
}

export function u32le(n: number): Bytes {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

export function i64le(n: bigint): Bytes {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigInt64(0, n, true);
  return b;
}

export function varint(n: number): Bytes {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  if (n <= 0xffffffff) return concat(Uint8Array.of(0xfe), u32le(n));
  const b = new Uint8Array(9);
  b[0] = 0xff;
  new DataView(b.buffer).setBigUint64(1, BigInt(n), true);
  return b;
}

export function bytesToBigInt(b: Bytes): bigint {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}

export function bigIntToBytes(x: bigint, len: number): Bytes {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  return out;
}

/** Sequential little-endian reader over a byte array. Throws on overrun. */
export class Reader {
  b: Bytes;
  o: number;
  private dv: DataView;
  constructor(b: Bytes, o = 0) {
    this.b = b;
    this.o = o;
    this.dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  }
  need(n: number): void {
    if (this.o + n > this.b.length) throw new Error('unexpected end of data');
  }
  u8(): number { this.need(1); return this.b[this.o++]; }
  u32(): number { this.need(4); const v = this.dv.getUint32(this.o, true); this.o += 4; return v; }
  i32(): number { this.need(4); const v = this.dv.getInt32(this.o, true); this.o += 4; return v; }
  i64(): bigint { this.need(8); const v = this.dv.getBigInt64(this.o, true); this.o += 8; return v; }
  bytes(n: number): Bytes { this.need(n); const v = this.b.subarray(this.o, this.o + n); this.o += n; return v; }
  varint(): number {
    const x = this.u8();
    if (x < 0xfd) return x;
    if (x === 0xfd) { this.need(2); const v = this.dv.getUint16(this.o, true); this.o += 2; return v; }
    if (x === 0xfe) return this.u32();
    this.need(8);
    const v = this.dv.getBigUint64(this.o, true);
    this.o += 8;
    if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error('varint too large');
    return Number(v);
  }
  varbytes(): Bytes { return this.bytes(this.varint()); }
  get done(): boolean { return this.o >= this.b.length; }
}
