import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';

export const SEQ_FINAL = 0xffffffff;
export const SEQ_AGG = 0xfaffffff; // nibble 6 (bits 27..24) == 0xA, BIP68 disabled
export const SEQ_AGG_CSV = 0x0a000001; // nibble 6 == 0xA, 1-block relative locktime

export const hex = libauth.binToHex;
export const unhex = libauth.hexToBin;
export const sha256 = (b) => libauth.sha256.hash(b);
export const hash256 = (b) => sha256(sha256(b));
export const hash160 = (b) => libauth.ripemd160.hash(sha256(b));
export const rev = (b) => Uint8Array.from(b).reverse();

export const hasAggNibble = (sequenceNumber) =>
  ((sequenceNumber >>> 24) & 0x0f) === 0x0a;

export const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
};

export const p2sh32 = (redeem) =>
  concat(unhex('aa20'), hash256(redeem), unhex('87'));

export const p2sh20 = (redeem) =>
  concat(unhex('a914'), hash160(redeem), unhex('87'));

export const u32le = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
};

export const u32be = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
};

export const u64le = (v) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(v), true);
  return b;
};

export const compactSize = (n) => {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  if (n <= 0xffffffff) return concat(Uint8Array.of(0xfe), u32le(n));
  throw new Error(`compactSize > 2^32 - 1: ${n}`);
};

export const compactSizeBig = (n) => {
  const v = BigInt(n);
  if (v < 0xfdn) return Uint8Array.of(Number(v));
  if (v <= 0xffffn) {
    return Uint8Array.of(0xfd, Number(v & 0xffn), Number((v >> 8n) & 0xffn));
  }
  if (v <= 0xffffffffn) return concat(Uint8Array.of(0xfe), u32le(Number(v)));
  return concat(Uint8Array.of(0xff), u64le(v));
};

export const num2bin = (value, len) => {
  const v = BigInt(value);
  const out = new Uint8Array(len);
  if (v === 0n) return out;
  const neg = v < 0n;
  let abs = neg ? -v : v;
  for (let i = 0; i < len; i++) {
    out[i] = Number(abs & 0xffn);
    abs >>= 8n;
  }
  assert.equal(abs, 0n, `num2bin overflow for ${v} in ${len}B`);
  if (neg) {
    assert.equal(out[len - 1] & 0x80, 0, `num2bin sign-bit overflow for ${v}`);
    out[len - 1] |= 0x80;
  }
  return out;
};

export const encodeVmNum = (n) => {
  const v = BigInt(n);
  if (v === 0n) return new Uint8Array();
  const neg = v < 0n;
  let abs = neg ? -v : v;
  const bytes = [];
  while (abs > 0n) {
    bytes.push(Number(abs & 0xffn));
    abs >>= 8n;
  }
  if (bytes[bytes.length - 1] & 0x80) bytes.push(neg ? 0x80 : 0x00);
  else if (neg) bytes[bytes.length - 1] |= 0x80;
  return Uint8Array.from(bytes);
};

export const pushBytes = (b) => {
  const n = b.length;
  if (n === 0) return Uint8Array.of(0x00);
  if (n === 1) {
    if (b[0] === 0x81) return Uint8Array.of(0x4f);
    if (b[0] >= 1 && b[0] <= 16) return Uint8Array.of(0x50 + b[0]);
  }
  if (n <= 75) return concat(Uint8Array.of(n), b);
  if (n <= 255) return concat(Uint8Array.of(0x4c, n), b);
  if (n <= 65535) return concat(Uint8Array.of(0x4d, n & 0xff, n >> 8), b);
  throw new Error(`pushBytes > 65535: ${n}`);
};

export const pushNum = (n) => pushBytes(encodeVmNum(n));

export const buildFillerCheck = (F) =>
  F > 0
    ? concat(Uint8Array.of(0x00), pushNum(F), unhex('8088'))
    : new Uint8Array();

export const estSingleGroupTxSize = (leaderUnlockLen, n, leaderIdx = 0) => {
  const leaderWire =
    36 + compactSize(leaderUnlockLen).length + leaderUnlockLen + 4;
  let followersWire = 0;
  for (let i = 0; i < n; i++) {
    if (i === leaderIdx) continue;
    const fLen = pushNum(leaderIdx).length + 63;
    followersWire += 36 + compactSize(fLen).length + fLen + 4;
  }
  return 8 + compactSize(n).length + 1 + leaderWire + followersWire + 44;
};
