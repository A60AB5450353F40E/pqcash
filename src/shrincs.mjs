// EXPERIMENTAL rev7.1 APPENDIX — SHRINCS-derived (BIP 363 Draft v0.2.0)
// standalone 0xf1 stateful_cds (FXMSS + WOTS+C) and 0xf2 stateless_cds
// (FIPS 205 Pure SLH-DSA-SHA2-128s-2^40) reference implementation & vault suite.
// RESEARCH / TEST-FIXTURE ONLY — DO NOT use createShrincsVaultSuite() for real funds.
import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import {
  concat,
  hex,
  p2sh20,
  p2sh32,
  pushBytes,
  pushNum,
  sha256,
  u32le,
} from './encoding.mjs';
import { computeBchSighashMid } from './sighash-bch.mjs';
import {
  computeSighashBuilderDigest,
  validateMode2CashTokensPolicy,
} from './sighash-pqv.mjs';
import { bindOutpoint } from './slhdsa.mjs';
import {
  assertAggregationPolicy,
  buildCsCdsSpendScript,
  buildSighashBuilderSpendScript,
} from './vault.mjs';

export const SHRINCS_SF_SCHEME_TAG = 0xf1;
export const SHRINCS_SL_SCHEME_TAG = 0xf2;

export const FXMSS_SHAPE_UNBALANCED = 0;
export const FXMSS_SHAPE_BALANCED = 1;
export const FXMSS_HEIGHT = 255;
export const BXMSS_MAX_DEPTH = 32;
export const FXMSS_INDEX_BITS = 32;
export const WOTS_C_CHAIN_COUNT = 32;
export const WOTS_C_CONSTANT_SUM = 240;

export const SLH40_LAYER_COUNT = 5;
export const SLH40_XMSS_HEIGHT = 9;
export const SLH40_FORS_HEIGHT = 13;
export const SLH40_FORS_COUNT = 10;
export const SLH40_FORS_DIGEST_SIZE = 17;
export const SLH40_FORS_SIG_SIZE = 2240;
export const SLH40_XMSS_SIG_SIZE = 704;
export const SLH40_SIG_SIZE = 5776;
export const SLH40_MEAN_HASH_ITERS = 3105;

const ZERO4 = new Uint8Array(4);
const FF48 = new Uint8Array(48).fill(0xff);

const fastSha256 = (b) => nobleSha256(b);
const hmacSha256_16 = (key, msg) =>
  new Uint8Array(createHmac('sha256', key).update(msg).digest()).subarray(
    0,
    16,
  );

const u16be = (n) => Uint8Array.of((n >>> 8) & 0xff, n & 0xff);
const u64be = (v) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(v), false);
  return b;
};
const fromBytesBE = (b) => {
  let out = 0n;
  for (const x of b) out = (out << 8n) | BigInt(x);
  return out;
};
const toBytesBE = (val, len) => {
  const out = new Uint8Array(len);
  let v = BigInt(val);
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  assert.equal(v, 0n, `toBytesBE overflow for ${val} in ${len}B`);
  return out;
};
const ceildiv = (a, b) => Math.floor((a + b - 1) / b);

const base2b = (x, b, outLen) => {
  const out = new Array(outLen);
  let j = 0;
  let bits = 0;
  let total = 0;
  for (let i = 0; i < outLen; i++) {
    while (bits < b) {
      total = (total << 8) + (j < x.length ? x[j] : 0);
      j += 1;
      bits += 8;
    }
    bits -= b;
    out[i] = total >> bits;
    total &= (1 << bits) - 1;
  }
  return out;
};

const SHA256_IV = new Int32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const SHA256_K = new Int32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const W_SCRATCH = new Int32Array(64);

const sha256Compress = (state, blockView, outState) => {
  for (let i = 0; i < 16; i++) W_SCRATCH[i] = blockView.getInt32(i << 2, false);
  for (let i = 16; i < 64; i++) {
    const w15 = W_SCRATCH[i - 15];
    const w2 = W_SCRATCH[i - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    W_SCRATCH[i] = (W_SCRATCH[i - 16] + s0 + W_SCRATCH[i - 7] + s1) | 0;
  }
  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];
  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const t1 = (h + S1 + ((e & f) ^ (~e & g)) + SHA256_K[i] + W_SCRATCH[i]) | 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t1) | 0;
    d = c; c = b; b = a; a = (t1 + t2) | 0;
  }
  outState[0] = (state[0] + a) | 0;
  outState[1] = (state[1] + b) | 0;
  outState[2] = (state[2] + c) | 0;
  outState[3] = (state[3] + d) | 0;
  if (outState.length > 4) {
    outState[4] = (state[4] + e) | 0;
    outState[5] = (state[5] + f) | 0;
    outState[6] = (state[6] + g) | 0;
    outState[7] = (state[7] + h) | 0;
  }
};

const makeTweakedHasher = (pkSeed) => {
  const pkPad = new Uint8Array(64);
  pkPad.set(pkSeed, 0);
  const mid = new Int32Array(8);
  sha256Compress(SHA256_IV, new DataView(pkPad.buffer), mid);

  // Used only for multi-block T_sl / T_sf / T_k (~2,500 calls per sign)
  const base = nobleSha256.create().update(pkPad);
  const multiOut = new Uint8Array(32);

  // Single 64-byte scratch block for all 1-block F / H / PRF / H_grind calls
  const blk = new Uint8Array(64);
  const blkView = new DataView(blk.buffer);
  const h4 = new Int32Array(4);

  const setAdrs = (h, idx, type, w1 = 0, w2 = 0, w3 = 0) => {
    blk[0] = h;
    if (typeof idx === 'bigint') {
      blkView.setBigUint64(1, idx, false);
    } else {
      blkView.setUint32(1, 0, false);
      blkView.setUint32(5, idx >>> 0, false);
    }
    blk[9] = type;
    blkView.setUint32(10, w1 >>> 0, false);
    blkView.setUint32(14, w2 >>> 0, false);
    blkView.setUint32(18, w3 >>> 0, false);
  };

  const finish16 = () => {
    sha256Compress(mid, blkView, h4);
    const res = new Uint8Array(16);
    const rv = new DataView(res.buffer);
    rv.setInt32(0, h4[0], false);
    rv.setInt32(4, h4[1], false);
    rv.setInt32(8, h4[2], false);
    rv.setInt32(12, h4[3], false);
    return res;
  };

  const hash16 = (h, idx, type, w1, w2, w3, a, b) => {
    setAdrs(h, idx, type, w1, w2, w3);
    blk.set(a, 22);
    if (b) {
      blk.set(b, 38);
      blk[54] = 0x80;
      blk[55] = 0;
      blkView.setUint32(56, 0, false);
      blkView.setUint32(60, 944, false); // (64 + 54) * 8
    } else {
      blk[38] = 0x80;
      blk.fill(0, 39, 60);
      blkView.setUint32(60, 816, false); // (64 + 38) * 8
    }
    return finish16();
  };

  const hashMany16 = (h, idx, type, w1, w2, w3, arr) => {
    setAdrs(h, idx, type, w1, w2, w3);
    const ctx = base.clone();
    ctx.update(blk.subarray(0, 22));
    for (const part of arr) ctx.update(part);
    ctx.digestInto(multiOut);
    return multiOut.slice(0, 16);
  };

  const grind16 = (h, idx, digest32, counter) => {
    blk[0] = h;
    blkView.setUint32(1, 0, false);
    blkView.setUint32(5, idx >>> 0, false);
    blk[9] = 22;
    blk.set(digest32, 10);
    blk.fill(0, 42, 50);
    blk[50] = (counter >>> 8) & 0xff;
    blk[51] = counter & 0xff;
    blk[52] = 0x80;
    blk[53] = 0;
    blk[54] = 0;
    blk[55] = 0;
    blkView.setUint32(56, 0, false);
    blkView.setUint32(60, 928, false); // (64 + 52) * 8
    return finish16();
  };

  return { hash16, hashMany16, grind16 };
};

// ============================================================================
// 1. Standalone Stateful FXMSS + WOTS+C (0xf1)
// ============================================================================
const wotsCChain = (T, node, start, stop, h, idx, chain) => {
  let cur = node;
  for (let j = start; j < stop; j++) {
    cur = T.hash16(h, idx, 16, 0, chain, j, cur);
  }
  return cur;
};

const wotsCPubkeyGen = (T, skSeed, h, idx, shape, depth) => {
  const tips = new Array(WOTS_C_CHAIN_COUNT);
  const w1 = ((shape << 24) | (depth << 16)) >>> 0;
  for (let i = 0; i < WOTS_C_CHAIN_COUNT; i++) {
    const sk = T.hash16(h, idx, 21, w1, i, 0, skSeed);
    tips[i] = wotsCChain(T, sk, 0, 15, h, idx, i);
  }
  return T.hashMany16(h, idx, 17, 0, 0, 0, tips);
};

const wotsCMapDigest = (T, digest32, h, idx, counter) => {
  const hashed = T.grind16(h, idx, digest32, counter);
  let sum = 0;
  for (let i = 0; i < 16; i++) {
    sum += (hashed[i] >>> 4) + (hashed[i] & 0x0f);
  }
  if (sum !== WOTS_C_CONSTANT_SUM) return null;
  return base2b(hashed, 4, WOTS_C_CHAIN_COUNT);
};

const wotsCSign = (T, digest32, skSeed, h, idx, shape, depth) => {
  let counter = -1;
  let indexes = null;
  for (let c = 0; c < 65536; c++) {
    const res = wotsCMapDigest(T, digest32, h, idx, c);
    if (res) {
      counter = c;
      indexes = res;
      break;
    }
  }
  assert.ok(indexes, 'WotsCGrindExhausted');
  const w1 = ((shape << 24) | (depth << 16)) >>> 0;
  const sigs = new Array(WOTS_C_CHAIN_COUNT);
  for (let i = 0; i < WOTS_C_CHAIN_COUNT; i++) {
    const sk = T.hash16(h, idx, 21, w1, i, 0, skSeed);
    sigs[i] = wotsCChain(T, sk, 0, indexes[i], h, idx, i);
  }
  return concat(u16be(counter), ...sigs);
};

const fxmssNode = (T, skSeed, nodeIdx, nodeH, shape, depth) => {
  const nodeDepth = FXMSS_HEIGHT - nodeH;
  if (
    nodeDepth === depth ||
    (shape === FXMSS_SHAPE_UNBALANCED && nodeIdx === 1)
  ) {
    return wotsCPubkeyGen(T, skSeed, nodeH, nodeIdx, shape, depth);
  }
  const lc = fxmssNode(T, skSeed, nodeIdx * 2, nodeH - 1, shape, depth);
  const rc = fxmssNode(T, skSeed, nodeIdx * 2 + 1, nodeH - 1, shape, depth);
  return T.hash16(nodeH, nodeIdx, 18, 0, 0, 0, lc, rc);
};

export const fxmssLeafSelect = (shape, depth, stateCtr) => {
  if (stateCtr === null || stateCtr === undefined) return null;
  if (shape === FXMSS_SHAPE_UNBALANCED) {
    if (stateCtr === depth) return [0, FXMSS_HEIGHT - depth];
    if (stateCtr < depth) return [1, FXMSS_HEIGHT - 1 - stateCtr];
  } else if (shape === FXMSS_SHAPE_BALANCED) {
    if (stateCtr < 2 ** depth) return [stateCtr, FXMSS_HEIGHT - depth];
  }
  return null;
};

export const fxmssKeygen = (
  seed48,
  shape = FXMSS_SHAPE_UNBALANCED,
  depth = 31,
) => {
  assert.equal(seed48.length, 48);
  assert.ok(shape === 0 || shape === 1);
  assert.ok(depth >= 1 && depth <= (shape === 1 ? BXMSS_MAX_DEPTH : 255));
  const skSeed = seed48.subarray(0, 16);
  const skPrf = seed48.subarray(16, 32);
  const pkSeed = seed48.subarray(32, 48);
  const T = makeTweakedHasher(pkSeed);
  const sfRoot = fxmssNode(T, skSeed, 0, FXMSS_HEIGHT, shape, depth);
  const publicKey = concat(pkSeed, sfRoot);
  const taggedPublicKey = concat(
    Uint8Array.of(SHRINCS_SF_SCHEME_TAG),
    publicKey,
  );
  const secretKey = concat(
    skSeed,
    skPrf,
    pkSeed,
    Uint8Array.of(shape, depth),
    sfRoot,
  );
  return { secretKey, publicKey, taggedPublicKey };
};

export const fxmssSign = (secretKey, msg, stateCtr) => {
  assert.equal(secretKey.length, 66);
  const skSeed = secretKey.subarray(0, 16);
  const skPrf = secretKey.subarray(16, 32);
  const pkSeed = secretKey.subarray(32, 48);
  const shape = secretKey[48];
  const depth = secretKey[49];
  const sfRoot = secretKey.subarray(50, 66);

  const pos = fxmssLeafSelect(shape, depth, stateCtr);
  assert.ok(
    pos,
    `stateCtr ${stateCtr} exhausted for shape=${shape}, depth=${depth}`,
  );
  const [leafIndex, leafHeight] = pos;
  const leafDepth = FXMSS_HEIGHT - leafHeight;
  const leaf9 = concat(Uint8Array.of(leafHeight), u64be(leafIndex));
  const boundMsg = concat(Uint8Array.of(0, 0), msg);

  const R = hmacSha256_16(
    concat(skPrf, FF48),
    concat(pkSeed, leaf9, boundMsg),
  );
  const inner = fastSha256(concat(R, pkSeed, sfRoot, leaf9, boundMsg));
  const digest32 = fastSha256(concat(R, pkSeed, inner, leaf9));

  const T = makeTweakedHasher(pkSeed);
  const wotsSig = wotsCSign(
    T,
    digest32,
    skSeed,
    leafHeight,
    leafIndex,
    shape,
    depth,
  );
  const auth = new Array(leafDepth);
  for (let level = 0; level < leafDepth; level++) {
    const sibIdx = (leafIndex >>> level) ^ 1;
    auth[level] = fxmssNode(
      T,
      skSeed,
      sibIdx,
      leafHeight + level,
      shape,
      depth,
    );
  }
  const idxBytes = toBytesBE(
    leafIndex,
    ceildiv(Math.min(leafDepth, FXMSS_INDEX_BITS), 8),
  );
  return concat(Uint8Array.of(leafHeight), R, idxBytes, wotsSig, ...auth);
};

export const fxmssVerify = (pk32Or33, msg, sig) => {
  const pk =
    pk32Or33.length === 33 && pk32Or33[0] === SHRINCS_SF_SCHEME_TAG
      ? pk32Or33.subarray(1)
      : pk32Or33;
  if (pk.length !== 32 || sig.length < 548 || sig.length > 4615) return false;
  const pkSeed = pk.subarray(0, 16);
  const sfRoot = pk.subarray(16, 32);
  const leafHeight = sig[0];
  if (leafHeight >= FXMSS_HEIGHT) return false;
  const leafDepth = FXMSS_HEIGHT - leafHeight;
  const idxSize = ceildiv(Math.min(leafDepth, FXMSS_INDEX_BITS), 8);
  const R = sig.subarray(1, 17);
  const leafIndex = Number(fromBytesBE(sig.subarray(17, 17 + idxSize)));
  if (leafDepth < FXMSS_INDEX_BITS && leafIndex >= 2 ** leafDepth) return false;
  const fxmssSig = sig.subarray(17 + idxSize);
  if (fxmssSig.length !== 514 + 16 * leafDepth) return false;

  const leaf9 = concat(Uint8Array.of(leafHeight), u64be(leafIndex));
  const boundMsg = concat(Uint8Array.of(0, 0), msg);
  const inner = fastSha256(concat(R, pkSeed, sfRoot, leaf9, boundMsg));
  const digest32 = fastSha256(concat(R, pkSeed, inner, leaf9));

  const T = makeTweakedHasher(pkSeed);
  const counter = (fxmssSig[0] << 8) | fxmssSig[1];
  const indexes = wotsCMapDigest(T, digest32, leafHeight, leafIndex, counter);
  if (!indexes) return false;

  const tips = new Array(WOTS_C_CHAIN_COUNT);
  for (let i = 0; i < WOTS_C_CHAIN_COUNT; i++) {
    tips[i] = wotsCChain(
      T,
      fxmssSig.subarray(2 + i * 16, 2 + (i + 1) * 16),
      indexes[i],
      15,
      leafHeight,
      leafIndex,
      i,
    );
  }
  let node = T.hashMany16(leafHeight, leafIndex, 17, 0, 0, 0, tips);
  const auth = fxmssSig.subarray(514);
  for (let level = 0; level < leafDepth; level++) {
    const ancIdx = leafIndex >>> level;
    const sib = auth.subarray(level * 16, (level + 1) * 16);
    node =
      (ancIdx & 1) === 0
        ? T.hash16(leafHeight + level + 1, ancIdx >>> 1, 18, 0, 0, 0, node, sib)
        : T.hash16(leafHeight + level + 1, ancIdx >>> 1, 18, 0, 0, 0, sib, node);
  }
  return hex(node) === hex(sfRoot);
};

// ============================================================================
// 2. Standalone Stateless SLH-DSA-SHA2-128s-2^40 (0xf2, Pure FIPS 205 ctx="")
// ============================================================================
const wotsTwIndexes = (msg16) => {
  const digits = base2b(msg16, 4, 32);
  let sum = 0;
  for (const d of digits) sum += d;
  const csum = 480 - sum;
  digits.push((csum >> 8) & 0xf, (csum >> 4) & 0xf, csum & 0xf);
  return digits;
};

const wotsTwChain = (T, node, start, stop, layer, treeIdx, kp, chain) => {
  let cur = node;
  for (let j = start; j < stop; j++) {
    cur = T.hash16(layer, treeIdx, 0, kp, chain, j, cur);
  }
  return cur;
};

const wotsTwPubkeyGen = (T, skSeed, layer, treeIdx, kp) => {
  const tips = new Array(35);
  for (let i = 0; i < 35; i++) {
    const sk = T.hash16(layer, treeIdx, 5, kp, i, 0, skSeed);
    tips[i] = wotsTwChain(T, sk, 0, 15, layer, treeIdx, kp, i);
  }
  return T.hashMany16(layer, treeIdx, 1, kp, 0, 0, tips);
};

const wotsTwSign = (T, msg16, skSeed, layer, treeIdx, kp) => {
  const digits = wotsTwIndexes(msg16);
  const sig = new Array(35);
  for (let i = 0; i < 35; i++) {
    const sk = T.hash16(layer, treeIdx, 5, kp, i, 0, skSeed);
    sig[i] = wotsTwChain(T, sk, 0, digits[i], layer, treeIdx, kp, i);
  }
  return concat(...sig);
};

const wotsTwPkFromSig = (T, sig, msg16, layer, treeIdx, kp) => {
  const digits = wotsTwIndexes(msg16);
  const tips = new Array(35);
  for (let i = 0; i < 35; i++) {
    tips[i] = wotsTwChain(
      T,
      sig.subarray(i * 16, (i + 1) * 16),
      digits[i],
      15,
      layer,
      treeIdx,
      kp,
      i,
    );
  }
  return T.hashMany16(layer, treeIdx, 1, kp, 0, 0, tips);
};

const xmssNode = (T, skSeed, idx, h, layer, treeIdx) => {
  if (h === 0) return wotsTwPubkeyGen(T, skSeed, layer, treeIdx, idx);
  const lc = xmssNode(T, skSeed, idx << 1, h - 1, layer, treeIdx);
  const rc = xmssNode(T, skSeed, (idx << 1) + 1, h - 1, layer, treeIdx);
  return T.hash16(layer, treeIdx, 2, 0, h, idx, lc, rc);
};

const xmssSign = (T, msg16, skSeed, kp, layer, treeIdx) => {
  const wsig = wotsTwSign(T, msg16, skSeed, layer, treeIdx, kp);
  const auth = new Array(SLH40_XMSS_HEIGHT);
  for (let j = 0; j < SLH40_XMSS_HEIGHT; j++) {
    auth[j] = xmssNode(T, skSeed, (kp >> j) ^ 1, j, layer, treeIdx);
  }
  return concat(wsig, ...auth);
};

const xmssPkFromSig = (T, kp, sig, msg16, layer, treeIdx) => {
  let node = wotsTwPkFromSig(T, sig.subarray(0, 560), msg16, layer, treeIdx, kp);
  const auth = sig.subarray(560);
  for (let k = 0; k < SLH40_XMSS_HEIGHT; k++) {
    const sib = auth.subarray(k * 16, (k + 1) * 16);
    node =
      ((kp >> k) & 1) === 1
        ? T.hash16(layer, treeIdx, 2, 0, k + 1, kp >> (k + 1), sib, node)
        : T.hash16(layer, treeIdx, 2, 0, k + 1, kp >> (k + 1), node, sib);
  }
  return node;
};

const forsSkGen = (T, skSeed, treeIdx, kp, nodeIdx) =>
  T.hash16(0, treeIdx, 6, kp, 0, nodeIdx, skSeed);

const forsNode = (T, skSeed, nodeIdx, h, treeIdx, kp) => {
  if (h === 0) {
    const pre = forsSkGen(T, skSeed, treeIdx, kp, nodeIdx);
    return T.hash16(0, treeIdx, 3, kp, 0, nodeIdx, pre);
  }
  const lc = forsNode(T, skSeed, nodeIdx << 1, h - 1, treeIdx, kp);
  const rc = forsNode(T, skSeed, (nodeIdx << 1) + 1, h - 1, treeIdx, kp);
  return T.hash16(0, treeIdx, 3, kp, h, nodeIdx, lc, rc);
};

const forsSign = (T, md17, skSeed, treeIdx, kp) => {
  const idxs = base2b(md17, SLH40_FORS_HEIGHT, SLH40_FORS_COUNT);
  const parts = new Array(SLH40_FORS_COUNT);
  for (let i = 0; i < SLH40_FORS_COUNT; i++) {
    const tIdx = (i << SLH40_FORS_HEIGHT) + idxs[i];
    const pre = forsSkGen(T, skSeed, treeIdx, kp, tIdx);
    const auth = new Array(SLH40_FORS_HEIGHT);
    for (let j = 0; j < SLH40_FORS_HEIGHT; j++) {
      auth[j] = forsNode(T, skSeed, (tIdx >> j) ^ 1, j, treeIdx, kp);
    }
    parts[i] = concat(pre, ...auth);
  }
  return concat(...parts);
};

const forsPkFromSig = (T, sig, md17, treeIdx, kp) => {
  const idxs = base2b(md17, SLH40_FORS_HEIGHT, SLH40_FORS_COUNT);
  const roots = new Array(SLH40_FORS_COUNT);
  const stride = 16 * (SLH40_FORS_HEIGHT + 1);
  for (let i = 0; i < SLH40_FORS_COUNT; i++) {
    const off = i * stride;
    const tIdx = (i << SLH40_FORS_HEIGHT) + idxs[i];
    let node = T.hash16(
      0,
      treeIdx,
      3,
      kp,
      0,
      tIdx,
      sig.subarray(off, off + 16),
    );
    for (let j = 0; j < SLH40_FORS_HEIGHT; j++) {
      const sib = sig.subarray(off + 16 * (j + 1), off + 16 * (j + 2));
      node =
        ((tIdx >> j) & 1) === 1
          ? T.hash16(0, treeIdx, 3, kp, j + 1, tIdx >> (j + 1), sib, node)
          : T.hash16(0, treeIdx, 3, kp, j + 1, tIdx >> (j + 1), node, sib);
    }
    roots[i] = node;
  }
  return T.hashMany16(0, treeIdx, 4, kp, 0, 0, roots);
};

const slh40Digest = (R, pkSeed, slRoot, ctxMsg) => {
  const inner = fastSha256(concat(R, pkSeed, slRoot, ctxMsg));
  const digest = fastSha256(concat(R, pkSeed, inner, ZERO4));
  const md17 = digest.subarray(0, SLH40_FORS_DIGEST_SIZE);
  const treeIdx = fromBytesBE(digest.subarray(17, 22)) & ((1n << 36n) - 1n);
  const leafIdx = Number(fromBytesBE(digest.subarray(22, 24)) & 0x1ffn);
  return { md17, treeIdx, leafIdx };
};

export const slh40Keygen = (seed48) => {
  assert.equal(seed48.length, 48);
  const skSeed = seed48.subarray(0, 16);
  const skPrf = seed48.subarray(16, 32);
  const pkSeed = seed48.subarray(32, 48);
  const T = makeTweakedHasher(pkSeed);
  const slRoot = xmssNode(
    T,
    skSeed,
    0,
    SLH40_XMSS_HEIGHT,
    SLH40_LAYER_COUNT - 1,
    0n,
  );
  const publicKey = concat(pkSeed, slRoot);
  const taggedPublicKey = concat(
    Uint8Array.of(SHRINCS_SL_SCHEME_TAG),
    publicKey,
  );
  const secretKey = concat(skSeed, skPrf, pkSeed, slRoot);
  return { secretKey, publicKey, taggedPublicKey };
};

export const slh40Sign = (secretKey, msg, optRand = randomBytes(16)) => {
  assert.equal(secretKey.length, 64);
  const skSeed = secretKey.subarray(0, 16);
  const skPrf = secretKey.subarray(16, 32);
  const pkSeed = secretKey.subarray(32, 48);
  const slRoot = secretKey.subarray(48, 64);
  const ctxMsg = concat(Uint8Array.of(0, 0), msg);
  const rand = optRand ?? pkSeed;
  const R = hmacSha256_16(skPrf, concat(rand, ctxMsg));
  const { md17, treeIdx, leafIdx } = slh40Digest(R, pkSeed, slRoot, ctxMsg);
  const T = makeTweakedHasher(pkSeed);

  const sigFors = forsSign(T, md17, skSeed, treeIdx, leafIdx);
  let curMsg = forsPkFromSig(T, sigFors, md17, treeIdx, leafIdx);
  let tIdx = treeIdx;
  let lIdx = leafIdx;
  const htParts = new Array(SLH40_LAYER_COUNT);
  for (let j = 0; j < SLH40_LAYER_COUNT; j++) {
    const lSig = xmssSign(T, curMsg, skSeed, lIdx, j, tIdx);
    curMsg = xmssPkFromSig(T, lIdx, lSig, curMsg, j, tIdx);
    lIdx = Number(tIdx & 0x1ffn);
    tIdx >>= 9n;
    htParts[j] = lSig;
  }
  return concat(R, sigFors, ...htParts);
};

export const slh40Verify = (pk32Or33, msg, sig) => {
  const pk =
    pk32Or33.length === 33 && pk32Or33[0] === SHRINCS_SL_SCHEME_TAG
      ? pk32Or33.subarray(1)
      : pk32Or33;
  if (pk.length !== 32 || sig.length !== SLH40_SIG_SIZE) return false;
  const pkSeed = pk.subarray(0, 16);
  const slRoot = pk.subarray(16, 32);
  const ctxMsg = concat(Uint8Array.of(0, 0), msg);
  const R = sig.subarray(0, 16);
  const sigFors = sig.subarray(16, 16 + SLH40_FORS_SIG_SIZE);
  const sigHt = sig.subarray(16 + SLH40_FORS_SIG_SIZE);
  const { md17, treeIdx, leafIdx } = slh40Digest(R, pkSeed, slRoot, ctxMsg);
  const T = makeTweakedHasher(pkSeed);

  let curMsg = forsPkFromSig(T, sigFors, md17, treeIdx, leafIdx);
  let tIdx = treeIdx;
  let lIdx = leafIdx;
  for (let j = 0; j < SLH40_LAYER_COUNT; j++) {
    const lSig = sigHt.subarray(
      j * SLH40_XMSS_SIG_SIZE,
      (j + 1) * SLH40_XMSS_SIG_SIZE,
    );
    curMsg = xmssPkFromSig(T, lIdx, lSig, curMsg, j, tIdx);
    lIdx = Number(tIdx & 0x1ffn);
    tIdx >>= 9n;
  }
  return hex(curMsg) === hex(slRoot);
};

// ============================================================================
// 3. Vault Suite Covering All 4 rev7.1 Profiles (A, B Hybrid, B Plain, C)
// ============================================================================
const SHRINCS_TEMPLATE_URL = new URL(
  '../templates/pq-vault-v7.1-shrincs.template.json',
  import.meta.url,
);

export const loadShrincsTemplate = () =>
  JSON.parse(readFileSync(SHRINCS_TEMPLATE_URL, 'utf8'));

export const createShrincsVaultSuite = (
  seedByte,
  {
    sfShape = FXMSS_SHAPE_UNBALANCED,
    sfDepth = 31,
    lockingType = 'p2sh32',
    rawTemplate,
  } = {},
) => {
  const raw = rawTemplate ?? loadShrincsTemplate();
  const secpPriv = sha256(Uint8Array.of(0x11, seedByte));
  const secpPub = libauth.secp256k1.derivePublicKeyCompressed(secpPriv);
  if (typeof secpPub === 'string') throw new Error(secpPub);

  const seed48 = (tag) =>
    concat(
      sha256(Uint8Array.of(tag, seedByte, 0x01)),
      sha256(Uint8Array.of(tag, seedByte, 0x02)).subarray(0, 16),
    );
  const sfKey = fxmssKeygen(seed48(0xf1), sfShape, sfDepth);
  const slKey = slh40Keygen(seed48(0xf2));
  const sfPk = sfKey.taggedPublicKey;
  const slPk = slKey.taggedPublicKey;
  const compoundSfPk = concat(secpPub, sfPk);

  // 1. Parameter-free modules (compiled once, zero macros)
  const baseComp = libauth.walletTemplateToCompilerBCH(raw);
  const compileBase = (id) => {
    const r = baseComp.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const csCdsSighash = compileBase('cs_cds_sighash');
  const sighashBuilder = compileBase('sighash_builder');
  const statefulCds = compileBase('stateful_cds');
  const hybridStatefulCds = compileBase('hybrid_stateful_cds');
  const statelessCds = compileBase('stateless_cds');

  // 2. Branch hashes, roots, and Layer 2 routers
  const secpPkHash = sha256(secpPub);
  const hybridSfBranchHash = sha256(
    concat(sha256(hybridStatefulCds), sha256(compoundSfPk)),
  );
  const plainSfBranchHash = sha256(concat(sha256(statefulCds), sha256(sfPk)));
  const slBranchHash = sha256(concat(sha256(statelessCds), sha256(slPk)));
  const bHybridRoot = sha256(concat(hybridSfBranchHash, slBranchHash));
  const bPlainRoot = sha256(concat(plainSfBranchHash, slBranchHash));

  const routerOverrides = {
    param_secp_pk_hash: { script: `<0x${hex(secpPkHash)}>` },
    param_esc_branch_hash: { script: `<0x${hex(slBranchHash)}>` },
    param_b_hybrid_root: { script: `<0x${hex(bHybridRoot)}>` },
    param_b_plain_root: { script: `<0x${hex(bPlainRoot)}>` },
    param_c_branch_hash: { script: `<0x${hex(slBranchHash)}>` },
  };
  const routerComp = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: { ...raw.scripts, ...routerOverrides },
  });
  const compileRouter = (id) => {
    const r = routerComp.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const routerA = compileRouter('router_a');
  const routerBHybrid = compileRouter('router_b_hybrid');
  const routerBPlain = compileRouter('router_b_plain');
  const routerC = compileRouter('router_c');

  // 3. Layer 1 outer redeem scripts & locking scripts
  const shellComp = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_router_a_hash: { script: `<0x${hex(sha256(routerA))}>` },
      param_router_b_hybrid_hash: {
        script: `<0x${hex(sha256(routerBHybrid))}>`,
      },
      param_router_b_plain_hash: {
        script: `<0x${hex(sha256(routerBPlain))}>`,
      },
      param_router_c_hash: { script: `<0x${hex(sha256(routerC))}>` },
      _redeem_a: { script: raw.scripts.prevout_a.script },
      _redeem_b_hybrid: { script: raw.scripts.prevout_b_hybrid.script },
      _redeem_b_plain: { script: raw.scripts.prevout_b_plain.script },
      _redeem_c: { script: raw.scripts.prevout_c.script },
    },
  });
  const compileShell = (id) => {
    const r = shellComp.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const redeemA = compileShell('_redeem_a');
  const redeemBHybrid = compileShell('_redeem_b_hybrid');
  const redeemBPlain = compileShell('_redeem_b_plain');
  const redeemC = compileShell('_redeem_c');
  const lockFn = lockingType === 'p2sh20' ? p2sh20 : p2sh32;
  const lockA = lockFn(redeemA);
  const lockBHybrid = lockFn(redeemBHybrid);
  const lockBPlain = lockFn(redeemBPlain);
  const lockC = lockFn(redeemC);

  const signSchnorr = (priv, h32) => {
    const s = libauth.secp256k1.signMessageHashSchnorr(priv, h32);
    if (typeof s === 'string') throw new Error(s);
    return s;
  };

  const deriveEph = (tag, inputIndex) => {
    const priv = sha256(concat(Uint8Array.of(tag, seedByte), u32le(inputIndex)));
    const pub = libauth.secp256k1.derivePublicKeyCompressed(priv);
    if (typeof pub === 'string') throw new Error(pub);
    return { priv, pub };
  };

  const buildSpend = ({
    mode,
    tx,
    sourceOutputs,
    inputIndex,
    ht = 0x61,
    F = 0,
    extraSpendBytecode = new Uint8Array(),
    ephTag,
    enforcePolicy = true,
  }) => {
    if (mode === 1) {
      if (enforcePolicy) {
        assertAggregationPolicy({ tx, sourceOutputs, inputIndex, ht });
      }
      const eph = deriveEph(ephTag, inputIndex);
      const mid = computeBchSighashMid({
        tx,
        sourceOutputs,
        inputIndex,
        scriptCode: csCdsSighash,
        ht,
      });
      const secpTxSig = signSchnorr(eph.priv, sha256(mid));
      const spendScript = buildCsCdsSpendScript({
        mid,
        ht,
        secpPk: eph.pub,
        csCdsSighash,
        F,
        extraBytecode: extraSpendBytecode,
      });
      return {
        spendScript,
        prefixArgs: [
          pushBytes(secpTxSig),
          ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        ],
      };
    }
    if (enforcePolicy) {
      assertAggregationPolicy({ tx, sourceOutputs, inputIndex });
      const pol = validateMode2CashTokensPolicy({ tx, sourceOutputs });
      assert.equal(pol.ok, true, pol.reason);
    }
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({
      digest,
      sighashBuilder,
      F,
      extraBytecode: extraSpendBytecode,
    });
    return {
      spendScript,
      prefixArgs: F > 0 ? [pushBytes(new Uint8Array(F))] : [],
    };
  };

  const unlockFollower = (redeem, leaderIdx) =>
    concat(pushNum(leaderIdx), pushBytes(redeem));

  // Profile A: secp OR stateless
  const signAClassical = ({
    tx,
    sourceOutputs,
    inputIndex,
    ht = 0x61,
    enforcePolicy = true,
  }) => {
    if (enforcePolicy) {
      assertAggregationPolicy({ tx, sourceOutputs, inputIndex, ht });
    }
    const mid = computeBchSighashMid({
      tx,
      sourceOutputs,
      inputIndex,
      scriptCode: routerA,
      ht,
    });
    const sig = signSchnorr(secpPriv, sha256(mid));
    return concat(
      pushBytes(concat(sig, Uint8Array.of(ht))),
      pushBytes(secpPub),
      pushNum(1),
      pushBytes(routerA),
      pushBytes(redeemA),
    );
  };

  const signAEscapeStateless = ({ mode = 1, F = 450, optRand, ...rest }) => {
    const { spendScript, prefixArgs } = buildSpend({
      mode,
      F,
      ephTag: 0xa1,
      ...rest,
    });
    const msg = bindOutpoint(spendScript, rest.tx, rest.inputIndex);
    const sig = slh40Sign(slKey.secretKey, msg, optRand);
    return {
      spendScript,
      signedMsg: msg,
      pqSig: sig,
      unlockingBytecode: concat(
        ...prefixArgs,
        pushBytes(sig),
        pushBytes(slPk),
        pushBytes(spendScript),
        pushBytes(statelessCds),
        pushNum(0),
        pushBytes(routerA),
        pushBytes(redeemA),
      ),
    };
  };

  // Profile B Hybrid: (secp AND stateful) OR stateless
  const signBHybridStateful = ({ mode = 1, F = 0, stateCtr = 0, ...rest }) => {
    const { spendScript, prefixArgs } = buildSpend({
      mode,
      F,
      ephTag: 0xb1,
      ...rest,
    });
    const msg = bindOutpoint(spendScript, rest.tx, rest.inputIndex);
    const secpCdsSig = signSchnorr(secpPriv, sha256(msg));
    const sfSig = fxmssSign(sfKey.secretKey, msg, stateCtr);
    const compoundSig = concat(Uint8Array.of(0x40), secpCdsSig, sfSig);
    return {
      spendScript,
      signedMsg: msg,
      pqSig: sfSig,
      unlockingBytecode: concat(
        ...prefixArgs,
        pushBytes(compoundSig),
        pushBytes(compoundSfPk),
        pushBytes(spendScript),
        pushNum(1),
        pushBytes(slBranchHash),
        pushBytes(hybridStatefulCds),
        pushBytes(routerBHybrid),
        pushBytes(redeemBHybrid),
      ),
    };
  };

  const signBHybridEscapeStateless = ({
    mode = 1,
    F = 450,
    optRand,
    ...rest
  }) => {
    const { spendScript, prefixArgs } = buildSpend({
      mode,
      F,
      ephTag: 0xb2,
      ...rest,
    });
    const msg = bindOutpoint(spendScript, rest.tx, rest.inputIndex);
    const slSig = slh40Sign(slKey.secretKey, msg, optRand);
    return {
      spendScript,
      signedMsg: msg,
      pqSig: slSig,
      unlockingBytecode: concat(
        ...prefixArgs,
        pushBytes(slSig),
        pushBytes(slPk),
        pushBytes(spendScript),
        pushNum(0),
        pushBytes(hybridSfBranchHash),
        pushBytes(statelessCds),
        pushBytes(routerBHybrid),
        pushBytes(redeemBHybrid),
      ),
    };
  };

  // Profile B Plain: stateful OR stateless
  const signBPlainStateful = ({ mode = 1, F = 0, stateCtr = 0, ...rest }) => {
    const { spendScript, prefixArgs } = buildSpend({
      mode,
      F,
      ephTag: 0xb3,
      ...rest,
    });
    const msg = bindOutpoint(spendScript, rest.tx, rest.inputIndex);
    const sfSig = fxmssSign(sfKey.secretKey, msg, stateCtr);
    return {
      spendScript,
      signedMsg: msg,
      pqSig: sfSig,
      unlockingBytecode: concat(
        ...prefixArgs,
        pushBytes(sfSig),
        pushBytes(sfPk),
        pushBytes(spendScript),
        pushNum(1),
        pushBytes(slBranchHash),
        pushBytes(statefulCds),
        pushBytes(routerBPlain),
        pushBytes(redeemBPlain),
      ),
    };
  };

  const signBPlainEscapeStateless = ({
    mode = 1,
    F = 450,
    optRand,
    ...rest
  }) => {
    const { spendScript, prefixArgs } = buildSpend({
      mode,
      F,
      ephTag: 0xb4,
      ...rest,
    });
    const msg = bindOutpoint(spendScript, rest.tx, rest.inputIndex);
    const slSig = slh40Sign(slKey.secretKey, msg, optRand);
    return {
      spendScript,
      signedMsg: msg,
      pqSig: slSig,
      unlockingBytecode: concat(
        ...prefixArgs,
        pushBytes(slSig),
        pushBytes(slPk),
        pushBytes(spendScript),
        pushNum(0),
        pushBytes(plainSfBranchHash),
        pushBytes(statelessCds),
        pushBytes(routerBPlain),
        pushBytes(redeemBPlain),
      ),
    };
  };

  // Profile C: stateless only
  const signCStateless = ({ mode = 1, F = 450, optRand, ...rest }) => {
    const { spendScript, prefixArgs } = buildSpend({
      mode,
      F,
      ephTag: 0xc1,
      ...rest,
    });
    const msg = bindOutpoint(spendScript, rest.tx, rest.inputIndex);
    const slSig = slh40Sign(slKey.secretKey, msg, optRand);
    return {
      spendScript,
      signedMsg: msg,
      pqSig: slSig,
      unlockingBytecode: concat(
        ...prefixArgs,
        pushBytes(slSig),
        pushBytes(slPk),
        pushBytes(spendScript),
        pushBytes(statelessCds),
        pushBytes(routerC),
        pushBytes(redeemC),
      ),
    };
  };

  return {
    secpPriv,
    secpPub,
    sfKey,
    slKey,
    sfPk,
    slPk,
    compoundSfPk,
    statefulCds,
    hybridStatefulCds,
    statelessCds,
    routerA,
    routerBHybrid,
    routerBPlain,
    routerC,
    redeemA,
    redeemBHybrid,
    redeemBPlain,
    redeemC,
    lockA,
    lockBHybrid,
    lockBPlain,
    lockC,
    unlockFollower,
    signAClassical,
    signAEscapeStateless,
    signBHybridStateful,
    signBHybridEscapeStateless,
    signBPlainStateful,
    signBPlainEscapeStateless,
    signCStateless,
  };
};
