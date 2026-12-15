import test from 'node:test';
import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
import {
  concat,
  p2sh32,
  pushBytes,
  pushNum,
  sha256,
  u32be,
  unhex,
} from '../src/encoding.mjs';
import { loadVaultTemplate } from '../src/templates.mjs';
import { makeInput, plainOut, verifyTransaction } from './helpers.mjs';

const raw = loadVaultTemplate();
const slhInit = libauth
  .walletTemplateToCompilerBCH(raw)
  .generateBytecode({ scriptId: 'slhdsa_init', data: {} }).bytecode;
const invokeMerkle = concat(
  slhInit,
  pushBytes(unhex('534c4810')),
  Uint8Array.of(0x8a),
);
const invokeWots = concat(
  slhInit,
  pushBytes(unhex('534c4811')),
  Uint8Array.of(0x8a),
);

test('fn_merkle (48B) matches reference FORS/XMSS Merkle walker', () => {
  const refMerkle = (adrsPrefix, authPath, leafIdx, leafNode) => {
    let node = leafNode;
    let idx = leafIdx;
    const levels = authPath.length / 16;
    for (let h = 1; h <= levels; h++) {
      const sib = authPath.subarray((h - 1) * 16, h * 16);
      const children = (idx & 1) === 1 ? concat(sib, node) : concat(node, sib);
      idx >>= 1;
      node = sha256(
        concat(adrsPrefix, Uint8Array.of(h), u32be(idx), children),
      ).subarray(0, 16);
    }
    return node;
  };

  for (const { H, idx, zeroSibs } of [
    { H: 12, idx: 0x35a, zeroSibs: true },
    { H: 9, idx: 0, zeroSibs: false },
    { H: 9, idx: 0x1ff, zeroSibs: true },
  ]) {
    const adrs = concat(new Uint8Array(78).fill(0x31), new Uint8Array(3));
    const auth = concat(
      ...Array.from({ length: H }, (_, i) =>
        zeroSibs && (i === 0 || i === H - 1)
          ? new Uint8Array(16)
          : sha256(Uint8Array.of(0x90, H, i)).subarray(0, 16),
      ),
    );
    const leaf = sha256(Uint8Array.of(0x91, H, idx & 0xff)).subarray(0, 16);
    const expected = refMerkle(adrs, auth, idx, leaf);
    const redeem = concat(
      Uint8Array.of(0x75),
      invokeMerkle,
      pushBytes(expected),
      Uint8Array.of(0x87),
    );
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(
          800 + H,
          0,
          undefined,
          concat(
            pushBytes(adrs),
            pushBytes(auth),
            pushNum(idx),
            pushBytes(leaf),
            pushBytes(new Uint8Array(200)),
            pushBytes(redeem),
          ),
        ),
      ],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    verifyTransaction(
      tx,
      [plainOut(p2sh32(redeem), 1000n)],
      `fn_merkle (H=${H}, idx=${idx})`,
    );
  }
});

test('fn_wots_pk (121B) matches reference WOTS+ checksum and chain endpoints', () => {
  const refWotsPk = (layerTreePrefix, kpBe4, wotsSig, msg16) => {
    const wotsPkAdrs = concat(
      layerTreePrefix,
      Uint8Array.of(1),
      kpBe4,
      new Uint8Array(8),
    );
    const wotsHashAdrs = concat(
      layerTreePrefix,
      Uint8Array.of(0),
      kpBe4,
      new Uint8Array(3),
    );
    const digits = [];
    let sum = 0;
    for (let i = 0; i < 16; i++) {
      const hi = (msg16[i] >> 4) & 0x0f;
      const lo = msg16[i] & 0x0f;
      digits.push(hi, lo);
      sum += hi + lo;
    }
    const csum = 480 - sum;
    digits.push((csum >> 8) & 0x0f, (csum >> 4) & 0x0f, csum & 0x0f);
    const endpoints = [];
    for (let c = 0; c < 35; c++) {
      const prefix = concat(wotsHashAdrs, Uint8Array.of(c), new Uint8Array(3));
      let x = wotsSig.subarray(c * 16, (c + 1) * 16);
      for (let step = digits[c]; step < 15; step++) {
        x = sha256(concat(prefix, Uint8Array.of(step), x)).subarray(0, 16);
      }
      endpoints.push(x);
    }
    return sha256(concat(wotsPkAdrs, ...endpoints)).subarray(0, 16);
  };

  const layerTree = new Uint8Array(73).fill(0x27);
  const kpBe4 = unhex('000001ab');
  const wotsSig = concat(
    ...Array.from({ length: 35 }, (_, c) =>
      sha256(Uint8Array.of(0x95, c)).subarray(0, 16),
    ),
  );
  for (const [idx, msg16] of [
    [0, new Uint8Array(16).fill(0x00)],
    [1, new Uint8Array(16).fill(0xff)],
    [2, unhex('0123456789abcdef1032547698badcfe')],
  ]) {
    const expected = refWotsPk(layerTree, kpBe4, wotsSig, msg16);
    const redeem = concat(
      Uint8Array.of(0x75),
      invokeWots,
      pushBytes(expected),
      Uint8Array.of(0x87),
    );
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(
          820 + idx,
          0,
          undefined,
          concat(
            pushBytes(layerTree),
            pushBytes(kpBe4),
            pushBytes(wotsSig),
            pushBytes(msg16),
            pushBytes(new Uint8Array(1600)),
            pushBytes(redeem),
          ),
        ),
      ],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    verifyTransaction(
      tx,
      [plainOut(p2sh32(redeem), 1000n)],
      `fn_wots_pk #${idx}`,
    );
  }
});
