// Measures exact BCH_2026_05 CashVM metrics & module digests for rev7.1 SHRINCS plug-ins
// (0xf1 stateful_cds / hybrid_stateful_cds and 0xf2 stateless_cds).
// Usage: node bench/shrincs.mjs
import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
import {
  SEQ_AGG,
  SEQ_FINAL,
  estSingleGroupTxSize,
  hex,
  sha256,
} from '../src/encoding.mjs';
import {
  FXMSS_SHAPE_BALANCED,
  FXMSS_SHAPE_UNBALANCED,
  createShrincsVaultSuite,
  loadShrincsTemplate,
} from '../src/shrincs.mjs';
import {
  getMetrics,
  makeInput,
  plainOut,
  verifyTransaction,
} from '../test/helpers.mjs';

// 1. Exact module sizes & SHA-256 digests for v7.1-shrincs-manifest.json
const raw = loadShrincsTemplate();
const baseComp = libauth.walletTemplateToCompilerBCH(raw);
const modIds = [
  'stateful_init',
  'stateful_cds_core',
  'stateful_cds',
  'hybrid_stateful_cds',
  'fn_s40_merkle',
  'fn_s40_wots_pk',
  'stateless_init',
  'stateless_cds_core',
  'stateless_cds',
];
console.log('=== rev7.1 SHRINCS Module Registry ===');
console.table(
  modIds.map((id) => {
    const r = baseComp.generateBytecode({ scriptId: id, data: {} });
    assert.equal(r.success, true, `${id}: ${JSON.stringify(r.errors)}`);
    return {
      module: id,
      bytes: r.bytecode.length,
      sha256: '0x' + hex(sha256(r.bytecode)),
    };
  }),
);

// 2. Measure 0xf1 stateful_cds across UXMSS depths (1, 8, 31, 255), BXMSS (d=10), Mode 1 & Mode 2
const u255 = createShrincsVaultSuite(31, {
  sfShape: FXMSS_SHAPE_UNBALANCED,
  sfDepth: 255,
});
const b10 = createShrincsVaultSuite(32, {
  sfShape: FXMSS_SHAPE_BALANCED,
  sfDepth: 10,
});
const dest = u255.lockC;

const sfRows = [];
for (const [label, suite, ctr, hybrid, mode, n, F] of [
  ['B Plain UXMSS D=1 (Mode 1, F=0)', u255, 0, false, 1, 1, 0],
  ['B Plain UXMSS D=8 (Mode 1, F=0)', u255, 7, false, 1, 1, 0],
  ['B Plain UXMSS D=31 (Mode 1, F=0)', u255, 30, false, 1, 1, 0],
  ['B Plain UXMSS D=255 (Mode 1, F=0)', u255, 255, false, 1, 1, 0],
  ['B Hybrid UXMSS D=1 (Mode 1, F=0)', u255, 0, true, 1, 1, 0],
  ['B Hybrid UXMSS D=31 (Mode 1, F=0)', u255, 30, true, 1, 1, 0],
  ['B Hybrid BXMSS D=10 (Mode 1, F=0)', b10, 0, true, 1, 1, 0],
  ['B Plain UXMSS D=1 (Mode 1, N=935, F=0)', u255, 0, false, 1, 935, 0],
  ['B Plain UXMSS D=1 (Mode 2, N=1, F=0)', u255, 0, false, 2, 1, 0],
  ['B Plain UXMSS D=1 (Mode 2, N=50, F=0)', u255, 0, false, 2, 50, 0],
  ['B Plain UXMSS D=1 (Mode 2, N=100, F=600)', u255, 0, false, 2, 100, 600],
  ['B Plain UXMSS D=1 (Mode 2, N=500, F=4900)', u255, 0, false, 2, 500, 4900],
  ['B Plain UXMSS D=1 (Mode 2, N=850, F=8530)', u255, 0, false, 2, 850, 8530],
]) {
  const lock = hybrid ? suite.lockBHybrid : suite.lockBPlain;
  const redeem = hybrid ? suite.redeemBHybrid : suite.redeemBPlain;
  const tx = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) =>
      makeInput(1000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(dest, 1000n)],
  };
  const src = tx.inputs.map(() => plainOut(lock, 1000n));
  const signFn = hybrid ? suite.signBHybridStateful : suite.signBPlainStateful;
  const res = signFn({
    mode,
    F,
    stateCtr: ctr,
    tx,
    sourceOutputs: src,
    inputIndex: 0,
  });
  tx.inputs[0].unlockingBytecode = res.unlockingBytecode;
  for (let i = 1; i < n; i++) {
    tx.inputs[i].unlockingBytecode = suite.unlockFollower(redeem, 0);
  }
  const m = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  if (m.error === undefined) verifyTransaction(tx, src, label);
  sfRows.push({
    case: label,
    ok: m.error === undefined,
    sigB: res.pqSig.length,
    L: m.L,
    txBytes: estSingleGroupTxSize(m.L, n),
    opCost: m.opCost,
    opPct: `${((m.opCost / m.opLimit) * 100).toFixed(1)}%`,
    hashIters: m.hashIters,
    hashPct: `${((m.hashIters / m.hashLimit) * 100).toFixed(1)}%`,
  });
}
console.log('\n=== 0xf1 Stateful (FXMSS + WOTS+C) Measured CashVM Metrics ===');
console.table(sfRows);

// 3. Measure 0xf2 stateless_cds (Profile C Mode 1 & Mode 2 exact L=10,000B)
const probeTx = {
  version: 2,
  locktime: 0,
  inputs: [makeInput(2999, 0, SEQ_FINAL)],
  outputs: [plainOut(dest, 1000n)],
};
const lZeroMode2 = u255.signCStateless({
  mode: 2,
  F: 0,
  tx: probeTx,
  sourceOutputs: [plainOut(u255.lockC, 1000n)],
  inputIndex: 0,
  optRand: null,
}).unlockingBytecode.length;
const fMaxMode2 = 10000 - lZeroMode2 - 9; // +6B filler_check, +3B PUSHDATA2

const slRows = [];
for (const [label, mode, n, F] of [
  ['Profile C 0xf2 (Mode 1, N=1, F=450)', 1, 1, 450],
  ['Profile C 0xf2 (Mode 1, N=880, F=450)', 1, 880, 450],
  [`Profile C 0xf2 (Mode 2, N=1, F=${fMaxMode2})`, 2, 1, fMaxMode2],
  [`Profile C 0xf2 (Mode 2, N=250, F=${fMaxMode2})`, 2, 250, fMaxMode2],
  [`Profile C 0xf2 (Mode 2, N=400, F=${fMaxMode2})`, 2, 400, fMaxMode2],
  [`Profile C 0xf2 (Mode 2, N=450, F=${fMaxMode2})`, 2, 450, fMaxMode2],
  [`Profile C 0xf2 (Mode 2, N=475, F=${fMaxMode2})`, 2, 475, fMaxMode2],
]) {
  const tx = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) =>
      makeInput(3000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(dest, 1000n)],
  };
  const src = tx.inputs.map(() => plainOut(u255.lockC, 1000n));
  const res = u255.signCStateless({
    mode,
    F,
    tx,
    sourceOutputs: src,
    inputIndex: 0,
    optRand: null,
  });
  tx.inputs[0].unlockingBytecode = res.unlockingBytecode;
  for (let i = 1; i < n; i++) {
    tx.inputs[i].unlockingBytecode = u255.unlockFollower(u255.redeemC, 0);
  }
  const m = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  if (m.error === undefined) verifyTransaction(tx, src, label);
  slRows.push({
    case: label,
    ok: m.error === undefined,
    L: m.L,
    txBytes: estSingleGroupTxSize(m.L, n),
    opCost: m.opCost,
    opHeadroom: m.opLimit - m.opCost,
    hashIters: m.hashIters,
    hashHeadroom: m.hashLimit - m.hashIters,
  });
}
console.log('\n=== 0xf2 Stateless (SLH-DSA-128s-2^40) Measured CashVM Metrics ===');
console.table(slRows);
