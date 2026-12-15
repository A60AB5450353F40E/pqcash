import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
import {
  SEQ_AGG,
  SEQ_FINAL,
  concat,
  estSingleGroupTxSize,
  p2sh32,
  pushBytes,
  unhex,
} from '../src/encoding.mjs';
import {
  SLHDSA_128S_MEAN_HASH_ITERS,
  bindOutpoint,
  mockPqSign,
} from '../src/slhdsa.mjs';
import { createVaultSuite, loadVaultTemplate } from '../src/vault.mjs';
import {
  getMetrics,
  makeInput,
  plainOut,
  verifyTransaction,
} from '../test/helpers.mjs';

const raw = loadVaultTemplate();
const rV = createVaultSuite(7, { useRealSlh: true });
const v = createVaultSuite(1, { useRealSlh: false });
const destLock = v.lockC;

const REAL_HYBRID_LEN = rV.hybridCds.length;
const REAL_SLH_LEN = rV.pqCdsBody.length;

const requireCleanMetrics = (program, label) => {
  const m = getMetrics(program);
  assert.equal(m.error, undefined, `${label} eval error: ${m.error}`);
  return m;
};

// 1. Calibrate standalone slhdsa_cds (570B) across real FIPS 205 signatures
const calibrateRealSlh = (sampleCount = 6) => {
  const filler = pushBytes(new Uint8Array(1000));
  const slhRedeem = concat(Uint8Array.of(0x75), rV.pqCdsBody);
  const noopBody = concat(
    unhex('6d75510063'),
    pushBytes(new Uint8Array(rV.pqCdsBody.length - 9)),
    Uint8Array.of(0x68),
  );
  const noopRedeem = concat(Uint8Array.of(0x75), noopBody);

  const evalRedeem = (redeem, sig, msg, pk) => {
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(
          860,
          0,
          SEQ_FINAL,
          concat(
            pushBytes(sig),
            pushBytes(msg),
            pushBytes(pk),
            filler,
            pushBytes(redeem),
          ),
        ),
      ],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    const m = getMetrics({
      inputIndex: 0,
      sourceOutputs: [plainOut(p2sh32(redeem), 1000n)],
      transaction: tx,
    });
    assert.equal(m.error, undefined, `standalone slhdsa_cds error: ${m.error}`);
    return m;
  };

  const samples = [];
  for (let i = 0; i < sampleCount; i++) {
    const suite = createVaultSuite(20 + i, { useRealSlh: true });
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(600 + i)],
      outputs: [plainOut(destLock, 1000n)],
    };
    const signed = suite.signCPurePqSighash({
      tx,
      sourceOutputs: [plainOut(suite.lockC)],
      inputIndex: 0,
    });
    const m = evalRedeem(slhRedeem, signed.pqSig, signed.signedMsg, suite.pqPk);
    const mBase = evalRedeem(
      noopRedeem,
      signed.pqSig,
      signed.signedMsg,
      suite.pqPk,
    );
    const slhOp = m.opCost - (mBase.opCost - 701);
    const slhHash = m.hashIters - mBase.hashIters;
    // WOTS+ checksum invariant: per layer W = 45 + C - D(C) == 0 (mod 15),
    // 2 hash iters/step -> total H = 576 + 30k (congruent to 6 mod 30).
    assert.equal(
      (slhHash - 576) % 30,
      0,
      `Unexpected SLH-DSA hash quantization: ${slhHash}`,
    );
    const normOp = slhOp + (SLHDSA_128S_MEAN_HASH_ITERS - slhHash) * 810;
    samples.push({ sample: i, slhOp, slhHash, normOp });
  }
  const meanNormOp = Math.round(
    samples.reduce((s, x) => s + x.normOp, 0) / samples.length,
  );
  return { samples, meanNormOp };
};

const { samples, meanNormOp: SLH_BASE_OP } = calibrateRealSlh(6);
console.log(
  `Calibrated real slhdsa_cds (570B, n=${samples.length} samples, normalized to ${SLHDSA_128S_MEAN_HASH_ITERS} hash iters): SLH_BASE_OP = ${SLH_BASE_OP}`,
);
console.table(samples);

// 2. Measure exact wrapper vs mock execution deltas
const measureMockExecCost = (msgLen) => {
  const msg = new Uint8Array(msgLen).fill(0x42);
  const sig = mockPqSign(v.pqPk, msg, 7856);
  const unlock = concat(pushBytes(sig), pushBytes(msg), pushBytes(v.pqPk));
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(900, 0, SEQ_FINAL, unlock)],
    outputs: [plainOut(unhex('6a'), 0n)],
  };
  const withBody = requireCleanMetrics(
    {
      inputIndex: 0,
      sourceOutputs: [plainOut(v.pqCdsBody, 1000n)],
      transaction: tx,
    },
    'mockExec withBody',
  );
  const dropOnly = requireCleanMetrics(
    {
      inputIndex: 0,
      sourceOutputs: [plainOut(Uint8Array.of(0x6d), 1000n)],
      transaction: tx,
    },
    'mockExec dropOnly',
  );
  return {
    opCost: withBody.opCost - (dropOnly.opCost - 100),
    hashIters: withBody.hashIters - dropOnly.hashIters,
  };
};

const measureBodySizeDelta = (realLen, mockLen) => {
  const makeNoop = (targetLen) => {
    const ov = targetLen <= 79 ? 4 : targetLen <= 260 ? 5 : 6;
    const b = concat(
      Uint8Array.of(0x00, 0x63),
      pushBytes(new Uint8Array(targetLen - ov)),
      Uint8Array.of(0x68),
    );
    assert.equal(b.length, targetLen);
    return b;
  };
  const probeLock = libauth
    .walletTemplateToCompilerBCH({
      ...raw,
      scripts: {
        probe: {
          script: 'OP_DUP <1> OP_DEFINE OP_SHA256 OP_DROP <1> OP_INVOKE <1>',
        },
      },
    })
    .generateBytecode({ scriptId: 'probe', data: {} }).bytecode;
  const evalLen = (len) => {
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(901, 0, SEQ_FINAL, pushBytes(makeNoop(len)))],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    return requireCleanMetrics(
      {
        inputIndex: 0,
        sourceOutputs: [plainOut(probeLock, 1000n)],
        transaction: tx,
      },
      `bodySizeDelta(${len})`,
    );
  };
  const rM = evalLen(realLen);
  const mM = evalLen(mockLen);
  return {
    opCost: rM.opCost - mM.opCost,
    hashIters: rM.hashIters - mM.hashIters,
  };
};

const hybDelta = measureBodySizeDelta(REAL_HYBRID_LEN, v.hybridCds.length);
const slhDelta = measureBodySizeDelta(REAL_SLH_LEN, v.pqCdsBody.length);
const mockExec69 = measureMockExecCost(69);

const exactFillerForL10k = (mockUnlockLenNoFiller, realBodyLen, mockBodyLen) => {
  const realPushDelta =
    pushBytes(new Uint8Array(realBodyLen)).length -
    pushBytes(new Uint8Array(mockBodyLen)).length;
  return 10000 - (mockUnlockLenNoFiller + realPushDelta + 9);
};

// Table 1: Mode 1 cs_cds_sighash & Profile A Classical
const csRows = [];
for (const n of [1, 10, 50, 100, 500, 840]) {
  const txB = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) =>
      makeInput(1000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(destLock, 1000n)],
  };
  const srcB = txB.inputs.map(() => plainOut(v.lockB, 1000n));
  const resB = v.signBHybridCsCds({
    tx: txB,
    sourceOutputs: srcB,
    inputIndex: 0,
    F: 850,
  });
  txB.inputs[0].unlockingBytecode = resB.unlockingBytecode;
  for (let i = 1; i < n; i++) {
    txB.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  }
  verifyTransaction(txB, srcB, `bench-B-${n}`);
  const mB = requireCleanMetrics(
    { inputIndex: 0, sourceOutputs: srcB, transaction: txB },
    `bench-B-${n} leader`,
  );
  const mF =
    n > 1
      ? requireCleanMetrics(
          { inputIndex: 1, sourceOutputs: srcB, transaction: txB },
          `bench-B-${n} follower`,
        )
      : null;

  const realLenB =
    resB.unlockingBytecode.length +
    (pushBytes(new Uint8Array(REAL_HYBRID_LEN)).length -
      pushBytes(v.hybridCds).length);
  const wrapOpB = mB.opCost - mockExec69.opCost + hybDelta.opCost;
  const wrapHashB = mB.hashIters - mockExec69.hashIters + hybDelta.hashIters;

  const txC = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) =>
      makeInput(2000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(destLock, 1000n)],
  };
  const srcC = txC.inputs.map(() => plainOut(v.lockC, 1000n));
  const resC = v.signCPurePqCsCds({
    tx: txC,
    sourceOutputs: srcC,
    inputIndex: 0,
    F: 850,
  });
  txC.inputs[0].unlockingBytecode = resC.unlockingBytecode;
  for (let i = 1; i < n; i++) {
    txC.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  }
  verifyTransaction(txC, srcC, `bench-C-${n}`);
  const mC = requireCleanMetrics(
    { inputIndex: 0, sourceOutputs: srcC, transaction: txC },
    `bench-C-${n} leader`,
  );
  const realLenC =
    resC.unlockingBytecode.length +
    (pushBytes(new Uint8Array(REAL_SLH_LEN)).length -
      pushBytes(v.pqCdsBody).length);
  const wrapOpC = mC.opCost - mockExec69.opCost + slhDelta.opCost;
  const wrapHashC = mC.hashIters - mockExec69.hashIters + slhDelta.hashIters;

  const txA = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) =>
      makeInput(3000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(destLock, 1000n)],
  };
  const srcA = txA.inputs.map(() => plainOut(v.lockA, 1000n));
  txA.inputs[0].unlockingBytecode = v.signAClassical({
    tx: txA,
    sourceOutputs: srcA,
    inputIndex: 0,
    ht: 0x61,
  });
  for (let i = 1; i < n; i++) {
    txA.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  }
  verifyTransaction(txA, srcA, `bench-A-${n}`);
  const mA = requireCleanMetrics(
    { inputIndex: 0, sourceOutputs: srcA, transaction: txA },
    `bench-A-${n} leader`,
  );

  csRows.push({
    inputs: n,
    A_measOpCost: mA.opCost,
    A_txBytes: estSingleGroupTxSize(txA.inputs[0].unlockingBytecode.length, n),
    B_txBytes: estSingleGroupTxSize(realLenB, n),
    B_projOpHeadroom: (realLenB + 41) * 800 - (wrapOpB + SLH_BASE_OP),
    B_projHashHeadroom:
      Math.floor((realLenB + 41) / 2) -
      (wrapHashB + SLHDSA_128S_MEAN_HASH_ITERS),
    C_txBytes: estSingleGroupTxSize(realLenC, n),
    C_projOpHeadroom: (realLenC + 41) * 800 - (wrapOpC + SLH_BASE_OP),
    C_projHashHeadroom:
      Math.floor((realLenC + 41) / 2) -
      (wrapHashC + SLHDSA_128S_MEAN_HASH_ITERS),
    measFollowerOp: mF?.opCost ?? 0,
    measFollowerHash: mF?.hashIters ?? 0,
  });
}

// Table 2: Mode 2 sighash_builder (measured wrapper + projected SLH-DSA total)
const probeTx = {
  version: 2,
  locktime: 0,
  inputs: [makeInput(4000, 0, SEQ_AGG), makeInput(4001, 0, SEQ_FINAL)],
  outputs: [plainOut(destLock, 1000n)],
};
const fBEsc = exactFillerForL10k(
  v.signBEscapeSighash({
    tx: probeTx,
    sourceOutputs: [plainOut(v.lockB), plainOut(v.lockB)],
    inputIndex: 0,
    F: 0,
  }).unlockingBytecode.length,
  REAL_SLH_LEN,
  v.pqCdsBody.length,
);

const L10K_OP_LIMIT = (10000 + 41) * 800;
const L10K_HASH_LIMIT = Math.floor((10000 + 41) / 2);

const shRows = [];
for (const n of [1, 10, 50, 100, 150, 200, 225, 245, 246, 247]) {
  const tx = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) =>
      makeInput(5000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(destLock, 1000n)],
  };
  const src = tx.inputs.map(() => plainOut(v.lockB, 1000n));
  const res = v.signBEscapeSighash({
    tx,
    sourceOutputs: src,
    inputIndex: 0,
    F: fBEsc,
  });
  const realLen =
    res.unlockingBytecode.length +
    (pushBytes(new Uint8Array(REAL_SLH_LEN)).length -
      pushBytes(v.pqCdsBody).length);
  assert.equal(realLen, 10000, `expected exact L=10000, got ${realLen}`);
  tx.inputs[0].unlockingBytecode = res.unlockingBytecode;
  for (let i = 1; i < n; i++) {
    tx.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  }
  verifyTransaction(tx, src, `bench-B-sh-${n}`);
  const m = requireCleanMetrics(
    { inputIndex: 0, sourceOutputs: src, transaction: tx },
    `bench-B-sh-${n} leader`,
  );
  const measWrapOp = m.opCost - mockExec69.opCost + slhDelta.opCost;
  const measWrapHash = m.hashIters - mockExec69.hashIters + slhDelta.hashIters;
  shRows.push({
    inputs: n,
    txBytes: estSingleGroupTxSize(10000, n),
    measWrapperOpCost: measWrapOp,
    measWrapperHash: measWrapHash,
    projTotalMeanOp: measWrapOp + SLH_BASE_OP,
    projOpHeadroom: L10K_OP_LIMIT - (measWrapOp + SLH_BASE_OP),
    projTotalMeanHash: measWrapHash + SLHDSA_128S_MEAN_HASH_ITERS,
    projHashHeadroom:
      L10K_HASH_LIMIT - (measWrapHash + SLHDSA_128S_MEAN_HASH_ITERS),
  });
}

console.log(
  '\nTable 1 — Mode 1 cs_cds_sighash (F=850) & Profile A Classical (measured A/follower; projected mean B/C):',
);
console.table(csRows);
console.log(
  '\nTable 2 — Mode 2 sighash_builder (L=10,000B exact; measured wrapper + projected mean SLH-DSA):',
);
console.table(shRows);
