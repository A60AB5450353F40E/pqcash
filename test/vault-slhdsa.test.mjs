import test from 'node:test';
import assert from 'node:assert/strict';
import {
  SEQ_AGG,
  SEQ_FINAL,
  concat,
  p2sh32,
  pushBytes,
  pushNum,
  sha256,
  unhex,
} from '../src/encoding.mjs';
import { createMultisigVault } from '../src/mmr.mjs';
import {
  buildCsCdsSpendScript,
  buildSighashBuilderSpendScript,
  createVaultSuite,
} from '../src/vault.mjs';
import {
  assertInputFails,
  getMetrics,
  makeInput,
  plainOut,
  sampleTokens,
  tokenOut,
  verifyTransaction,
} from './helpers.mjs';

const rV = createVaultSuite(7, { useRealSlh: true });
const realDest = rV.lockC;

test('Real FIPS 205 SLH-DSA-128s: Profile A Escape (Mode 1 & Mode 2 L=10,000B)', () => {
  const src = [plainOut(rV.lockA), plainOut(rV.lockA)];

  const tx1 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(701, 0, SEQ_AGG), makeInput(702, 0, SEQ_FINAL)],
    outputs: [plainOut(realDest, 199000n)],
  };
  tx1.inputs[0].unlockingBytecode = rV.signAEscapeCsCds({
    tx: tx1,
    sourceOutputs: src,
    inputIndex: 0,
    F: 1000,
  }).unlockingBytecode;
  tx1.inputs[1].unlockingBytecode = rV.unlockFollower(rV.redeemA, 0);
  verifyTransaction(tx1, src, 'REAL-SLH A-escape-Mode1-agg');

  const tx2 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(703, 0, SEQ_AGG), makeInput(704, 0, SEQ_FINAL)],
    outputs: [plainOut(realDest, 199000n)],
  };
  const s2 = rV.signAEscapeSighash({
    tx: tx2,
    sourceOutputs: src,
    inputIndex: 0,
    F: 1042,
  });
  assert.equal(s2.unlockingBytecode.length, 10000);
  tx2.inputs[0].unlockingBytecode = s2.unlockingBytecode;
  tx2.inputs[1].unlockingBytecode = rV.unlockFollower(rV.redeemA, 0);
  verifyTransaction(tx2, src, 'REAL-SLH A-escape-Mode2-agg');
});

test('Real FIPS 205 SLH-DSA-128s: Profile B Hybrid & Escape with CashTokens', () => {
  const src = [
    tokenOut(rV.lockB, 100000n, sampleTokens[0]),
    ...sampleTokens.slice(1).map((t) => tokenOut(rV.lockB, 10000n, t)),
  ];
  const outs = [
    tokenOut(realDest, 99000n, sampleTokens[0]),
    ...sampleTokens.slice(1).map((t) => tokenOut(realDest, 10000n, t)),
  ];

  const tx1 = {
    version: 2,
    locktime: 0,
    inputs: src.map((_, i) =>
      makeInput(710 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: outs,
  };
  const s1 = rV.signBHybridCsCds({
    tx: tx1,
    sourceOutputs: src,
    inputIndex: 0,
    F: 850,
  });
  assert.equal(s1.unlockingBytecode.length, 9777);
  tx1.inputs[0].unlockingBytecode = s1.unlockingBytecode;
  for (let i = 1; i < tx1.inputs.length; i++) {
    tx1.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemB, 0);
  }
  verifyTransaction(tx1, src, 'REAL-SLH B-hybrid-Mode1-CashTokens');

  const tx2 = {
    version: 2,
    locktime: 0,
    inputs: src.map((_, i) =>
      makeInput(720 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: outs,
  };
  const s2 = rV.signBEscapeSighash({
    tx: tx2,
    sourceOutputs: src,
    inputIndex: 0,
    F: 1046,
  });
  assert.equal(s2.unlockingBytecode.length, 10000);
  tx2.inputs[0].unlockingBytecode = s2.unlockingBytecode;
  for (let i = 1; i < tx2.inputs.length; i++) {
    tx2.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemB, 0);
  }
  verifyTransaction(tx2, src, 'REAL-SLH B-escape-Mode2-CashTokens');

  const tx3 = {
    version: 2,
    locktime: 0,
    inputs: src.map((_, i) =>
      makeInput(725 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: outs,
  };
  const s3 = rV.signBHybridSighash({
    tx: tx3,
    sourceOutputs: src,
    inputIndex: 0,
    F: 919,
  });
  assert.equal(s3.unlockingBytecode.length, 10000);
  tx3.inputs[0].unlockingBytecode = s3.unlockingBytecode;
  for (let i = 1; i < tx3.inputs.length; i++) {
    tx3.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemB, 0);
  }
  verifyTransaction(tx3, src, 'REAL-SLH B-hybrid-Mode2-CashTokens');
});

test('Real FIPS 205 SLH-DSA-128s: Profile C N=840 Mode 1, N=100 Mode 2 & negative checks', () => {
  const n1 = 840;
  const tx1 = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n1 }, (_, i) =>
      makeInput(730 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(realDest, 1000n)],
  };
  const src1 = tx1.inputs.map(() => plainOut(rV.lockC, 1000n));
  tx1.inputs[0].unlockingBytecode = rV.signCPurePqCsCds({
    tx: tx1,
    sourceOutputs: src1,
    inputIndex: 0,
    F: 1000,
  }).unlockingBytecode;
  for (let i = 1; i < n1; i++) {
    tx1.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemC, 0);
  }
  verifyTransaction(tx1, src1, 'REAL-SLH C-Mode1-N840');

  const n2 = 100;
  const tx2 = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n2 }, (_, i) =>
      makeInput(1700 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: [plainOut(realDest, 1000n)],
  };
  const src2 = tx2.inputs.map(() => plainOut(rV.lockC, 1000n));
  const s2 = rV.signCPurePqSighash({
    tx: tx2,
    sourceOutputs: src2,
    inputIndex: 0,
    F: 1087,
  });
  assert.equal(s2.unlockingBytecode.length, 10000);
  tx2.inputs[0].unlockingBytecode = s2.unlockingBytecode;
  for (let i = 1; i < n2; i++) {
    tx2.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemC, 0);
  }
  verifyTransaction(tx2, src2, 'REAL-SLH C-Mode2-N100');

  const sigOff = pushBytes(new Uint8Array(1087)).length + 3;
  for (const bitOff of [0, 100, 5000]) {
    const badUnlock = Uint8Array.from(s2.unlockingBytecode);
    badUnlock[sigOff + bitOff] ^= 0x01;
    const badTx = {
      ...tx2,
      inputs: [
        { ...tx2.inputs[0], unlockingBytecode: badUnlock },
        ...tx2.inputs.slice(1),
      ],
    };
    assertInputFails(
      badTx,
      src2,
      0,
      `corrupted real SLH-DSA sig byte ${bitOff} must fail`,
    );
  }

  const replayTx = {
    ...tx2,
    inputs: [{ ...tx2.inputs[0], outpointIndex: 1 }, ...tx2.inputs.slice(1)],
  };
  assertInputFails(
    replayTx,
    src2,
    0,
    'real SLH-DSA outpoint replay must fail',
  );

  // Strict NULLFAIL, 0x08 tag & exact length enforcement on slhdsa_cds
  const slhRedeem = concat(Uint8Array.of(0x75), rV.pqCdsBody);
  const slhLock = p2sh32(slhRedeem);
  const filler = pushBytes(new Uint8Array(1000));
  for (const [badSig, badPk, label] of [
    [s2.pqSig.subarray(0, 7855), rV.pqPk, '7855B sig'],
    [concat(s2.pqSig, Uint8Array.of(0)), rV.pqPk, '7857B sig'],
    [s2.pqSig, rV.pqPk.subarray(1), '32B untagged pk'],
    [s2.pqSig, concat(rV.pqPk, Uint8Array.of(0)), '34B pk'],
    [s2.pqSig, concat(Uint8Array.of(0x09), rV.pqPk.subarray(1)), '33B wrong tag 0x09 pk'],
  ]) {
    const txLen = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(
          861,
          0,
          SEQ_FINAL,
          concat(
            pushBytes(badSig),
            pushBytes(s2.signedMsg),
            pushBytes(badPk),
            filler,
            pushBytes(slhRedeem),
          ),
        ),
      ],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    assertInputFails(
      txLen,
      [plainOut(slhLock, 1000n)],
      0,
      `slhdsa_cds must reject ${label}`,
    );
  }

  for (const [lock, router, redeem, isB] of [
    [rV.lockB, rV.routerB, rV.redeemB, true],
    [rV.lockC, rV.routerC, rV.redeemC, false],
  ]) {
    const dummySpend = isB
      ? buildCsCdsSpendScript({
          mid: new Uint8Array(32),
          ht: 0x61,
          secpPk: rV.secpPub,
          csCdsSighash: rV.csCdsSighash,
          F: 850,
        })
      : buildSighashBuilderSpendScript({
          digest: new Uint8Array(32),
          sighashBuilder: rV.sighashBuilder,
          F: 1087,
        });
    const unlock = isB
      ? concat(
          pushBytes(new Uint8Array(64)),
          pushBytes(new Uint8Array(850)),
          pushBytes(new Uint8Array()),
          pushBytes(rV.compoundPk),
          pushBytes(dummySpend),
          pushNum(1),
          pushBytes(rV.escBranchHash),
          pushBytes(rV.hybridCds),
          pushBytes(router),
          pushBytes(redeem),
        )
      : concat(
          pushBytes(new Uint8Array(1087)),
          pushBytes(new Uint8Array()),
          pushBytes(rV.pqPk),
          pushBytes(dummySpend),
          pushBytes(rV.pqCdsBody),
          pushBytes(router),
          pushBytes(redeem),
        );
    const txEmpty = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(40, 0, SEQ_FINAL, unlock)],
      outputs: [plainOut(realDest, 99000n)],
    };
    const res = getMetrics({
      inputIndex: 0,
      sourceOutputs: [plainOut(lock)],
      transaction: txEmpty,
    });
    assert.ok(
      res.error && String(res.error).toLowerCase().includes('verify'),
      `expected OP_VERIFY failure on empty sig, got: ${res.error}`,
    );
  }
});

test('Real FIPS 205 SLH-DSA-128s: 2-of-3 MMR Multisig + follower + Profile C co-signers w/ ms_witness_pin', () => {
  const cSuites = [
    rV,
    createVaultSuite(71, { useRealSlh: true }),
    createVaultSuite(72, { useRealSlh: true }),
  ];
  const msC = createMultisigVault(
    2,
    cSuites.map((s) => s.lockC),
  );
  const msLeaderUnlock = msC.unlockLeader([
    { leafIdx: 0, sibIdx: 2 },
    { leafIdx: 2, sibIdx: 3 },
  ]);
  const pinBytecode = concat(
    pushBytes(sha256(msLeaderUnlock)),
    pushNum(0),
    msC.msWitnessPin,
  );

  const txC = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(760, 0, SEQ_AGG, msLeaderUnlock),
      makeInput(761, 0, SEQ_FINAL, msC.unlockFollower(0)),
      makeInput(762, 0, SEQ_FINAL),
      makeInput(763, 0, SEQ_FINAL),
    ],
    outputs: [plainOut(cSuites[0].lockC, 399000n)],
  };
  const srcC = [
    plainOut(msC.lock),
    plainOut(msC.lock),
    plainOut(cSuites[0].lockC),
    plainOut(cSuites[2].lockC),
  ];
  txC.inputs[2].unlockingBytecode = cSuites[0].signCPurePqCsCds({
    tx: txC,
    sourceOutputs: srcC,
    inputIndex: 2,
    F: 960,
    extraSpendBytecode: pinBytecode,
  }).unlockingBytecode;
  txC.inputs[3].unlockingBytecode = cSuites[2].signCPurePqCsCds({
    tx: txC,
    sourceOutputs: srcC,
    inputIndex: 3,
    F: 960,
    extraSpendBytecode: pinBytecode,
  }).unlockingBytecode;
  verifyTransaction(txC, srcC, 'REAL-SLH router_ms + Profile C + ms_witness_pin');

  // Duplicating leaderUnlock onto SEQ_FINAL follower slot 1 is rejected by router_ms
  const txDup = {
    ...txC,
    inputs: txC.inputs.map((inp, i) =>
      i === 1 ? { ...inp, unlockingBytecode: msLeaderUnlock } : inp,
    ),
  };
  assertInputFails(
    txDup,
    srcC,
    1,
    'router_ms must reject duplicate leader on SEQ_FINAL follower slot',
  );

  // Mutating leaderUnlock at slot 0 is rejected by real Profile C co-signer's 3B ms_witness_pin
  const altLeader = msC.unlockLeader([
    { leafIdx: 0, sibIdx: 3 },
    { leafIdx: 2, sibIdx: 2 },
  ]);
  const txMut = {
    ...txC,
    inputs: txC.inputs.map((inp, i) =>
      i === 0 ? { ...inp, unlockingBytecode: altLeader } : inp,
    ),
  };
  assertInputFails(
    txMut,
    srcC,
    2,
    'real Profile C ms_witness_pin must reject mutated multisig leader',
  );
});
