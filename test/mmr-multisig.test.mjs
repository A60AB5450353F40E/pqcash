import test from 'node:test';
import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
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
import { createMultisigVault, loadMmrTemplate } from '../src/mmr.mjs';
import { createVaultSuite } from '../src/vault.mjs';
import {
  assertInputFails,
  makeInput,
  plainOut,
  verifyTransaction,
} from './helpers.mjs';

const rawMmr = loadMmrTemplate();
const msWitnessPin = libauth
  .walletTemplateToCompilerBCH(rawMmr)
  .generateBytecode({ scriptId: 'ms_witness_pin', data: {} }).bytecode;

const makeSigner = (seed) => {
  const redeem = concat(pushNum(seed), unhex('7551'));
  return {
    lock: p2sh32(redeem),
    unlock: pushBytes(redeem),
  };
};

const makePinningSigner = (seed, pinCount = 1) => {
  const pins = Array.from({ length: pinCount }, () => msWitnessPin);
  const redeem = concat(
    pushNum(seed),
    unhex('75'),
    ...pins,
    Uint8Array.of(0x51),
  );
  return {
    lock: p2sh32(redeem),
    unlock: (pairs) =>
      concat(
        ...pairs.flatMap(({ leaderUnlock, leaderIdx }) => [
          pushBytes(sha256(leaderUnlock)),
          pushNum(leaderIdx),
        ]),
        pushBytes(redeem),
      ),
  };
};

test('router_ms positive vectors: 1-of-1, 2-of-3 + follower, 3-of-11, 2-of-8 & weighted', () => {
  const s1 = [makeSigner(90)];
  const ms1 = createMultisigVault(
    1,
    s1.map((s) => s.lock),
  );
  const tx1 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(90, 0, SEQ_AGG), makeInput(91, 0, SEQ_FINAL, s1[0].unlock)],
    outputs: [plainOut(s1[0].lock, 199000n)],
  };
  const src1 = [plainOut(ms1.lock), plainOut(s1[0].lock)];
  tx1.inputs[0].unlockingBytecode = ms1.unlockLeader([
    { leafIdx: 0, sibIdx: 1 },
  ]);
  verifyTransaction(tx1, src1, '1-of-1');

  const signers = [1, 2, 3].map(makeSigner);
  const ms = createMultisigVault(
    2,
    signers.map((s) => s.lock),
  );
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(1, 0, SEQ_AGG),
      makeInput(2, 0, SEQ_FINAL),
      makeInput(3, 0, SEQ_FINAL, signers[0].unlock),
      makeInput(4, 0, SEQ_FINAL, signers[2].unlock),
    ],
    outputs: [plainOut(signers[0].lock, 399000n)],
  };
  const src = [
    plainOut(ms.lock),
    plainOut(ms.lock),
    plainOut(signers[0].lock),
    plainOut(signers[2].lock),
  ];
  tx.inputs[0].unlockingBytecode = ms.unlockLeader([
    { leafIdx: 0, sibIdx: 2 },
    { leafIdx: 2, sibIdx: 3 },
  ]);
  tx.inputs[1].unlockingBytecode = ms.unlockFollower(0);
  verifyTransaction(tx, src, '2-of-3 + follower');

  const s11 = Array.from({ length: 11 }, (_, i) => makeSigner(100 + i));
  const ms11 = createMultisigVault(
    3,
    s11.map((s) => s.lock),
  );
  const tx11 = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(10, 0, SEQ_AGG),
      makeInput(11, 0, SEQ_FINAL, s11[3].unlock),
      makeInput(12, 0, SEQ_FINAL, s11[9].unlock),
      makeInput(13, 0, SEQ_FINAL, s11[10].unlock),
    ],
    outputs: [plainOut(s11[0].lock, 399000n)],
  };
  const src11 = [
    plainOut(ms11.lock),
    plainOut(s11[3].lock),
    plainOut(s11[9].lock),
    plainOut(s11[10].lock),
  ];
  tx11.inputs[0].unlockingBytecode = ms11.unlockLeader([
    { leafIdx: 3, sibIdx: 1 },
    { leafIdx: 9, sibIdx: 2 },
    { leafIdx: 10, sibIdx: 3 },
  ]);
  verifyTransaction(tx11, src11, '3-of-11');

  const s8 = Array.from({ length: 8 }, (_, i) => makeSigner(200 + i));
  const ms8 = createMultisigVault(
    2,
    s8.map((s) => s.lock),
  );
  const tx8 = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(20, 0, SEQ_AGG),
      makeInput(21, 0, SEQ_FINAL, s8[0].unlock),
      makeInput(22, 0, SEQ_FINAL, s8[7].unlock),
    ],
    outputs: [plainOut(s8[0].lock, 299000n)],
  };
  const src8 = [plainOut(ms8.lock), plainOut(s8[0].lock), plainOut(s8[7].lock)];
  tx8.inputs[0].unlockingBytecode = ms8.unlockLeader([
    { leafIdx: 0, sibIdx: 1 },
    { leafIdx: 7, sibIdx: 2 },
  ]);
  verifyTransaction(tx8, src8, '2-of-8');

  // Unweighted default rejects duplicate leaves; explicit allowDuplicates enables weighted policy
  const aSigner = makeSigner(300);
  const bSigner = makeSigner(301);
  const weightedLocks = [
    aSigner.lock,
    aSigner.lock,
    bSigner.lock,
    makeSigner(302).lock,
    makeSigner(303).lock,
  ];
  assert.throws(() => createMultisigVault(3, weightedLocks));
  const msW = createMultisigVault(3, weightedLocks, { allowDuplicates: true });
  const txW = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(30, 0, SEQ_AGG),
      makeInput(31, 0, SEQ_FINAL, aSigner.unlock),
      makeInput(32, 0, SEQ_FINAL, bSigner.unlock),
    ],
    outputs: [plainOut(aSigner.lock, 299000n)],
  };
  const srcW = [plainOut(msW.lock), plainOut(aSigner.lock), plainOut(bSigner.lock)];
  txW.inputs[0].unlockingBytecode = msW.unlockLeader([
    { leafIdx: 0, sibIdx: 1 },
    { leafIdx: 1, sibIdx: 1 },
    { leafIdx: 2, sibIdx: 2 },
  ]);
  verifyTransaction(txW, srcW, 'weighted 3-of-5');
});

test('router_ms nSequence guard & ms_witness_pin (3B): deterministic witness binding & 2-vault composability', () => {
  const p0 = makePinningSigner(400, 1);
  const p1 = makePinningSigner(401, 1);
  const p2 = makePinningSigner(402, 1);
  const ms = createMultisigVault(2, [p0.lock, p1.lock, p2.lock]);
  const leaderUnlock = ms.unlockLeader([
    { leafIdx: 0, sibIdx: 2 },
    { leafIdx: 2, sibIdx: 3 },
  ]);
  const makePinTx = (in0Unlock, in1Unlock) => ({
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(50, 0, SEQ_FINAL, in0Unlock),
      makeInput(51, 0, SEQ_AGG, in1Unlock),
      makeInput(
        52,
        0,
        SEQ_FINAL,
        p0.unlock([{ leaderUnlock, leaderIdx: 1 }]),
      ),
      makeInput(
        53,
        0,
        SEQ_FINAL,
        p2.unlock([{ leaderUnlock, leaderIdx: 1 }]),
      ),
    ],
    outputs: [plainOut(p0.lock, 399000n)],
  });
  const src = [
    plainOut(ms.lock),
    plainOut(ms.lock),
    plainOut(p0.lock),
    plainOut(p2.lock),
  ];

  verifyTransaction(
    makePinTx(ms.unlockFollower(1), leaderUnlock),
    src,
    'ms_witness_pin valid',
  );

  // router_ms itself blocks copying leaderUnlock or non-follower witnesses onto a SEQ_FINAL follower slot
  for (const [badFollower, label] of [
    [leaderUnlock, 'duplicate leader on SEQ_FINAL follower slot'],
    [new Uint8Array(0), '0B sibling scriptSig'],
    [new Uint8Array(128).fill(0x51), '128B sibling scriptSig'],
  ]) {
    assertInputFails(
      makePinTx(badFollower, leaderUnlock),
      src,
      0,
      `prevout_ms/router_ms must reject ${label}`,
    );
  }

  // 3B O(1) ms_witness_pin closes leader witness mutations / swaps at leaderIdx
  for (const [bad0, bad1, label] of [
    [leaderUnlock, ms.unlockFollower(0), 'swapped leader/follower'],
    [
      ms.unlockFollower(1),
      ms.unlockLeader([
        { leafIdx: 0, sibIdx: 3 },
        { leafIdx: 2, sibIdx: 2 },
      ]),
      'mutated leader scriptSig',
    ],
  ]) {
    assertInputFails(
      makePinTx(bad0, bad1),
      src,
      2,
      `ms_witness_pin must reject ${label}`,
    );
  }

  const q0 = makePinningSigner(500, 2);
  const q1 = makePinningSigner(501, 2);
  const q2 = makePinningSigner(502, 2);
  const msA = createMultisigVault(2, [q0.lock, q1.lock, q2.lock]);
  const msB = createMultisigVault(2, [q2.lock, q0.lock, q1.lock]);
  const leadA = msA.unlockLeader([
    { leafIdx: 0, sibIdx: 4 },
    { leafIdx: 1, sibIdx: 5 },
  ]);
  const leadB = msB.unlockLeader([
    { leafIdx: 1, sibIdx: 4 },
    { leafIdx: 2, sibIdx: 5 },
  ]);
  const pinPairs = [
    { leaderUnlock: leadA, leaderIdx: 0 },
    { leaderUnlock: leadB, leaderIdx: 2 },
  ];
  const tx2v = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(60, 0, SEQ_AGG, leadA),
      makeInput(61, 0, SEQ_FINAL, msA.unlockFollower(0)),
      makeInput(62, 0, SEQ_AGG, leadB),
      makeInput(63, 0, SEQ_FINAL, msB.unlockFollower(2)),
      makeInput(64, 0, SEQ_FINAL, q0.unlock(pinPairs)),
      makeInput(65, 0, SEQ_FINAL, q1.unlock(pinPairs)),
    ],
    outputs: [plainOut(q0.lock, 599000n)],
  };
  const src2v = [
    plainOut(msA.lock),
    plainOut(msA.lock),
    plainOut(msB.lock),
    plainOut(msB.lock),
    plainOut(q0.lock),
    plainOut(q1.lock),
  ];
  verifyTransaction(tx2v, src2v, 'ms_witness_pin sequential 2-vault');
});

test('Structural integration: router_ms + Profile C (mock PQ, real Schnorr Mode 1 + ms_witness_pin)', () => {
  const cSuites = [11, 12, 13].map((seed) =>
    createVaultSuite(seed, { useRealSlh: false }),
  );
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
    msWitnessPin,
  );

  const txC = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(70, 0, SEQ_AGG, msLeaderUnlock),
      makeInput(71, 0, SEQ_FINAL, msC.unlockFollower(0)),
      makeInput(72, 0, SEQ_FINAL),
      makeInput(73, 0, SEQ_FINAL),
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
    F: 800,
    extraSpendBytecode: pinBytecode,
  }).unlockingBytecode;
  txC.inputs[3].unlockingBytecode = cSuites[2].signCPurePqCsCds({
    tx: txC,
    sourceOutputs: srcC,
    inputIndex: 3,
    F: 800,
    extraSpendBytecode: pinBytecode,
  }).unlockingBytecode;
  verifyTransaction(txC, srcC, 'router_ms + Profile C structural integration');

  // Duplicating leaderUnlock onto SEQ_FINAL follower slot 1 is rejected directly by router_ms
  const txCMal = {
    ...txC,
    inputs: txC.inputs.map((inp, i) =>
      i === 1 ? { ...inp, unlockingBytecode: msLeaderUnlock } : inp,
    ),
  };
  assertInputFails(
    txCMal,
    srcC,
    1,
    'router_ms must reject duplicate multisig leader on SEQ_FINAL follower slot',
  );

  // Mutating leaderUnlock at SEQ_AGG leader slot 0 is rejected by Profile C's 3B ms_witness_pin
  const altLeaderUnlock = msC.unlockLeader([
    { leafIdx: 0, sibIdx: 3 },
    { leafIdx: 2, sibIdx: 2 },
  ]);
  const txCMalLeader = {
    ...txC,
    inputs: txC.inputs.map((inp, i) =>
      i === 0 ? { ...inp, unlockingBytecode: altLeaderUnlock } : inp,
    ),
  };
  assertInputFails(
    txCMalLeader,
    srcC,
    2,
    'Profile C ms_witness_pin must reject mutated multisig leader',
  );
});

test('router_ms negative vectors & follower nSequence rule', () => {
  const signers = [1, 2, 3].map(makeSigner);
  const ms = createMultisigVault(
    2,
    signers.map((s) => s.lock),
  );
  const src = [
    plainOut(ms.lock),
    plainOut(signers[0].lock),
    plainOut(signers[2].lock),
  ];
  const fail = (unlock, label) => {
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(40, 0, SEQ_AGG, unlock),
        makeInput(41, 0, SEQ_FINAL, signers[0].unlock),
        makeInput(42, 0, SEQ_FINAL, signers[2].unlock),
      ],
      outputs: [plainOut(signers[0].lock, 1000n)],
    };
    assertInputFails(tx, src, 0, `expected fail: ${label}`);
  };

  fail(
    ms.unlockLeader([
      { leafIdx: 0, sibIdx: 1 },
      { leafIdx: 0, sibIdx: 1 },
    ]),
    'duplicate leaf_idx',
  );
  fail(
    ms.unlockLeader([
      { leafIdx: 2, sibIdx: 2 },
      { leafIdx: 0, sibIdx: 1 },
    ]),
    'descending leaf_idx',
  );
  fail(
    ms.unlockLeader([
      { leafIdx: -1, sibIdx: 1, proofOverride: new Uint8Array() },
      { leafIdx: 2, sibIdx: 2 },
    ]),
    'negative leaf_idx',
  );
  fail(
    ms.unlockLeader([
      { leafIdx: 0, sibIdx: 1 },
      { leafIdx: 3, sibIdx: 2, proofOverride: new Uint8Array() },
    ]),
    'leaf_idx >= N',
  );
  fail(
    ms.unlockLeader([
      { leafIdx: 0, sibIdx: 2 },
      { leafIdx: 2, sibIdx: 2 },
    ]),
    'wrong sib_idx',
  );
  fail(
    ms.unlockLeader([
      { leafIdx: 0, sibIdx: 1, proofOverride: new Uint8Array() },
      { leafIdx: 2, sibIdx: 2 },
    ]),
    'truncated proof',
  );
  fail(
    ms.unlockLeader([
      {
        leafIdx: 0,
        sibIdx: 1,
        proofOverride: concat(ms.mmr.prove(0), Uint8Array.of(0)),
      },
      { leafIdx: 2, sibIdx: 2 },
    ]),
    'trailing proof byte',
  );
  fail(ms.unlockLeader([{ leafIdx: 0, sibIdx: 1 }]), 'M - 1 triplets');
  fail(
    ms.unlockLeader([
      { leafIdx: 0, sibIdx: 1 },
      { leafIdx: 1, sibIdx: 1 },
      { leafIdx: 2, sibIdx: 2 },
    ]),
    'M + 1 triplets',
  );

  const mutBlob = Uint8Array.from(ms.mmr.mmrBlob);
  mutBlob[mutBlob.length - 1] ^= 0x01;
  fail(
    concat(
      pushNum(2),
      pushBytes(ms.mmr.prove(2)),
      pushNum(2),
      pushNum(1),
      pushBytes(ms.mmr.prove(0)),
      pushNum(0),
      pushBytes(mutBlob),
      pushBytes(ms.router),
      pushBytes(ms.redeem),
    ),
    'mutated mmr_blob',
  );

  // router_ms must directly reject non-0xA leader nSequence (even with valid proofs)
  const validLeader = ms.unlockLeader([
    { leafIdx: 0, sibIdx: 1 },
    { leafIdx: 2, sibIdx: 2 },
  ]);
  for (const badSeq of [SEQ_FINAL, 0x00000001, 0xafffffff, 0xfbffffff]) {
    const txBadSeq = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(40, 0, badSeq, validLeader),
        makeInput(41, 0, SEQ_FINAL, signers[0].unlock),
        makeInput(42, 0, SEQ_FINAL, signers[2].unlock),
      ],
      outputs: [plainOut(signers[0].lock, 1000n)],
    };
    assertInputFails(
      txBadSeq,
      src,
      0,
      `router_ms must reject leader nSequence 0x${badSeq.toString(16)}`,
    );
  }

  const txNoAgg = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(
        43,
        0,
        SEQ_FINAL,
        ms.unlockLeader([
          { leafIdx: 0, sibIdx: 2 },
          { leafIdx: 2, sibIdx: 3 },
        ]),
      ),
      makeInput(44, 0, SEQ_FINAL, ms.unlockFollower(0)),
      makeInput(45, 0, SEQ_FINAL, signers[0].unlock),
      makeInput(46, 0, SEQ_FINAL, signers[2].unlock),
    ],
    outputs: [plainOut(signers[0].lock, 1000n)],
  };
  const srcNoAgg = [
    plainOut(ms.lock),
    plainOut(ms.lock),
    plainOut(signers[0].lock),
    plainOut(signers[2].lock),
  ];
  assertInputFails(
    txNoAgg,
    srcNoAgg,
    0,
    'router_ms must reject non-0xA leader nSequence',
  );
  assertInputFails(
    txNoAgg,
    srcNoAgg,
    1,
    'follower must reject non-0xA leader nSequence',
  );
});
