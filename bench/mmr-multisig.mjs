import assert from 'node:assert/strict';
import {
  SEQ_AGG,
  SEQ_FINAL,
  concat,
  p2sh32,
  pushBytes,
  pushNum,
  unhex,
} from '../src/encoding.mjs';
import { createMultisigVault } from '../src/mmr.mjs';
import {
  getMetrics,
  makeInput,
  plainOut,
  verifyTransaction,
} from '../test/helpers.mjs';

const makeSigner = (seed) => {
  const redeem = concat(pushNum(seed), unhex('7551'));
  return { lock: p2sh32(redeem), unlock: pushBytes(redeem) };
};

const rows = [];
for (const [m, n] of [
  [2, 3],
  [3, 5],
  [5, 9],
  [7, 10],
  [10, 15],
  [20, 31],
  [30, 63],
  [30, 1000],
]) {
  const signers = Array.from({ length: n }, (_, i) => makeSigner(1000 + i));
  const ms = createMultisigVault(
    m,
    signers.map((s) => s.lock),
  );
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(2000, 0, SEQ_AGG),
      makeInput(2001, 0, SEQ_FINAL),
      ...signers
        .slice(0, m)
        .map((s, k) => makeInput(2002 + k, 0, SEQ_FINAL, s.unlock)),
    ],
    outputs: [plainOut(signers[0].lock, 1000n)],
  };
  const src = [
    plainOut(ms.lock),
    plainOut(ms.lock),
    ...signers.slice(0, m).map((s) => plainOut(s.lock)),
  ];
  tx.inputs[0].unlockingBytecode = ms.unlockLeader(
    Array.from({ length: m }, (_, k) => ({ leafIdx: k, sibIdx: k + 2 })),
  );
  tx.inputs[1].unlockingBytecode = ms.unlockFollower(0);
  verifyTransaction(tx, src, `bench-${m}-of-${n}`);

  const lm = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  const fm = getMetrics({ inputIndex: 1, sourceOutputs: src, transaction: tx });
  assert.equal(lm.error, undefined, `bench-${m}-of-${n} leader eval error: ${lm.error}`);
  assert.equal(fm.error, undefined, `bench-${m}-of-${n} follower eval error: ${fm.error}`);
  rows.push({
    policy: `${m}-of-${n}`,
    peaks: ms.mmr.mountains.length,
    routerB: ms.router.length,
    leaderL: lm.L,
    measOpCost: lm.opCost,
    opPct: `${((lm.opCost / lm.opLimit) * 100).toFixed(1)}%`,
    measHashIters: lm.hashIters,
    hashPct: `${((lm.hashIters / lm.hashLimit) * 100).toFixed(1)}%`,
    measFollowerOp: fm.opCost,
    measFollowerHash: fm.hashIters,
  });
}

console.log(
  'MMR Multisig v6.0 VM Boundary Benchmark (measured worst-case tallest-mountain proofs, zero filler):',
);
console.table(rows);
