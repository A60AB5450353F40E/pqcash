import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
import { SEQ_FINAL, sha256, unhex } from '../src/encoding.mjs';

export const vm = await libauth.createVirtualMachineBch2026();

export const getMetrics = (program) => {
  const final = vm.evaluate(program);
  const L =
    program.transaction.inputs[program.inputIndex].unlockingBytecode.length;
  return {
    L,
    error: final.error,
    stack: final.stack,
    opCost: final.metrics?.operationCost ?? final.operationCost,
    opLimit: (L + 41) * 800,
    hashIters: final.metrics?.hashDigestIterations ?? final.hashDigestIterations,
    hashLimit: Math.floor((L + 41) / 2),
    sigChecks: final.metrics?.sigChecks ?? final.signedMessages?.length ?? 0,
  };
};

// Stateless whole-transaction verification (enforces BCH_2026_05 standardness + all inputs once).
export const verifyTransaction = (tx, sourceOutputs, label) => {
  const res = vm.verify({ sourceOutputs, transaction: tx });
  assert.equal(res, true, `${label} failed: ${res}`);
};

// Isolated single-input program evaluation & final-state verification (exact per-input attribution).
export const verifyInputProgram = (tx, sourceOutputs, inputIndex) =>
  vm.stateSuccess(vm.evaluate({ inputIndex, sourceOutputs, transaction: tx }));

export const assertInputFails = (tx, sourceOutputs, inputIndex, label) => {
  const res = verifyInputProgram(tx, sourceOutputs, inputIndex);
  assert.notEqual(res, true, `${label} (input ${inputIndex}) unexpectedly passed`);
  return res;
};

export const makeInput = (
  seed,
  vout = 0,
  seq = SEQ_FINAL,
  unlockingBytecode = new Uint8Array(),
) => ({
  outpointTransactionHash: sha256(
    Uint8Array.of(0xaa, seed & 0xff, (seed >> 8) & 0xff),
  ),
  outpointIndex: vout,
  sequenceNumber: seq,
  unlockingBytecode,
});

export const plainOut = (lockingBytecode, valueSatoshis = 100000n) => ({
  lockingBytecode,
  valueSatoshis,
});

export const tokenOut = (lockingBytecode, valueSatoshis, token) => ({
  lockingBytecode,
  valueSatoshis,
  token,
});

export const sampleTokens = [
  { amount: 500n, category: sha256(Uint8Array.of(0xc1)) },
  {
    amount: 0n,
    category: sha256(Uint8Array.of(0xc2)),
    nft: { capability: 'none', commitment: unhex('deadbeef') },
  },
  {
    amount: 0n,
    category: sha256(Uint8Array.of(0xc3)),
    nft: { capability: 'mutable', commitment: unhex('cafe') },
  },
  {
    amount: 100000n,
    category: sha256(Uint8Array.of(0xc4)),
    nft: { capability: 'minting', commitment: new Uint8Array() },
  },
];
