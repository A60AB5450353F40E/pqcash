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
  FXMSS_SHAPE_BALANCED,
  FXMSS_SHAPE_UNBALANCED,
  createShrincsVaultSuite,
  fxmssSign,
  fxmssVerify,
  slh40Sign,
  slh40Verify,
} from '../src/shrincs.mjs';
import {
  assertInputFails,
  getMetrics,
  makeInput,
  plainOut,
  sampleTokens,
  tokenOut,
  verifyTransaction,
} from './helpers.mjs';

const uSuite = createShrincsVaultSuite(11, {
  sfShape: FXMSS_SHAPE_UNBALANCED,
  sfDepth: 31,
});
const bSuite = createShrincsVaultSuite(12, {
  sfShape: FXMSS_SHAPE_BALANCED,
  sfDepth: 5,
});
const dest = uSuite.lockC;

test('JS self-check: 0xf1 fxmss & 0xf2 slh40 round-trip', () => {
  const msg = sha256(new TextEncoder().encode('shrincs-rev7.1-roundtrip'));
  for (const [suite, ctrs] of [
    [uSuite, [0, 1, 8, 30, 31]],
    [bSuite, [0, 1, 15, 31]],
  ]) {
    for (const ctr of ctrs) {
      const sig = fxmssSign(suite.sfKey.secretKey, msg, ctr);
      assert.equal(fxmssVerify(suite.sfPk, msg, sig), true);
    }
  }
  const slSig = slh40Sign(uSuite.slKey.secretKey, msg, null);
  assert.equal(slh40Verify(uSuite.slPk, msg, slSig), true);
});

test('Profile A (secp OR 0xf2 stateless): Classical & Escape Mode 1 / Mode 2', () => {
  const src = [plainOut(uSuite.lockA), plainOut(uSuite.lockA)];

  const txCls = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(101, 0, SEQ_AGG), makeInput(102, 0, SEQ_FINAL)],
    outputs: [plainOut(dest, 199000n)],
  };
  txCls.inputs[0].unlockingBytecode = uSuite.signAClassical({
    tx: txCls,
    sourceOutputs: src,
    inputIndex: 0,
  });
  txCls.inputs[1].unlockingBytecode = uSuite.unlockFollower(uSuite.redeemA, 0);
  verifyTransaction(txCls, src, 'rev7.1 A-classical');

  for (const mode of [1, 2]) {
    const txEsc = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(103 + mode, 0, SEQ_AGG), makeInput(105 + mode, 0, SEQ_FINAL)],
      outputs: [plainOut(dest, 199000n)],
    };
    txEsc.inputs[0].unlockingBytecode = uSuite.signAEscapeStateless({
      mode,
      tx: txEsc,
      sourceOutputs: src,
      inputIndex: 0,
      F: 500,
    }).unlockingBytecode;
    txEsc.inputs[1].unlockingBytecode = uSuite.unlockFollower(uSuite.redeemA, 0);
    verifyTransaction(txEsc, src, `rev7.1 A-escape-stateless-mode${mode}`);
  }
});

test('Profile B Hybrid ((secp AND 0xf1 stateful) OR 0xf2 stateless): UXMSS, BXMSS, CashTokens & Escape', () => {
  const src = [
    tokenOut(uSuite.lockBHybrid, 100000n, sampleTokens[0]),
    ...sampleTokens.slice(1).map((t) => tokenOut(uSuite.lockBHybrid, 10000n, t)),
  ];
  const outs = [
    tokenOut(dest, 99000n, sampleTokens[0]),
    ...sampleTokens.slice(1).map((t) => tokenOut(dest, 10000n, t)),
  ];

  // Zero-filler stateful hybrid spends at depth 1 (ctr=0), depth 9 (ctr=8), and max leaf (ctr=31)
  for (const ctr of [0, 8, 31]) {
    for (const mode of [1, 2]) {
      const tx = {
        version: 2,
        locktime: 0,
        inputs: src.map((_, i) => makeInput(200 + ctr * 4 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)),
        outputs: outs,
      };
      const signed = uSuite.signBHybridStateful({
        mode,
        F: 0,
        stateCtr: ctr,
        tx,
        sourceOutputs: src,
        inputIndex: 0,
      });
      tx.inputs[0].unlockingBytecode = signed.unlockingBytecode;
      for (let i = 1; i < tx.inputs.length; i++) {
        tx.inputs[i].unlockingBytecode = uSuite.unlockFollower(uSuite.redeemBHybrid, 0);
      }
      verifyTransaction(tx, src, `rev7.1 B-hybrid-UXMSS-ctr${ctr}-mode${mode}`);
    }
  }

  // BXMSS balanced tree hybrid spend
  const srcBal = [plainOut(bSuite.lockBHybrid), plainOut(bSuite.lockBHybrid)];
  const txBal = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(260, 0, SEQ_AGG), makeInput(261, 0, SEQ_FINAL)],
    outputs: [plainOut(dest, 199000n)],
  };
  txBal.inputs[0].unlockingBytecode = bSuite.signBHybridStateful({
    mode: 1,
    F: 0,
    stateCtr: 17,
    tx: txBal,
    sourceOutputs: srcBal,
    inputIndex: 0,
  }).unlockingBytecode;
  txBal.inputs[1].unlockingBytecode = bSuite.unlockFollower(bSuite.redeemBHybrid, 0);
  verifyTransaction(txBal, srcBal, 'rev7.1 B-hybrid-BXMSS-ctr17');

  // Escape to 0xf2 stateless
  const txEsc = {
    version: 2,
    locktime: 0,
    inputs: src.map((_, i) => makeInput(280 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)),
    outputs: outs,
  };
  txEsc.inputs[0].unlockingBytecode = uSuite.signBHybridEscapeStateless({
    mode: 2,
    F: 500,
    tx: txEsc,
    sourceOutputs: src,
    inputIndex: 0,
  }).unlockingBytecode;
  for (let i = 1; i < txEsc.inputs.length; i++) {
    txEsc.inputs[i].unlockingBytecode = uSuite.unlockFollower(uSuite.redeemBHybrid, 0);
  }
  verifyTransaction(txEsc, src, 'rev7.1 B-hybrid-escape-stateless-mode2');
});

test('Profile B Plain (0xf1 stateful OR 0xf2 stateless) & Profile C (0xf2 stateless only)', () => {
  const srcBP = [plainOut(uSuite.lockBPlain), plainOut(uSuite.lockBPlain)];
  const txSf = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(301, 0, SEQ_AGG), makeInput(302, 0, SEQ_FINAL)],
    outputs: [plainOut(dest, 199000n)],
  };
  txSf.inputs[0].unlockingBytecode = uSuite.signBPlainStateful({
    mode: 2,
    F: 0,
    stateCtr: 0,
    tx: txSf,
    sourceOutputs: srcBP,
    inputIndex: 0,
  }).unlockingBytecode;
  txSf.inputs[1].unlockingBytecode = uSuite.unlockFollower(uSuite.redeemBPlain, 0);
  verifyTransaction(txSf, srcBP, 'rev7.1 B-plain-stateful-mode2');

  const txSl = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(303, 0, SEQ_AGG), makeInput(304, 0, SEQ_FINAL)],
    outputs: [plainOut(dest, 199000n)],
  };
  txSl.inputs[0].unlockingBytecode = uSuite.signBPlainEscapeStateless({
    mode: 1,
    F: 500,
    tx: txSl,
    sourceOutputs: srcBP,
    inputIndex: 0,
  }).unlockingBytecode;
  txSl.inputs[1].unlockingBytecode = uSuite.unlockFollower(uSuite.redeemBPlain, 0);
  verifyTransaction(txSl, srcBP, 'rev7.1 B-plain-escape-stateless-mode1');

  const srcC = [plainOut(uSuite.lockC), plainOut(uSuite.lockC)];
  for (const mode of [1, 2]) {
    const txC = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(310 + mode, 0, SEQ_AGG), makeInput(312 + mode, 0, SEQ_FINAL)],
      outputs: [plainOut(dest, 199000n)],
    };
    txC.inputs[0].unlockingBytecode = uSuite.signCStateless({
      mode,
      F: 500,
      tx: txC,
      sourceOutputs: srcC,
      inputIndex: 0,
    }).unlockingBytecode;
    txC.inputs[1].unlockingBytecode = uSuite.unlockFollower(uSuite.redeemC, 0);
    verifyTransaction(txC, srcC, `rev7.1 C-stateless-mode${mode}`);
  }
});

test('MMR Multisig 2-of-3 with Profile B Plain 0xf1 stateful co-signers + ms_witness_pin', () => {
  const s = [uSuite, bSuite, createShrincsVaultSuite(13, { sfDepth: 15 })];
  const ms = createMultisigVault(2, s.map((x) => x.lockBPlain));
  const msLeader = ms.unlockLeader([
    { leafIdx: 0, sibIdx: 2 },
    { leafIdx: 2, sibIdx: 3 },
  ]);
  const pin = concat(pushBytes(sha256(msLeader)), pushNum(0), ms.msWitnessPin);
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(400, 0, SEQ_AGG, msLeader),
      makeInput(401, 0, SEQ_FINAL, ms.unlockFollower(0)),
      makeInput(402, 0, SEQ_FINAL),
      makeInput(403, 0, SEQ_FINAL),
    ],
    outputs: [plainOut(dest, 399000n)],
  };
  const src = [
    plainOut(ms.lock),
    plainOut(ms.lock),
    plainOut(s[0].lockBPlain),
    plainOut(s[2].lockBPlain),
  ];
  tx.inputs[2].unlockingBytecode = s[0].signBPlainStateful({
    mode: 1,
    F: 0,
    stateCtr: 0,
    tx,
    sourceOutputs: src,
    inputIndex: 2,
    extraSpendBytecode: pin,
  }).unlockingBytecode;
  tx.inputs[3].unlockingBytecode = s[2].signBPlainStateful({
    mode: 1,
    F: 0,
    stateCtr: 0,
    tx,
    sourceOutputs: src,
    inputIndex: 3,
    extraSpendBytecode: pin,
  }).unlockingBytecode;
  verifyTransaction(tx, src, 'rev7.1 MMR-2of3-stateful-co-signers');
});

test('Negative & strict NULLFAIL checks on 0xf1 stateful_cds and 0xf2 stateless_cds', () => {
  const msg = sha256(new TextEncoder().encode('neg-check-msg'));
  const sfSig = fxmssSign(uSuite.sfKey.secretKey, msg, 0); // depth=1, leaf_height=254, idx=1
  const slSig = slh40Sign(uSuite.slKey.secretKey, msg, null);

  const runStandalone = (body, sig, pk, fillerLen = 0) => {
    const redeem = concat(
      ...(fillerLen > 0 ? [Uint8Array.of(0x75)] : []),
      body,
    );
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(
          500,
          0,
          SEQ_FINAL,
          concat(
            pushBytes(sig),
            pushBytes(msg),
            pushBytes(pk),
            ...(fillerLen > 0 ? [pushBytes(new Uint8Array(fillerLen))] : []),
            pushBytes(redeem),
          ),
        ),
      ],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    return { tx, src: [plainOut(p2sh32(redeem), 1000n)] };
  };

  // Strict NULLFAIL: empty sig returns false (stack = ['']) cleanly without abort
  // (and must execute BEFORE validating pk length/tag).
  for (const [body, pk] of [
    [uSuite.statefulCds, uSuite.sfPk],
    [uSuite.statefulCds, new Uint8Array(3)],
    [uSuite.hybridStatefulCds, uSuite.compoundSfPk],
    [uSuite.statelessCds, uSuite.slPk],
    [uSuite.statelessCds, new Uint8Array(3)],
  ]) {
    const { tx, src } = runStandalone(body, new Uint8Array(), pk);
    const m = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
    assert.equal(m.error, undefined);
    assert.equal(m.stack.length, 1);
    assert.equal(m.stack[0].length, 0);
  }

  // Corrupted WOTS+C 2-byte grinding counter must abort early at sum == 240 check
  // (before entering the 32-chain loop, i.e., hashIters < 50).
  const origCtr = (sfSig[18] << 8) | sfSig[19];
  let hitBadSum = false;
  for (let delta = 1; delta <= 64; delta++) {
    const c = (origCtr + delta) & 0xffff;
    const badCtr = Uint8Array.from(sfSig);
    badCtr[18] = (c >>> 8) & 0xff;
    badCtr[19] = c & 0xff;
    const { tx, src } = runStandalone(uSuite.statefulCds, badCtr, uSuite.sfPk);
    const m = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
    assert.ok(m.error, `0xf1 mutated counter ${c} unexpectedly passed`);
    if (m.hashIters < 50) {
      hitBadSum = true;
      break;
    }
  }
  assert.equal(hitBadSum, true, 'expected early sum != 240 abort on mutated WOTS+C counter');

  // Wrong prefix tag, invalid indicator (0xff on stateful), leaf_index >= 2**depth, bit flip, bad length
  const badInd = Uint8Array.from(sfSig);
  badInd[0] = 0xff;
  const badIdx = Uint8Array.from(sfSig);
  badIdx[17] = 2; // depth=1 allows only leaf_index in {0, 1}
  const badBitSf = Uint8Array.from(sfSig);
  badBitSf[badBitSf.length - 1] ^= 0x01;
  const badBitSl = Uint8Array.from(slSig);
  badBitSl[badBitSl.length - 1] ^= 0x01;

  for (const [body, sig, pk, filler, label] of [
    [uSuite.statefulCds, sfSig, concat(Uint8Array.of(0xf2), uSuite.sfPk.subarray(1)), 0, '0xf1 wrong tag 0xf2'],
    [uSuite.statefulCds, sfSig, uSuite.sfPk.subarray(1), 0, '0xf1 32B untagged pk'],
    [uSuite.statefulCds, sfSig, concat(uSuite.sfPk, Uint8Array.of(0)), 0, '0xf1 34B pk'],
    [uSuite.statefulCds, badInd, uSuite.sfPk, 0, '0xf1 indicator 0xff'],
    [uSuite.statefulCds, badIdx, uSuite.sfPk, 0, '0xf1 leaf_index >= 2**depth'],
    [uSuite.statefulCds, badBitSf, uSuite.sfPk, 0, '0xf1 bit flip'],
    [uSuite.statefulCds, concat(sfSig, Uint8Array.of(0)), uSuite.sfPk, 0, '0xf1 trailing byte'],
    [uSuite.statelessCds, slSig, concat(Uint8Array.of(0xf1), uSuite.slPk.subarray(1)), 600, '0xf2 wrong tag 0xf1'],
    [uSuite.statelessCds, slSig, uSuite.slPk.subarray(1), 600, '0xf2 32B untagged pk'],
    [uSuite.statelessCds, slSig, concat(uSuite.slPk, Uint8Array.of(0)), 600, '0xf2 34B pk'],
    [uSuite.statelessCds, badBitSl, uSuite.slPk, 600, '0xf2 bit flip'],
    [uSuite.statelessCds, slSig.subarray(0, 5775), uSuite.slPk, 600, '0xf2 truncated sig'],
  ]) {
    const { tx, src } = runStandalone(body, sig, pk, filler);
    assertInputFails(tx, src, 0, label);
  }
});
