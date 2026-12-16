import test from 'node:test';
import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
import {
  SEQ_AGG,
  SEQ_AGG_CSV,
  SEQ_FINAL,
  concat,
  hex,
  num2bin,
  p2sh32,
  pushBytes,
  pushNum,
  sha256,
  unhex,
} from '../src/encoding.mjs';
import { computeBchSighashMid } from '../src/sighash-bch.mjs';
import { validateMode2CashTokensPolicy } from '../src/sighash-pqv.mjs';
import {
  MOCK_PQ_CDS_SCRIPT,
  bindOutpoint,
  mockPqSign,
} from '../src/slhdsa.mjs';
import {
  buildCsCdsSpendScript,
  createVaultSuite,
  loadVaultTemplate,
} from '../src/vault.mjs';
import {
  assertInputFails,
  makeInput,
  plainOut,
  sampleTokens,
  tokenOut,
  verifyTransaction,
} from './helpers.mjs';

const v = createVaultSuite(1, { useRealSlh: false });
const destLock = v.lockC;

test('Profile A Classical: 0x61 agg/single, BIP68/CSV agg, 0x41, DER & 0x43', () => {
  const src = [plainOut(v.lockA), plainOut(v.lockA)];
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(10, 0, SEQ_AGG), makeInput(11, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  tx.inputs[0].unlockingBytecode = v.signAClassical({
    tx,
    sourceOutputs: src,
    inputIndex: 0,
    ht: 0x61,
  });
  tx.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyTransaction(tx, src, 'A-classical-0x61-agg');

  const txCsv = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(17, 0, SEQ_AGG_CSV), makeInput(18, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  txCsv.inputs[0].unlockingBytecode = v.signAClassical({
    tx: txCsv,
    sourceOutputs: src,
    inputIndex: 0,
    ht: 0x61,
  });
  txCsv.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyTransaction(txCsv, src, 'A-classical-0x61-csv-agg');

  const tx41 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(15, 0, SEQ_AGG), makeInput(16, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  tx41.inputs[0].unlockingBytecode = v.signAClassical({
    tx: tx41,
    sourceOutputs: src,
    inputIndex: 0,
    ht: 0x41,
    enforcePolicy: false,
  });
  tx41.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyTransaction(tx41, src, 'A-classical-0x41-agg');

  tx41.inputs[0].unlockingBytecode = v.signAClassical({
    tx: tx41,
    sourceOutputs: src,
    inputIndex: 0,
    ht: 0x61,
    useDer: true,
  });
  verifyTransaction(tx41, src, 'A-classical-DER-agg');

  const txS = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(12, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 99000n)],
  };
  const srcS = [plainOut(v.lockA)];
  txS.inputs[0].unlockingBytecode = v.signAClassical({
    tx: txS,
    sourceOutputs: srcS,
    inputIndex: 0,
    ht: 0x43,
  });
  verifyTransaction(txS, srcS, 'A-classical-0x43-single');
});

test('Profiles B & C: non-0 leader, partial sighash, S16 boundaries & P2SH20', () => {
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(1, 0, SEQ_FINAL),
      makeInput(2, 0, SEQ_AGG),
      makeInput(3, 0, SEQ_FINAL),
    ],
    outputs: [plainOut(destLock, 299000n)],
  };
  const src = tx.inputs.map(() => plainOut(v.lockB));
  tx.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemB, 1);
  const resB = v.signBHybridCsCds({
    tx,
    sourceOutputs: src,
    inputIndex: 1,
  });
  assert.equal(
    hex(resB.spendScript).includes(hex(v.secpPub)),
    false,
    'Profile B Hybrid Mode 1 should use fresh ephemeral P_eph instead of persistent secpPub',
  );
  tx.inputs[1].unlockingBytecode = resB.unlockingBytecode;
  tx.inputs[2].unlockingBytecode = v.unlockFollower(v.redeemB, 1);
  verifyTransaction(tx, src, 'B-hybrid-non0-leader');

  const txS = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(4, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 99000n)],
  };
  txS.inputs[0].unlockingBytecode = v.signBHybridCsCds({
    tx: txS,
    sourceOutputs: [plainOut(v.lockB)],
    inputIndex: 0,
    ht: 0x43,
  }).unlockingBytecode;
  verifyTransaction(txS, [plainOut(v.lockB)], 'B-hybrid-SIGHASH_SINGLE');

  const txBE1 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(7, 0, SEQ_AGG), makeInput(8, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  const srcBE1 = [plainOut(v.lockB), plainOut(v.lockB)];
  txBE1.inputs[0].unlockingBytecode = v.signBEscapeCsCds({
    tx: txBE1,
    sourceOutputs: srcBE1,
    inputIndex: 0,
  }).unlockingBytecode;
  txBE1.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyTransaction(txBE1, srcBE1, 'B-escape-cs-cds-agg');

  const maxFt = (1n << 63n) - 1n;
  const hiSats = 2_000_000_000_000_000n;
  const catEdge = sha256(Uint8Array.of(0xcf));
  const txEdge = {
    version: 2,
    locktime: 0xffffffff,
    inputs: [makeInput(26, 0x80000000, SEQ_FINAL)],
    outputs: [
      tokenOut(destLock, hiSats - 1000n, { amount: maxFt, category: catEdge }),
    ],
  };
  const srcEdge = [
    tokenOut(v.lockC, hiSats, { amount: maxFt, category: catEdge }),
  ];
  txEdge.inputs[0].unlockingBytecode = v.signCPurePqSighash({
    tx: txEdge,
    sourceOutputs: srcEdge,
    inputIndex: 0,
  }).unlockingBytecode;
  verifyTransaction(txEdge, srcEdge, 'C-sighash-sign-bit-boundaries');

  // 10x10 mixed-category token flush (distinct category per FT-only vs minting/mutable)
  const tenToks = Array.from(
    { length: 10 },
    (_, i) => sampleTokens[i % sampleTokens.length],
  );
  const srcFlush = tenToks.map((t) => tokenOut(v.lockC, 10000n, t));
  const txFlush = {
    version: 2,
    locktime: 0,
    inputs: tenToks.map((_, i) =>
      makeInput(80 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL),
    ),
    outputs: tenToks.map((t, i) =>
      tokenOut(destLock, i === 0 ? 9000n : 10000n, t),
    ),
  };
  txFlush.inputs[0].unlockingBytecode = v.signCPurePqSighash({
    tx: txFlush,
    sourceOutputs: srcFlush,
    inputIndex: 0,
  }).unlockingBytecode;
  for (let i = 1; i < txFlush.inputs.length; i++) {
    txFlush.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  }
  verifyTransaction(txFlush, srcFlush, 'C-sighash-cashtokens-s16-flush');

  const bndCat = sha256(Uint8Array.of(0xce));
  for (const [plainCnt, tokCnt, label] of [
    [34, 5, '1014B-no-flush'],
    [9, 14, '1015B-1B-rem-flush'],
  ]) {
    const outs = [
      ...Array.from({ length: plainCnt }, () => plainOut(destLock, 1000n)),
      ...Array.from({ length: tokCnt }, () =>
        tokenOut(destLock, 1000n, { amount: 100n, category: bndCat }),
      ),
    ];
    const srcBnd = [
      tokenOut(v.lockC, 1_000_000n, { amount: 10_000n, category: bndCat }),
    ];
    const txBnd = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(90 + tokCnt, 0, SEQ_FINAL)],
      outputs: outs,
    };
    txBnd.inputs[0].unlockingBytecode = v.signCPurePqSighash({
      tx: txBnd,
      sourceOutputs: srcBnd,
      inputIndex: 0,
    }).unlockingBytecode;
    verifyTransaction(txBnd, srcBnd, `C-sighash-s16-${label}`);
  }

  // Zero-script-change P2SH20
  const v20 = createVaultSuite(1, { useRealSlh: false, lockingType: 'p2sh20' });
  assert.equal(v20.lockC.length, 23);
  const src20 = [plainOut(v20.lockC), plainOut(v20.lockC)];
  const tx20 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(95, 0, SEQ_AGG), makeInput(96, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  tx20.inputs[0].unlockingBytecode = v20.signCPurePqCsCds({
    tx: tx20,
    sourceOutputs: src20,
    inputIndex: 0,
  }).unlockingBytecode;
  tx20.inputs[1].unlockingBytecode = v20.unlockFollower(v20.redeemC, 0);
  verifyTransaction(tx20, src20, 'P2SH20-C-cs-cds-agg');
  tx20.inputs[0].unlockingBytecode = v20.signCPurePqSighash({
    tx: tx20,
    sourceOutputs: src20,
    inputIndex: 0,
  }).unlockingBytecode;
  verifyTransaction(tx20, src20, 'P2SH20-C-sighash-agg');
});

test('Token-bearing leader UTXOs in Mode 1 & Profile A Classical (CHIP-2022-02)', () => {
  for (let idx = 0; idx < sampleTokens.length; idx++) {
    const tok = sampleTokens[idx];

    // Profile A Classical: 0x61 agg + 0x41 single (without SIGHASH_UTXOS)
    const srcA = [tokenOut(v.lockA, 50000n, tok), plainOut(v.lockA, 50000n)];
    const txAAgg = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(210 + idx * 4, 0, SEQ_AGG),
        makeInput(211 + idx * 4, 0, SEQ_FINAL),
      ],
      outputs: [tokenOut(destLock, 99000n, tok)],
    };
    txAAgg.inputs[0].unlockingBytecode = v.signAClassical({
      tx: txAAgg,
      sourceOutputs: srcA,
      inputIndex: 0,
      ht: 0x61,
    });
    txAAgg.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
    verifyTransaction(txAAgg, srcA, `A-classical-token-leader-${idx}-0x61`);

    const txA41 = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(212 + idx * 4, 0, SEQ_FINAL)],
      outputs: [tokenOut(destLock, 49000n, tok)],
    };
    const srcA1 = [tokenOut(v.lockA, 50000n, tok)];
    txA41.inputs[0].unlockingBytecode = v.signAClassical({
      tx: txA41,
      sourceOutputs: srcA1,
      inputIndex: 0,
      ht: 0x41,
    });
    verifyTransaction(txA41, srcA1, `A-classical-token-leader-${idx}-0x41`);

    // Profile B Hybrid & Profile C Pure-PQ Mode 1 (cs_cds_sighash)
    for (const [label, lock, redeem, signFn] of [
      ['B-hybrid', v.lockB, v.redeemB, v.signBHybridCsCds],
      ['C-purepq', v.lockC, v.redeemC, v.signCPurePqCsCds],
    ]) {
      const src = [tokenOut(lock, 50000n, tok), plainOut(lock, 50000n)];
      const tx = {
        version: 2,
        locktime: 0,
        inputs: [
          makeInput(230 + idx * 2, 0, SEQ_AGG),
          makeInput(231 + idx * 2, 0, SEQ_FINAL),
        ],
        outputs: [tokenOut(destLock, 99000n, tok)],
      };
      tx.inputs[0].unlockingBytecode = signFn({
        tx,
        sourceOutputs: src,
        inputIndex: 0,
        ht: 0x61,
      }).unlockingBytecode;
      tx.inputs[1].unlockingBytecode = v.unlockFollower(redeem, 0);
      verifyTransaction(tx, src, `${label}-token-leader-${idx}`);
    }
  }
});

test('Mode 2 CashTokens signer refusal rules & wallet aggregation guards', () => {
  const cat = sha256(Uint8Array.of(0xd1));

  // Unsplit FT + empty-commitment immutable NFT output
  assert.equal(
    validateMode2CashTokensPolicy({
      tx: {
        inputs: [makeInput(1)],
        outputs: [
          tokenOut(destLock, 1000n, {
            amount: 10n,
            category: cat,
            nft: { capability: 'none', commitment: new Uint8Array() },
          }),
        ],
      },
      sourceOutputs: [tokenOut(v.lockC, 2000n, { amount: 10n, category: cat })],
    }).ok,
    false,
  );

  // Genesis + FT-only output
  assert.equal(
    validateMode2CashTokensPolicy({
      tx: {
        inputs: [{ ...makeInput(2, 0), outpointTransactionHash: cat }],
        outputs: [tokenOut(destLock, 1000n, { amount: 10n, category: cat })],
      },
      sourceOutputs: [plainOut(v.lockC, 2000n)],
    }).ok,
    false,
  );

  // Minting NFT input + FT-only output
  assert.equal(
    validateMode2CashTokensPolicy({
      tx: {
        inputs: [makeInput(3)],
        outputs: [tokenOut(destLock, 1000n, { amount: 10n, category: cat })],
      },
      sourceOutputs: [
        tokenOut(v.lockC, 2000n, {
          amount: 10n,
          category: cat,
          nft: { capability: 'minting', commitment: new Uint8Array() },
        }),
      ],
    }).ok,
    false,
  );

  // Burned empty-commitment immutable NFT + FT-only output
  assert.equal(
    validateMode2CashTokensPolicy({
      tx: {
        inputs: [makeInput(4), makeInput(5)],
        outputs: [tokenOut(destLock, 1000n, { amount: 10n, category: cat })],
      },
      sourceOutputs: [
        tokenOut(v.lockC, 1000n, { amount: 10n, category: cat }),
        tokenOut(v.lockC, 1000n, {
          amount: 0n,
          category: cat,
          nft: { capability: 'none', commitment: new Uint8Array() },
        }),
      ],
    }).ok,
    false,
  );

  // Burned mutable NFT + FT-only output
  assert.equal(
    validateMode2CashTokensPolicy({
      tx: {
        inputs: [makeInput(6), makeInput(7)],
        outputs: [tokenOut(destLock, 1000n, { amount: 10n, category: cat })],
      },
      sourceOutputs: [
        tokenOut(v.lockC, 1000n, { amount: 10n, category: cat }),
        tokenOut(v.lockC, 1000n, {
          amount: 0n,
          category: cat,
          nft: { capability: 'mutable', commitment: unhex('aa') },
        }),
      ],
    }).ok,
    false,
  );

  // Wallet signer refuses partial / non-UTXOS sighash (0x43, 0x41) with nSeq == 0xA and duplicate 0xA leaders
  assert.throws(() =>
    v.signBHybridCsCds({
      tx: {
        version: 2,
        locktime: 0,
        inputs: [makeInput(8, 0, SEQ_AGG)],
        outputs: [plainOut(destLock, 1000n)],
      },
      sourceOutputs: [plainOut(v.lockB)],
      inputIndex: 0,
      ht: 0x43,
    }),
  );
  assert.throws(() =>
    v.signAClassical({
      tx: {
        version: 2,
        locktime: 0,
        inputs: [makeInput(8, 0, SEQ_AGG)],
        outputs: [plainOut(destLock, 1000n)],
      },
      sourceOutputs: [plainOut(v.lockA)],
      inputIndex: 0,
      ht: 0x41,
    }),
  );
  assert.throws(() =>
    v.signBHybridCsCds({
      tx: {
        version: 2,
        locktime: 0,
        inputs: [makeInput(8, 0, SEQ_AGG)],
        outputs: [plainOut(destLock, 1000n)],
      },
      sourceOutputs: [plainOut(v.lockB)],
      inputIndex: 0,
      ht: 0x41,
    }),
  );
  assert.throws(() =>
    v.signBHybridCsCds({
      tx: {
        version: 2,
        locktime: 0,
        inputs: [makeInput(8, 0, SEQ_AGG), makeInput(9, 0, SEQ_AGG)],
        outputs: [plainOut(destLock, 1000n)],
      },
      sourceOutputs: [plainOut(v.lockB), plainOut(v.lockB)],
      inputIndex: 0,
      ht: 0x61,
    }),
  );

  // num2bin enforces BCH OP_NUM2BIN sign-bit bounds for both positive and negative values
  assert.equal(hex(num2bin((1n << 31n) - 1n, 4)), 'ffffff7f');
  assert.equal(hex(num2bin(-(1n << 31n) + 1n, 4)), 'ffffffff');
  assert.equal(hex(num2bin(-(1n << 31n), 5)), '0000008080');
  assert.equal(hex(num2bin((1n << 63n) - 1n, 8)), 'ffffffffffffff7f');
  assert.throws(() => num2bin(1n << 31n, 4));
  assert.throws(() => num2bin(-(1n << 31n), 4));
  assert.throws(() => num2bin(1n << 63n, 8));
  assert.throws(() => num2bin(-(1n << 63n), 8));
});

test('Layer 1/2/3 negative & malleability matrix', () => {
  const tx1 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(30, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 99000n)],
  };
  const src1 = [plainOut(v.lockB)];
  tx1.inputs[0].unlockingBytecode = concat(
    Uint8Array.of(0x51),
    v.signBHybridCsCds({ tx: tx1, sourceOutputs: src1, inputIndex: 0 })
      .unlockingBytecode,
  );
  assertInputFails(
    tx1,
    src1,
    0,
    'injected stack item must fail CLEANSTACK',
  );

  const tx2 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(31, 0, SEQ_AGG), makeInput(32, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  const src2 = [plainOut(v.lockA), plainOut(v.lockA)];
  tx2.inputs[0].unlockingBytecode = v.signAEscapeSighash({
    tx: tx2,
    sourceOutputs: src2,
    inputIndex: 0,
  }).unlockingBytecode;
  tx2.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  const tx2Mut = {
    ...tx2,
    inputs: [tx2.inputs[0], { ...tx2.inputs[1], sequenceNumber: SEQ_AGG }],
  };
  assertInputFails(
    tx2Mut,
    src2,
    0,
    'sighash_builder must reject mutated sibling nSequence',
  );

  const txRep0 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(100)],
    outputs: [plainOut(destLock, 99000n)],
  };
  const srcRep0 = [plainOut(v.lockC)];
  const looseSpend = unhex('5175');
  const looseSig = mockPqSign(v.pqPk, bindOutpoint(looseSpend, txRep0, 0));
  const looseUnlock = concat(
    pushBytes(looseSig),
    pushBytes(v.pqPk),
    pushBytes(looseSpend),
    pushBytes(v.pqCdsBody),
    pushBytes(v.routerC),
    pushBytes(v.redeemC),
  );
  txRep0.inputs[0].unlockingBytecode = looseUnlock;
  verifyTransaction(txRep0, srcRep0, 'outpoint pinning baseline');
  assertInputFails(
    {
      ...txRep0,
      inputs: [makeInput(101, 0, SEQ_FINAL, looseUnlock)],
    },
    srcRep0,
    0,
    'outpoint pinning must block replay',
  );

  for (const badLeaderSeq of [SEQ_FINAL, 0x00000001, 0xafffffff, 0xfbffffff]) {
    const txF = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, badLeaderSeq), makeInput(103, 0, SEQ_FINAL)],
      outputs: [plainOut(destLock, 199000n)],
    };
    const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
    txF.inputs[0].unlockingBytecode = v.signBHybridCsCds({
      tx: txF,
      sourceOutputs: srcFB,
      inputIndex: 0,
      enforcePolicy: false,
    }).unlockingBytecode;
    txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assertInputFails(
      txF,
      srcFB,
      1,
      `follower must reject leader nSeq 0x${badLeaderSeq.toString(16)}`,
    );
  }

  {
    const txF = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, SEQ_AGG), makeInput(103, 0, SEQ_AGG)],
      outputs: [plainOut(destLock, 199000n)],
    };
    const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
    txF.inputs[0].unlockingBytecode = v.signBHybridCsCds({
      tx: txF,
      sourceOutputs: srcFB,
      inputIndex: 0,
      enforcePolicy: false,
    }).unlockingBytecode;
    txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assertInputFails(txF, srcFB, 1, 'follower with own 0xA must fail');
  }

  {
    const txCross = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, SEQ_AGG), makeInput(103, 0, SEQ_FINAL)],
      outputs: [plainOut(destLock, 199000n)],
    };
    const srcCross = [plainOut(v.lockA), plainOut(v.lockB)];
    txCross.inputs[0].unlockingBytecode = v.signAClassical({
      tx: txCross,
      sourceOutputs: srcCross,
      inputIndex: 0,
      ht: 0x61,
    });
    txCross.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assertInputFails(txCross, srcCross, 1, 'cross-scriptPubKey follower must fail');
  }

  for (const seq of [SEQ_FINAL, SEQ_AGG]) {
    const txSelf = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, seq, v.unlockFollower(v.redeemB, 0))],
      outputs: [plainOut(destLock, 99000n)],
    };
    assertInputFails(
      txSelf,
      [plainOut(v.lockB)],
      0,
      'self-delegating follower must fail',
    );
  }

  const txPair = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(102, 0, SEQ_AGG, v.unlockFollower(v.redeemB, 1)),
      makeInput(103, 0, SEQ_FINAL, v.unlockFollower(v.redeemB, 0)),
    ],
    outputs: [plainOut(destLock, 199000n)],
  };
  assertInputFails(
    txPair,
    [plainOut(v.lockB), plainOut(v.lockB)],
    0,
    'paired follower must fail',
  );

  // Selector, tag, and Schnorr length checks
  const txSel = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(104)],
    outputs: [plainOut(destLock, 99000n)],
  };
  const srcSelA = [plainOut(v.lockA)];
  const srcSelB = [plainOut(v.lockB)];
  const validA = v.signAClassical({
    tx: txSel,
    sourceOutputs: srcSelA,
    inputIndex: 0,
    ht: 0x61,
  });
  const aTailLen =
    1 + pushBytes(v.routerA).length + pushBytes(v.redeemA).length;
  const midB = computeBchSighashMid({
    tx: txSel,
    sourceOutputs: srcSelB,
    inputIndex: 0,
    scriptCode: v.csCdsSighash,
    ht: 0x61,
  });
  const spendB = buildCsCdsSpendScript({
    mid: midB,
    ht: 0x61,
    secpPk: v.secpPub,
    csCdsSighash: v.csCdsSighash,
    F: 0,
  });
  const msgB = bindOutpoint(spendB, txSel, 0);
  const secpCdsB = v.signSchnorr(v.secpPriv, sha256(msgB));
  const compSigB = concat(
    Uint8Array.of(0x40),
    secpCdsB,
    mockPqSign(v.pqPk, msgB),
  );
  const txSigB = v.signSchnorr(v.secpPriv, sha256(midB));

  for (const badSel of [pushNum(2), pushNum(-1), pushBytes(unhex('0100'))]) {
    txSel.inputs[0].unlockingBytecode = concat(
      validA.subarray(0, validA.length - aTailLen),
      badSel,
      pushBytes(v.routerA),
      pushBytes(v.redeemA),
    );
    assertInputFails(txSel, srcSelA, 0, `router_a badSel ${hex(badSel)}`);
    txSel.inputs[0].unlockingBytecode = concat(
      pushBytes(txSigB),
      pushBytes(compSigB),
      pushBytes(v.compoundPk),
      pushBytes(spendB),
      badSel,
      pushBytes(v.escBranchHash),
      pushBytes(v.hybridCds),
      pushBytes(v.routerB),
      pushBytes(v.redeemB),
    );
    assertInputFails(txSel, srcSelB, 0, `router_b badSel ${hex(badSel)}`);
  }

  txSel.inputs[0].unlockingBytecode = concat(
    pushBytes(txSigB),
    pushBytes(compSigB),
    pushBytes(v.compoundPk),
    pushBytes(spendB),
    pushNum(0),
    pushBytes(v.escBranchHash),
    pushBytes(v.hybridCds),
    pushBytes(v.routerB),
    pushBytes(v.redeemB),
  );
  assertInputFails(txSel, srcSelB, 0, 'router_b must reject swapped sel');

  // 0-byte pq_sig & DER in cs_cds_sighash
  txSel.inputs[0].unlockingBytecode = concat(
    pushBytes(txSigB),
    pushBytes(concat(Uint8Array.of(0x40), secpCdsB)),
    pushBytes(v.compoundPk),
    pushBytes(spendB),
    pushNum(1),
    pushBytes(v.escBranchHash),
    pushBytes(v.hybridCds),
    pushBytes(v.routerB),
    pushBytes(v.redeemB),
  );
  assertInputFails(
    txSel,
    srcSelB,
    0,
    'hybrid_cds_prefix must reject 0-byte pq_sig',
  );

  txSel.inputs[0].unlockingBytecode = concat(
    pushBytes(v.signDer(v.secpPriv, sha256(midB))),
    pushBytes(compSigB),
    pushBytes(v.compoundPk),
    pushBytes(spendB),
    pushNum(1),
    pushBytes(v.escBranchHash),
    pushBytes(v.hybridCds),
    pushBytes(v.routerB),
    pushBytes(v.redeemB),
  );
  assertInputFails(
    txSel,
    srcSelB,
    0,
    'cs_cds_sighash must reject DER ECDSA signature',
  );

  const derCdsB = v.signDer(v.secpPriv, sha256(msgB));
  const validPqB = mockPqSign(v.pqPk, msgB);
  for (const [badCompSig, label] of [
    [concat(Uint8Array.of(0x41), secpCdsB, validPqB), '0x41 prefix'],
    [
      concat(Uint8Array.of(derCdsB.length), derCdsB, validPqB),
      'DER ECDSA prefix',
    ],
  ]) {
    txSel.inputs[0].unlockingBytecode = concat(
      pushBytes(txSigB),
      pushBytes(badCompSig),
      pushBytes(v.compoundPk),
      pushBytes(spendB),
      pushNum(1),
      pushBytes(v.escBranchHash),
      pushBytes(v.hybridCds),
      pushBytes(v.routerB),
      pushBytes(v.redeemB),
    );
    assertInputFails(
      txSel,
      srcSelB,
      0,
      `hybrid_cds_prefix must reject ${label}`,
    );
  }

  // Mismatched CHIP-2026-06 scheme tag (0x09 != 0x08) rejected by PQ CDS plug-in on both Profile B & Profile C
  const raw = loadVaultTemplate();
  const badTaggedPqPk = concat(Uint8Array.of(0x09), v.pqPk.subarray(1));
  const badTagPk = concat(v.secpPub, badTaggedPqPk);
  const badComp = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_compound_pk: { script: `<0x${hex(badTagPk)}>` },
      param_pq_pk: { script: `<0x${hex(badTaggedPqPk)}>` },
      param_esc_pq_pk: { script: `<0x${hex(v.escPk)}>` },
      plugin_main_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
      plugin_esc_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
      _redeem_b: { script: raw.scripts.prevout_b.script },
      _redeem_c: { script: raw.scripts.prevout_c.script },
    },
  });
  const badRedeemB = badComp.generateBytecode({
    scriptId: '_redeem_b',
    data: {},
  }).bytecode;
  const badRouterB = badComp.generateBytecode({
    scriptId: 'router_b',
    data: {},
  }).bytecode;
  const srcTag = [plainOut(p2sh32(badRedeemB))];
  const midTag = computeBchSighashMid({
    tx: txSel,
    sourceOutputs: srcTag,
    inputIndex: 0,
    scriptCode: v.csCdsSighash,
    ht: 0x61,
  });
  const spendTag = buildCsCdsSpendScript({
    mid: midTag,
    ht: 0x61,
    secpPk: v.secpPub,
    csCdsSighash: v.csCdsSighash,
    F: 0,
  });
  const msgTag = bindOutpoint(spendTag, txSel, 0);
  txSel.inputs[0].unlockingBytecode = concat(
    pushBytes(v.signSchnorr(v.secpPriv, sha256(midTag))),
    pushBytes(
      concat(
        Uint8Array.of(0x40),
        v.signSchnorr(v.secpPriv, sha256(msgTag)),
        mockPqSign(badTaggedPqPk, msgTag),
      ),
    ),
    pushBytes(badTagPk),
    pushBytes(spendTag),
    pushNum(1),
    pushBytes(v.escBranchHash),
    pushBytes(v.hybridCds),
    pushBytes(badRouterB),
    pushBytes(badRedeemB),
  );
  assertInputFails(
    txSel,
    srcTag,
    0,
    'hybrid_cds must reject mismatched 0x09 scheme tag',
  );

  const badRedeemC = badComp.generateBytecode({
    scriptId: '_redeem_c',
    data: {},
  }).bytecode;
  const badRouterC = badComp.generateBytecode({
    scriptId: 'router_c',
    data: {},
  }).bytecode;
  const srcTagC = [plainOut(p2sh32(badRedeemC))];
  const looseSpendC = unhex('5175');
  const msgTagC = bindOutpoint(looseSpendC, txSel, 0);
  txSel.inputs[0].unlockingBytecode = concat(
    pushBytes(mockPqSign(badTaggedPqPk, msgTagC)),
    pushBytes(badTaggedPqPk),
    pushBytes(looseSpendC),
    pushBytes(v.pqCdsBody),
    pushBytes(badRouterC),
    pushBytes(badRedeemC),
  );
  assertInputFails(
    txSel,
    srcTagC,
    0,
    'Profile C PQ CDS plug-in must reject mismatched 0x09 scheme tag',
  );
});
