// Light BCH_2026_05 VM verification and (M, N) VM-limit boundary benchmark for the v4.1 MMR multisig profile.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v4-mmr-multisig.template.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

const TEMPLATE_URL = new URL(
  './pq-vault-v4-mmr-multisig.template.json',
  import.meta.url,
);
const SLH_TEMPLATE_URL = new URL(
  './pq-vault-v4-slhdsa-128s.template.json',
  import.meta.url,
);

const sha256 = (b) => libauth.sha256.hash(b);
const hash256 = (b) => sha256(sha256(b));
const rev = (b) => Uint8Array.from(b).reverse();
const hex = libauth.binToHex;
const unhex = libauth.hexToBin;

const concat = (...arrs) => {
  const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
  let off = 0;
  for (const a of arrs) {
    out.set(a, off);
    off += a.length;
  }
  return out;
};

const u32le = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
};

const u64le = (v) => {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(v), true);
  return b;
};

const compactSize = (n) => {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  throw new Error(`compactSize > 65535: ${n}`);
};

const num2bin = (value, len) => {
  const out = new Uint8Array(len);
  if (value === 0n) return out;
  const neg = value < 0n;
  let abs = neg ? -value : value;
  for (let i = 0; i < len; i++) {
    out[i] = Number(abs & 0xffn);
    abs >>= 8n;
  }
  assert.equal(abs, 0n);
  if (neg) out[len - 1] |= 0x80;
  return out;
};

const encodePlainTxOut = (out) =>
  concat(u64le(out.valueSatoshis), compactSize(out.lockingBytecode.length), out.lockingBytecode);

const computeSighashAllUtxosMid = ({ tx, sourceOutputs, inputIndex, scriptCode }) => {
  const ht = 0x61;
  const hashPrevouts = hash256(
    concat(...tx.inputs.map((inp) => concat(rev(inp.outpointTransactionHash), u32le(inp.outpointIndex)))),
  );
  const hashUtxos = hash256(concat(...sourceOutputs.map(encodePlainTxOut)));
  const hashSequence = hash256(concat(...tx.inputs.map((inp) => u32le(inp.sequenceNumber))));
  const hashOutputs = hash256(concat(...tx.outputs.map(encodePlainTxOut)));
  const curr = tx.inputs[inputIndex];
  return sha256(
    concat(
      u32le(tx.version),
      hashPrevouts,
      hashUtxos,
      hashSequence,
      rev(curr.outpointTransactionHash),
      u32le(curr.outpointIndex),
      compactSize(scriptCode.length),
      scriptCode,
      u64le(sourceOutputs[inputIndex].valueSatoshis),
      u32le(curr.sequenceNumber),
      hashOutputs,
      u32le(tx.locktime),
      u32le(ht),
    ),
  );
};

const encodeVmNum = (n) => {
  if (n === 0) return new Uint8Array();
  const neg = n < 0;
  let abs = neg ? -n : n;
  const bytes = [];
  while (abs > 0) {
    bytes.push(abs & 0xff);
    abs >>= 8;
  }
  if (bytes[bytes.length - 1] & 0x80) bytes.push(neg ? 0x80 : 0x00);
  else if (neg) bytes[bytes.length - 1] |= 0x80;
  return Uint8Array.from(bytes);
};

const pushBytes = (b) => {
  const n = b.length;
  if (n === 0) return Uint8Array.of(0x00);
  if (n === 1) {
    if (b[0] === 0x81) return Uint8Array.of(0x4f);
    if (b[0] >= 1 && b[0] <= 16) return Uint8Array.of(0x50 + b[0]);
  }
  if (n <= 75) return concat(Uint8Array.of(n), b);
  if (n <= 255) return concat(Uint8Array.of(0x4c, n), b);
  if (n <= 65535) return concat(Uint8Array.of(0x4d, n & 0xff, n >> 8), b);
  throw new Error(`pushBytes > 65535: ${n}`);
};

const pushNum = (n) => pushBytes(encodeVmNum(n));

// Domain-separated MMR: leaf = SHA256(0x00 || bc), merge = SHA256(0x01 || L || R)
const mmrLeaf = (bc) => sha256(concat(Uint8Array.of(0x00), bc));
const mmrMerge = (l, r) => sha256(concat(Uint8Array.of(0x01), l, r));

// Build full MMR mountains (perfect binary trees per set bit of N, tallest to smallest)
const buildMmr = (lockingScripts) => {
  const n = lockingScripts.length;
  assert.ok(n >= 1 && n < 0x80000000);
  const mountains = [];
  let offset = 0;
  for (let bit = 30; bit >= 0; bit--) {
    const size = 1 << bit;
    if ((n & size) === 0) continue;
    let level = lockingScripts.slice(offset, offset + size).map(mmrLeaf);
    const levels = [level];
    while (level.length > 1) {
      const next = [];
      for (let i = 0; i < level.length; i += 2) {
        next.push(mmrMerge(level[i], level[i + 1]));
      }
      levels.push(next);
      level = next;
    }
    mountains.push({ offset, size, height: bit, peak: level[0], levels });
    offset += size;
  }
  const mmrBlob = concat(u32le(n), ...mountains.map((m) => m.peak));
  const prove = (leafIdx) => {
    const mt = mountains.find((m) => leafIdx >= m.offset && leafIdx < m.offset + m.size);
    assert.ok(mt, `leafIdx ${leafIdx} out of range`);
    let pos = leafIdx - mt.offset;
    const sibs = [];
    for (let h = 0; h < mt.height; h++) {
      sibs.push(mt.levels[h][pos ^ 1]);
      pos >>= 1;
    }
    return concat(...sibs);
  };
  return { n, mountains, mmrBlob, prove };
};

const raw = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));
const vm = await libauth.createVirtualMachineBch2026();
const msWitnessPin = (() => {
  const r = libauth
    .walletTemplateToCompilerBCH(raw)
    .generateBytecode({ scriptId: 'ms_witness_pin', data: {} });
  if (!r.success) throw new Error(`ms_witness_pin: ${JSON.stringify(r.errors)}`);
  return r.bytecode;
})();

// Unique spendable 35B P2SH32 mock co-signer locks (<seed> OP_DROP <1>)
const makeSigner = (seed) => {
  const redeem = concat(pushNum(seed), unhex('7551'));
  return {
    lock: concat(unhex('aa20'), hash256(redeem), unhex('87')),
    unlock: pushBytes(redeem),
  };
};

// Mock spend-script-capable co-signer executing N back-to-back ms_witness_pin calls
const makePinningSigner = (seed, pinCount = 1) => {
  const pins = Array.from({ length: pinCount }, () => msWitnessPin);
  const redeem = concat(pushNum(seed), unhex('75'), ...pins, Uint8Array.of(0x51));
  return {
    lock: concat(unhex('aa20'), hash256(redeem), unhex('87')),
    // pairs: [{ leaderUnlock, leaderIdx }] executed top-of-stack first (last pair popped first)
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

const makeInput = (seed, unlockingBytecode = new Uint8Array()) => ({
  outpointTransactionHash: sha256(concat(Uint8Array.of(0xbb), u32le(seed))),
  outpointIndex: 0,
  sequenceNumber: 0xffffffff,
  unlockingBytecode,
});

const plainOut = (lockingBytecode, valueSatoshis = 100000n) => ({
  lockingBytecode,
  valueSatoshis,
});

const makeMultisig = (m, signers) => {
  const mmr = buildMmr(signers.map((s) => s.lock));
  const compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_threshold_m: { script: `<${m}>` },
      param_mmr_blob: { script: `<0x${hex(mmr.mmrBlob)}>` },
      _redeem_ms: { script: raw.scripts.prevout_ms.script },
    },
  });
  const c = (id) => {
    const r = compiler.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const redeem = c('_redeem_ms');
  const router = c('router_ms');
  const lock = concat(unhex('aa20'), hash256(redeem), unhex('87'));

  // triplets: [{ leafIdx, sibIdx, proofOverride? }] in ascending leafIdx order
  const unlockLeader = (triplets, { includeNeg1 = true } = {}) => {
    const chunks = includeNeg1 ? [Uint8Array.of(0x4f)] : [];
    for (let k = triplets.length - 1; k >= 0; k--) {
      const { leafIdx, sibIdx, proofOverride } = triplets[k];
      chunks.push(
        pushNum(sibIdx),
        pushBytes(proofOverride ?? mmr.prove(leafIdx)),
        pushNum(leafIdx),
      );
    }
    chunks.push(pushBytes(mmr.mmrBlob), pushBytes(router), pushBytes(redeem));
    return concat(...chunks);
  };
  const unlockFollower = (leaderIdx) => concat(pushNum(leaderIdx), pushBytes(redeem));

  return { mmr, redeem, router, lock, unlockLeader, unlockFollower };
};

const verifyAll = (tx, sourceOutputs, label) => {
  for (let i = 0; i < tx.inputs.length; i++) {
    const res = vm.verify({ inputIndex: i, sourceOutputs, transaction: tx });
    assert.equal(res, true, `${label} input ${i} failed: ${res}`);
  }
};

const evalMetrics = (tx, sourceOutputs, inputIndex) => {
  const m = vm.evaluate({ inputIndex, sourceOutputs, transaction: tx });
  assert.equal(m.error, undefined, `input ${inputIndex} eval error: ${m.error}`);
  const L = tx.inputs[inputIndex].unlockingBytecode.length;
  return {
    L,
    opCost: m.metrics?.operationCost ?? m.operationCost,
    opLimit: (L + 41) * 800,
    hashIters: m.metrics?.hashDigestIterations ?? m.hashDigestIterations,
    hashLimit: Math.floor((L + 41) / 2),
  };
};

// 1. Core positive checks: 1-of-1, 2-of-3 + follower, 3-of-11 (3 peaks), 2-of-8 (power of 2), weighted duplicate leaf
{
  // 1-of-1 boundary (0-byte proof, upper = 0, popcount = 0)
  const s1 = [makeSigner(90)];
  const ms1 = makeMultisig(1, s1);
  const tx1 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(90), makeInput(91, s1[0].unlock)],
    outputs: [plainOut(s1[0].lock, 199000n)],
  };
  const src1 = [plainOut(ms1.lock), plainOut(s1[0].lock)];
  tx1.inputs[0].unlockingBytecode = ms1.unlockLeader([{ leafIdx: 0, sibIdx: 1 }]);
  verifyAll(tx1, src1, '1-of-1');

  // 2-of-3 + follower (height-1 + height-0 peaks)
  const signers = [1, 2, 3].map(makeSigner);
  const ms = makeMultisig(2, signers);
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(1),
      makeInput(2),
      makeInput(3, signers[0].unlock),
      makeInput(4, signers[2].unlock),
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
  verifyAll(tx, src, '2-of-3 + follower');

  // 3-of-11 (binary 1011 -> peaks of heights 3, 1, 0: pick leaves 3, 9, 10)
  const s11 = Array.from({ length: 11 }, (_, i) => makeSigner(100 + i));
  const ms11 = makeMultisig(3, s11);
  const tx11 = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(10),
      makeInput(11, s11[3].unlock),
      makeInput(12, s11[9].unlock),
      makeInput(13, s11[10].unlock),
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
  verifyAll(tx11, src11, '3-of-11');

  // 2-of-8 (power of 2, single peak)
  const s8 = Array.from({ length: 8 }, (_, i) => makeSigner(200 + i));
  const ms8 = makeMultisig(2, s8);
  const tx8 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(20), makeInput(21, s8[0].unlock), makeInput(22, s8[7].unlock)],
    outputs: [plainOut(s8[0].lock, 299000n)],
  };
  const src8 = [plainOut(ms8.lock), plainOut(s8[0].lock), plainOut(s8[7].lock)];
  tx8.inputs[0].unlockingBytecode = ms8.unlockLeader([
    { leafIdx: 0, sibIdx: 1 },
    { leafIdx: 7, sibIdx: 2 },
  ]);
  verifyAll(tx8, src8, '2-of-8');

  // Weighted 3-of-5 (signer A holds leaves 0 & 1 -> weight 2 from a single co-signer input!)
  const aSigner = makeSigner(300);
  const bSigner = makeSigner(301);
  const sW = [aSigner, aSigner, bSigner, makeSigner(302), makeSigner(303)];
  const msW = makeMultisig(3, sW);
  const txW = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(30), makeInput(31, aSigner.unlock), makeInput(32, bSigner.unlock)],
    outputs: [plainOut(aSigner.lock, 299000n)],
  };
  const srcW = [plainOut(msW.lock), plainOut(aSigner.lock), plainOut(bSigner.lock)];
  txW.inputs[0].unlockingBytecode = msW.unlockLeader([
    { leafIdx: 0, sibIdx: 1 },
    { leafIdx: 1, sibIdx: 1 },
    { leafIdx: 2, sibIdx: 2 },
  ]);
  verifyAll(txW, srcW, 'weighted 3-of-5');
}

// 2. Generalized ms_witness_pin (35B): single-vault anti-malleation & sequential 2-vault composability
{
  const p0 = makePinningSigner(400, 1);
  const p1 = makePinningSigner(401, 1);
  const p2 = makePinningSigner(402, 1);
  const ms = makeMultisig(2, [p0, p1, p2]);
  const leaderUnlock = ms.unlockLeader([
    { leafIdx: 0, sibIdx: 2 },
    { leafIdx: 2, sibIdx: 3 },
  ]);
  const makePinTx = (in0Unlock, in1Unlock) => ({
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(50, in0Unlock),
      makeInput(51, in1Unlock),
      makeInput(52, p0.unlock([{ leaderUnlock, leaderIdx: 1 }])),
      makeInput(53, p2.unlock([{ leaderUnlock, leaderIdx: 1 }])),
    ],
    outputs: [plainOut(p0.lock, 399000n)],
  });
  const src = [
    plainOut(ms.lock),
    plainOut(ms.lock),
    plainOut(p0.lock),
    plainOut(p2.lock),
  ];

  // Valid: follower at 0, pinned leader at 1, co-signers at 2 & 3
  verifyAll(makePinTx(ms.unlockFollower(1), leaderUnlock), src, 'ms_witness_pin valid');

  // Malleation 1: promoting follower at input 0 into a duplicate leader (>= 64B) is blocked
  assert.notEqual(
    vm.verify({
      inputIndex: 2,
      sourceOutputs: src,
      transaction: makePinTx(leaderUnlock, leaderUnlock),
    }),
    true,
    'ms_witness_pin must reject duplicate leader on follower slot',
  );

  // Malleation 2: swapping leader & follower slots is blocked
  assert.notEqual(
    vm.verify({
      inputIndex: 2,
      sourceOutputs: src,
      transaction: makePinTx(leaderUnlock, ms.unlockFollower(0)),
    }),
    true,
    'ms_witness_pin must reject swapped leader/follower',
  );

  // Malleation 3: altering leader scriptSig (different sib_idx/subset) is blocked
  const altLeader = ms.unlockLeader([
    { leafIdx: 0, sibIdx: 3 },
    { leafIdx: 2, sibIdx: 2 },
  ]);
  assert.notEqual(
    vm.verify({
      inputIndex: 2,
      sourceOutputs: src,
      transaction: makePinTx(ms.unlockFollower(1), altLeader),
    }),
    true,
    'ms_witness_pin must reject mutated leader scriptSig',
  );

  // Sequential 2-vault pinning (multi-vault / nested multisig composability)
  const q0 = makePinningSigner(500, 2);
  const q1 = makePinningSigner(501, 2);
  const q2 = makePinningSigner(502, 2);
  const msA = makeMultisig(2, [q0, q1, q2]);
  const msB = makeMultisig(2, [q2, q0, q1]); // distinct vault & MMR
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
      makeInput(60, leadA),
      makeInput(61, msA.unlockFollower(0)),
      makeInput(62, leadB),
      makeInput(63, msB.unlockFollower(2)),
      makeInput(64, q0.unlock(pinPairs)),
      makeInput(65, q1.unlock(pinPairs)),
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
  verifyAll(tx2v, src2v, 'ms_witness_pin sequential 2-vault');
}

// 2b. End-to-end integration: router_ms + follower + real v4.1 Profile C (cs_cds_tail) co-signers with ms_witness_pin
{
  const slhRaw = JSON.parse(readFileSync(SLH_TEMPLATE_URL, 'utf8'));
  const MOCK_PQ_CDS = `
    OP_ROT OP_SIZE OP_DUP OP_IF
      <32> OP_GREATERTHANOREQUAL OP_VERIFY
      <32> OP_SPLIT OP_DROP
      OP_SWAP OP_SIZE <32> OP_NUMEQUALVERIFY
      OP_ROT OP_CAT OP_SHA256 OP_EQUALVERIFY <1>
    OP_ELSE
      OP_2DROP OP_2DROP <0>
    OP_ENDIF
  `;
  const makeProfileCSigner = (seed) => {
    const pqPk = sha256(concat(Uint8Array.of(0xc5), u32le(seed)));
    const comp = libauth.walletTemplateToCompilerBCH({
      ...slhRaw,
      scripts: {
        ...slhRaw.scripts,
        param_pq_pk: { script: `<0x${hex(pqPk)}>` },
        plugin_main_pq_cds_body: { script: MOCK_PQ_CDS },
        _redeem_c: { script: slhRaw.scripts.prevout_c.script },
      },
    });
    const c = (id) => {
      const r = comp.generateBytecode({ scriptId: id, data: {} });
      if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
      return r.bytecode;
    };
    const redeem = c('_redeem_c');
    const router = c('router_c');
    const csCdsTail = c('cs_cds_tail');
    const mockBody = c('plugin_main_pq_cds_body');
    const lock = concat(unhex('aa20'), hash256(redeem), unhex('87'));
    const signWithPin = ({ tx, sourceOutputs, inputIndex, msLeaderUnlock, msLeaderIdx }) => {
      const ephPriv = sha256(concat(Uint8Array.of(0xe5), u32le(seed), u32le(inputIndex)));
      const ephPub = libauth.secp256k1.derivePublicKeyCompressed(ephPriv);
      if (typeof ephPub === 'string') throw new Error(ephPub);
      const mid = computeSighashAllUtxosMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsTail });
      const secpTxSig = libauth.secp256k1.signMessageHashSchnorr(ephPriv, sha256(mid));
      if (typeof secpTxSig === 'string') throw new Error(secpTxSig);
      const spendScript = concat(
        Uint8Array.of(0x00),
        pushNum(800),
        unhex('8088'),
        pushBytes(mid),
        pushBytes(Uint8Array.of(0x61)),
        pushBytes(ephPub),
        pushBytes(csCdsTail),
        unhex('5789578a'),
        pushBytes(sha256(msLeaderUnlock)),
        pushNum(msLeaderIdx),
        msWitnessPin,
      );
      const curr = tx.inputs[inputIndex];
      const signedMsg = concat(spendScript, rev(curr.outpointTransactionHash), num2bin(BigInt(curr.outpointIndex >>> 0), 5));
      const pqSig = concat(sha256(concat(pqPk, signedMsg)), new Uint8Array(7856 - 32));
      return concat(
        pushBytes(secpTxSig),
        pushBytes(new Uint8Array(800)),
        pushBytes(spendScript),
        pushBytes(pqSig),
        pushBytes(mockBody),
        pushBytes(router),
        pushBytes(redeem),
      );
    };
    return { lock, signWithPin };
  };

  const cSigners = [1, 2, 3].map(makeProfileCSigner);
  const msC = makeMultisig(2, cSigners);
  const msLeaderUnlock = msC.unlockLeader([
    { leafIdx: 0, sibIdx: 2 },
    { leafIdx: 2, sibIdx: 3 },
  ]);
  const txC = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(70, msLeaderUnlock),
      makeInput(71, msC.unlockFollower(0)),
      makeInput(72),
      makeInput(73),
    ],
    outputs: [plainOut(cSigners[0].lock, 399000n)],
  };
  const srcC = [plainOut(msC.lock), plainOut(msC.lock), plainOut(cSigners[0].lock), plainOut(cSigners[2].lock)];
  txC.inputs[2].unlockingBytecode = cSigners[0].signWithPin({ tx: txC, sourceOutputs: srcC, inputIndex: 2, msLeaderUnlock, msLeaderIdx: 0 });
  txC.inputs[3].unlockingBytecode = cSigners[2].signWithPin({ tx: txC, sourceOutputs: srcC, inputIndex: 3, msLeaderUnlock, msLeaderIdx: 0 });
  verifyAll(txC, srcC, 'router_ms + Profile C cs_cds_tail + ms_witness_pin');

  // Promoting multisig follower to duplicate leader must fail Profile C co-signer verification
  const txCMal = { ...txC, inputs: txC.inputs.map((inp, i) => (i === 1 ? { ...inp, unlockingBytecode: msLeaderUnlock } : inp)) };
  assert.notEqual(
    vm.verify({ inputIndex: 2, sourceOutputs: srcC, transaction: txCMal }),
    true,
    'Profile C spend_script ms_witness_pin must reject duplicate multisig leader',
  );
}

// 3. Negative checks on router_ms (co-signer inputs 1 & 2 are valid so failure is strictly on input 0)
{
  const signers = [1, 2, 3].map(makeSigner);
  const ms = makeMultisig(2, signers);
  const src = [plainOut(ms.lock), plainOut(signers[0].lock), plainOut(signers[2].lock)];
  const fail = (unlock, label) => {
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        makeInput(40, unlock),
        makeInput(41, signers[0].unlock),
        makeInput(42, signers[2].unlock),
      ],
      outputs: [plainOut(signers[0].lock, 1000n)],
    };
    assert.notEqual(
      vm.verify({ inputIndex: 0, sourceOutputs: src, transaction: tx }),
      true,
      `expected fail: ${label}`,
    );
  };
  fail(ms.unlockLeader([{ leafIdx: 0, sibIdx: 1 }, { leafIdx: 0, sibIdx: 1 }]), 'duplicate leaf_idx');
  fail(ms.unlockLeader([{ leafIdx: 2, sibIdx: 2 }, { leafIdx: 0, sibIdx: 1 }]), 'descending leaf_idx');
  fail(ms.unlockLeader([{ leafIdx: -1, sibIdx: 1, proofOverride: new Uint8Array() }, { leafIdx: 2, sibIdx: 2 }]), 'negative leaf_idx');
  fail(ms.unlockLeader([{ leafIdx: 0, sibIdx: 1 }, { leafIdx: 3, sibIdx: 2, proofOverride: new Uint8Array() }]), 'leaf_idx >= N');
  fail(ms.unlockLeader([{ leafIdx: 0, sibIdx: 2 }, { leafIdx: 2, sibIdx: 2 }]), 'wrong sib_idx');
  fail(ms.unlockLeader([{ leafIdx: 0, sibIdx: 1, proofOverride: new Uint8Array() }, { leafIdx: 2, sibIdx: 2 }]), 'truncated proof');
  fail(ms.unlockLeader([{ leafIdx: 0, sibIdx: 1, proofOverride: concat(ms.mmr.prove(0), Uint8Array.of(0)) }, { leafIdx: 2, sibIdx: 2 }]), 'trailing proof byte');
  fail(ms.unlockLeader([{ leafIdx: 0, sibIdx: 1 }, { leafIdx: 2, sibIdx: 2 }], { includeNeg1: false }), 'missing <-1>');
}
console.log('PASS: MMR multisig positive, weighted, ms_witness_pin, Profile C integration & negative vectors');

// 4. VM Limit Boundary Benchmark across (M, N) — worst-case leaves in tallest mountain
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
  const ms = makeMultisig(m, signers);
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [
      makeInput(2000),
      makeInput(2001),
      ...signers.slice(0, m).map((s, k) => makeInput(2002 + k, s.unlock)),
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
  verifyAll(tx, src, `bench-${m}-of-${n}`);
  const lm = evalMetrics(tx, src, 0);
  const fm = evalMetrics(tx, src, 1);
  rows.push({
    policy: `${m}-of-${n}`,
    peaks: ms.mmr.mountains.length,
    routerB: ms.router.length,
    leaderL: lm.L,
    opCost: lm.opCost,
    opPct: `${((lm.opCost / lm.opLimit) * 100).toFixed(1)}%`,
    hashIters: lm.hashIters,
    hashPct: `${((lm.hashIters / lm.hashLimit) * 100).toFixed(1)}%`,
    followerOp: fm.opCost,
    followerHash: fm.hashIters,
  });
}

console.log('\nMMR Multisig VM Boundary Benchmark (worst-case tallest-mountain proofs, zero filler):');
console.table(rows);
