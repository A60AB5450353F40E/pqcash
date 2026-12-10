// Comprehensive BCH_2026_05 VM test suite and multi-input fan-in opCost benchmark for the aggregating wrapper.
// Uses real prevout_0, tx_builder, SHA256-S16, and real 64B BCH Schnorr OP_CHECKDATASIGVERIFY with a
// deterministic strict-NULLFAIL mock PQ plug-in (zero external PQ dependencies).
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/hybrid-schnorr-slhdsa-128s-agg.template.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

const TEMPLATE_URL = new URL(
  './hybrid-schnorr-slhdsa-128s-agg.template.json',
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

// BCH OP_NUM2BIN sign-magnitude little-endian encoder
const num2bin = (value, len) => {
  const out = new Uint8Array(len);
  if (value === 0n) return out;
  const neg = value < 0n;
  let abs = neg ? -value : value;
  for (let i = 0; i < len; i++) {
    out[i] = Number(abs & 0xffn);
    abs >>= 8n;
  }
  assert.equal(abs, 0n, `num2bin overflow for ${value} in ${len}B`);
  if (neg) {
    assert.equal(out[len - 1] & 0x80, 0, `num2bin sign bit collision for ${value}`);
    out[len - 1] |= 0x80;
  }
  return out;
};

// Minimal BCH ScriptNum encoding for non-negative integers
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

// Canonical MINIMALDATA push encoding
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

// Off-chain SHA256-S16 reference matching s16_stream / s16_finalize / s16_var
const s16Var = (x) =>
  concat(num2bin(BigInt(x.length), 4), x.length <= 982 ? x : sha256(x));

const s16Hash = (ivNum, chunks) => {
  let state = num2bin(BigInt(ivNum), 32);
  let len = 0n;
  for (const data of chunks) {
    len += BigInt(data.length);
    let off = 0;
    while (data.length - off > 1014 - state.length) {
      const space = 1014 - state.length;
      state = sha256(
        concat(state, data.subarray(off, off + space), Uint8Array.of(0x00)),
      );
      off += space;
    }
    state = concat(state, data.subarray(off));
  }
  return sha256(concat(state, num2bin(len, 8), Uint8Array.of(0x01)));
};

const encodeTokenCategory = (token) => {
  if (!token) return new Uint8Array();
  const cat = rev(token.category);
  const cap = token.nft?.capability;
  if (cap === 'mutable') return concat(cat, Uint8Array.of(0x01));
  if (cap === 'minting') return concat(cat, Uint8Array.of(0x02));
  return cat;
};

const encodeTxOutRecord = (out) => {
  const cat = encodeTokenCategory(out.token);
  const tamt = out.token?.amount ?? 0n;
  const comm = out.token?.nft?.commitment ?? new Uint8Array();
  return concat(
    num2bin(out.valueSatoshis, 8),
    num2bin(tamt, 8),
    s16Var(cat),
    s16Var(comm),
    s16Var(out.lockingBytecode),
  );
};

// Off-chain 'HYB-AGG\x01' 164B preimage digest
const computeHybAggDigest = ({ tx, sourceOutputs, inputIndex, txFlags }) => {
  const inRecs = [];
  const prevRecs = [];
  for (let i = tx.inputs.length - 1; i >= 0; i--) {
    const inp = tx.inputs[i];
    inRecs.push(
      concat(
        rev(inp.outpointTransactionHash),
        num2bin(BigInt(inp.outpointIndex >>> 0), 5),
        num2bin(BigInt(inp.sequenceNumber >>> 0), 5),
      ),
    );
    prevRecs.push(encodeTxOutRecord(sourceOutputs[i]));
  }
  const outRecs = [];
  for (let j = tx.outputs.length - 1; j >= 0; j--) {
    outRecs.push(encodeTxOutRecord(tx.outputs[j]));
  }
  const inHash = s16Hash(1, inRecs);
  const prevoutHash = s16Hash(2, prevRecs);
  const outHash = s16Hash(3, outRecs);
  const curr = tx.inputs[inputIndex];
  const preimage = concat(
    unhex('4859422d41474701'), // 'HYB-AGG\x01'
    Uint8Array.of(txFlags),
    num2bin(BigInt(tx.version | 0), 5), // signed int32 nVersion
    num2bin(BigInt(tx.locktime >>> 0), 5),
    num2bin(BigInt(inputIndex), 4),
    num2bin(BigInt(tx.inputs.length), 4),
    num2bin(BigInt(tx.outputs.length), 4),
    rev(curr.outpointTransactionHash),
    num2bin(BigInt(curr.outpointIndex >>> 0), 5),
    inHash,
    prevoutHash,
    outHash,
  );
  assert.equal(preimage.length, 164);
  return sha256(preimage);
};

// Strict-NULLFAIL deterministic mock PQ plug-in: [sig, msg, pk] -> [valid]
// Accepts "" -> 0; valid non-empty requires len(sig) >= 32, len(pk) == 32, sig[0..32] == SHA256(pk || msg).
const MOCK_PQ_CDS_SCRIPT = `
  OP_ROT OP_SIZE OP_DUP OP_IF
    <32> OP_GREATERTHANOREQUAL OP_VERIFY
    <32> OP_SPLIT OP_DROP
    OP_SWAP OP_SIZE <32> OP_NUMEQUALVERIFY
    OP_ROT OP_CAT OP_SHA256 OP_EQUALVERIFY <1>
  OP_ELSE
    OP_2DROP OP_2DROP <0>
  OP_ENDIF
`;
const mockPqSign = (pqPk, msg, totalLen = 32) =>
  concat(sha256(concat(pqPk, msg)), new Uint8Array(totalLen - 32));

const raw = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));
const vm = await libauth.createVirtualMachineBch2026();

const makeVault = (seedByte, { enableFillers = false, sigLen = 32 } = {}) => {
  const secpPriv = sha256(Uint8Array.of(0x11, seedByte));
  const secpPub = libauth.secp256k1.derivePublicKeyCompressed(secpPriv);
  if (typeof secpPub === 'string') throw new Error(secpPub);
  const pqPk = sha256(Uint8Array.of(0x22, seedByte));
  const escPk = sha256(Uint8Array.of(0x33, seedByte));
  const compoundPk = concat(secpPub, Uint8Array.of(0x08), pqPk);

  const patched = {
    ...raw,
    scripts: {
      ...raw.scripts,
      param_compound_pk: { script: `<0x${hex(compoundPk)}>` },
      param_esc_pq_pk: { script: `<0x${hex(escPk)}>` },
      plugin_main_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
      plugin_esc_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
      ...(enableFillers
        ? {}
        : {
            main_filler_check: { script: '' },
            esc_filler_check: { script: '' },
          }),
      _redeem: { script: raw.scripts.prevout_0.script },
    },
  };
  const compiler = libauth.walletTemplateToCompilerBCH(patched);
  const compile = (id) => {
    const r = compiler.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const redeem = compile('_redeem');
  const txBuilder = compile('tx_builder');
  const mockBody = compile('plugin_main_pq_cds_body');
  const lockingBytecode = concat(
    unhex('aa20'),
    hash256(redeem),
    unhex('87'),
  );
  const mainFiller = enableFillers ? new Uint8Array(673) : null;
  const escFiller = enableFillers ? new Uint8Array(772) : null;

  const signHybrid = ({ tx, sourceOutputs, inputIndex, txFlags }) => {
    const digest = computeHybAggDigest({ tx, sourceOutputs, inputIndex, txFlags });
    const secpSig = libauth.secp256k1.signMessageHashSchnorr(
      secpPriv,
      sha256(digest),
    );
    if (typeof secpSig === 'string') throw new Error(secpSig);
    const pqSig = mockPqSign(pqPk, digest, sigLen);
    const compoundSig = concat(Uint8Array.of(0x40), secpSig, pqSig);
    const flagMsg = concat(Uint8Array.of(txFlags), digest);
    return concat(
      pushBytes(flagMsg),
      pushBytes(compoundSig),
      pushBytes(compoundPk),
      pushBytes(mockBody),
      ...(mainFiller ? [pushBytes(mainFiller)] : []),
      pushBytes(txBuilder),
      pushNum(1),
      pushBytes(redeem),
    );
  };

  const signEscape = ({ tx, sourceOutputs, inputIndex, txFlags }) => {
    const digest = computeHybAggDigest({ tx, sourceOutputs, inputIndex, txFlags });
    const escSig = mockPqSign(escPk, digest, sigLen);
    const flagMsg = concat(Uint8Array.of(txFlags), digest);
    return concat(
      pushBytes(flagMsg),
      pushBytes(escSig),
      pushBytes(escPk),
      pushBytes(mockBody),
      ...(escFiller ? [pushBytes(escFiller)] : []),
      pushBytes(txBuilder),
      pushNum(0),
      pushBytes(redeem),
    );
  };

  const unlockFollower = (leaderIdx) =>
    concat(pushNum(leaderIdx), pushNum(2), pushBytes(redeem));

  return {
    secpPriv,
    secpPub,
    pqPk,
    escPk,
    compoundPk,
    redeem,
    txBuilder,
    mockBody,
    lockingBytecode,
    mainFiller,
    escFiller,
    signHybrid,
    signEscape,
    unlockFollower,
  };
};

const getMetrics = (program) => {
  const final = vm.evaluate(program);
  return {
    error: final.error,
    stack: final.stack,
    opCost: final.metrics?.operationCost ?? final.operationCost,
    hashIters: final.metrics?.hashDigestIterations ?? final.hashDigestIterations,
    sigChecks: final.metrics?.sigChecks ?? final.signedMessages?.length ?? 0,
  };
};

const isTruthy = (b) =>
  b.length > 0 &&
  !b.every((x, i) => x === 0 || (i === b.length - 1 && x === 0x80));

const evalInputPasses = (tx, sourceOutputs, idx) => {
  const res = vm.evaluate({ inputIndex: idx, sourceOutputs, transaction: tx });
  return res.error === undefined && res.stack.length === 1 && isTruthy(res.stack[0]);
};

const verifyAllInputs = (tx, sourceOutputs, label = '') => {
  const res = vm.verify({ inputIndex: 0, sourceOutputs, transaction: tx });
  assert.equal(res, true, `${label} failed: ${res}`);
};

const verifyEvalAllInputs = (tx, sourceOutputs, label = '') => {
  for (let i = 0; i < tx.inputs.length; i++) {
    const res = vm.evaluate({ inputIndex: i, sourceOutputs, transaction: tx });
    assert.equal(res.error, undefined, `${label} input ${i} error: ${res.error}`);
    assert.equal(res.stack.length, 1, `${label} input ${i} stack len`);
    assert.deepEqual(res.stack[0], Uint8Array.of(1), `${label} input ${i} truthy`);
  }
};

const makeInput = (seed, vout = 0, seq = 0xffffffff) => ({
  outpointTransactionHash: sha256(Uint8Array.of(0xaa, seed & 0xff, seed >> 8)),
  outpointIndex: vout,
  sequenceNumber: seq,
  unlockingBytecode: new Uint8Array(),
});

const p2shOut = (lockingBytecode, valueSatoshis = 100000n, token = undefined) => ({
  lockingBytecode,
  valueSatoshis,
  ...(token ? { token } : {}),
});

// ============================================================================
// 1. Standalone SHA256-S16 Boundary & Partition-Invariance Tests
// ============================================================================
{
  const compiler = libauth.walletTemplateToCompilerBCH(raw);
  const compile = (id) =>
    compiler.generateBytecode({ scriptId: id, data: {} }).bytecode;
  const s16Init = compile('s16_init');

  const runP2sh32 = (unlockPrefix, redeem) => {
    const lock = concat(unhex('aa20'), hash256(redeem), unhex('87'));
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        {
          ...makeInput(1),
          unlockingBytecode: concat(unlockPrefix, pushBytes(redeem)),
        },
      ],
      outputs: [p2shOut(unhex('6a080000000000000000'), 0n)], // >= 65B consensus min tx size
    };
    const sourceOutputs = [p2shOut(lock, 1000n)];
    return vm.verify({ inputIndex: 0, sourceOutputs, transaction: tx });
  };

  // s16_var boundaries: 0, 981, 982, 983 (pushed via unlock) + exact 10,000B (generated in redeem)
  for (const len of [0, 981, 982, 983]) {
    const x = new Uint8Array(len).map((_, i) => (i * 37 + 13) & 0xff);
    const expected = s16Var(x);
    const unlock = concat(pushBytes(new Uint8Array()), pushBytes(x));
    const redeem = concat(
      s16Init,
      pushBytes(unhex('53313602')),
      Uint8Array.of(0x8a), // OP_INVOKE s16_var
      pushBytes(expected),
      Uint8Array.of(0x87), // OP_EQUAL
    );
    assert.equal(runP2sh32(unlock, redeem), true, `s16_var boundary len=${len}`);
  }
  {
    const x10k = new Uint8Array(10000);
    const expected = s16Var(x10k);
    const redeem = concat(
      Uint8Array.of(0x75), // OP_DROP (consume budget padding)
      s16Init,
      pushNum(0),
      pushNum(0),
      pushNum(10000),
      Uint8Array.of(0x80), // OP_NUM2BIN -> 10,000 zero bytes
      pushBytes(unhex('53313602')),
      Uint8Array.of(0x8a), // OP_INVOKE s16_var
      pushBytes(expected),
      Uint8Array.of(0x87), // OP_EQUAL
    );
    assert.equal(
      runP2sh32(pushBytes(new Uint8Array(300)), redeem),
      true,
      's16_var exact 10,000B',
    );
  }

  // s16_stream boundaries & chunk partition invariance: 0, 981, 982, 983, 1964, 1965
  for (const total of [0, 981, 982, 983, 1964, 1965]) {
    const full = new Uint8Array(total).map((_, i) => (i * 73 + 5) & 0xff);
    const expected = s16Hash(1, [full]);
    const splits =
      total === 0
        ? [[]]
        : [
            [full],
            [full.subarray(0, 1), full.subarray(1)],
            [
              full.subarray(0, Math.min(500, total)),
              full.subarray(Math.min(500, total), Math.min(982, total)),
              full.subarray(Math.min(982, total)),
            ],
          ];
    for (const chunks of splits) {
      let redeem = concat(s16Init, pushNum(0), pushBytes(num2bin(1n, 32)));
      for (const c of chunks) {
        redeem = concat(
          redeem,
          pushBytes(c),
          pushBytes(unhex('53313600')),
          Uint8Array.of(0x8a), // OP_INVOKE s16_stream
        );
      }
      redeem = concat(
        redeem,
        pushBytes(unhex('53313601')),
        Uint8Array.of(0x8a), // OP_INVOKE s16_finalize
        pushBytes(expected),
        Uint8Array.of(0x87), // OP_EQUAL
      );
      assert.equal(
        runP2sh32(new Uint8Array(), redeem),
        true,
        `s16_stream total=${total} parts=${chunks.length}`,
      );
    }
  }
  console.log('PASS: SHA256-S16 boundary & partition-invariance tests');
}

// ============================================================================
// 2. Positive Spend Vectors (Hybrid, Escape, Aggregation, Edge Cases)
// ============================================================================
const vaultA = makeVault(1);
const vaultB = makeVault(2);

// 2a. 1-in/1-out tx_flags = 0x00 (Hybrid + Escape)
for (const mode of ['hybrid', 'escape']) {
  const tx = {
    version: 2,
    locktime: 850000,
    inputs: [makeInput(10)],
    outputs: [p2shOut(vaultB.lockingBytecode, 99000n)],
  };
  const sourceOutputs = [p2shOut(vaultA.lockingBytecode, 100000n)];
  tx.inputs[0].unlockingBytecode =
    mode === 'hybrid'
      ? vaultA.signHybrid({ tx, sourceOutputs, inputIndex: 0, txFlags: 0x00 })
      : vaultA.signEscape({ tx, sourceOutputs, inputIndex: 0, txFlags: 0x00 });
  verifyAllInputs(tx, sourceOutputs);
}

// 2b. Multi-input aggregation (Hybrid leader + Escape leader, non-zero leader index)
for (const mode of ['hybrid', 'escape']) {
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(20), makeInput(21), makeInput(22), makeInput(23)],
    outputs: [p2shOut(vaultB.lockingBytecode, 398000n)],
  };
  const sourceOutputs = tx.inputs.map(() => p2shOut(vaultA.lockingBytecode, 100000n));
  const leaderIdx = 2;
  for (let i = 0; i < tx.inputs.length; i++) {
    tx.inputs[i].unlockingBytecode =
      i === leaderIdx
        ? mode === 'hybrid'
          ? vaultA.signHybrid({ tx, sourceOutputs, inputIndex: i, txFlags: 0x01 })
          : vaultA.signEscape({ tx, sourceOutputs, inputIndex: i, txFlags: 0x01 })
        : vaultA.unlockFollower(leaderIdx);
  }
  verifyAllInputs(tx, sourceOutputs);
}

// 2c. Multi-address batching (Vault A leader+followers + Vault B leader+followers in 1 TX)
{
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(30), makeInput(31), makeInput(32), makeInput(33), makeInput(34)],
    outputs: [p2shOut(vaultA.lockingBytecode, 495000n)],
  };
  const sourceOutputs = [
    p2shOut(vaultA.lockingBytecode, 100000n), // 0: A leader
    p2shOut(vaultB.lockingBytecode, 100000n), // 1: B follower -> 3
    p2shOut(vaultA.lockingBytecode, 100000n), // 2: A follower -> 0
    p2shOut(vaultB.lockingBytecode, 100000n), // 3: B leader (escape)
    p2shOut(vaultA.lockingBytecode, 100000n), // 4: A follower -> 0
  ];
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs, inputIndex: 0, txFlags: 0x01 });
  tx.inputs[1].unlockingBytecode = vaultB.unlockFollower(3);
  tx.inputs[2].unlockingBytecode = vaultA.unlockFollower(0);
  tx.inputs[3].unlockingBytecode = vaultB.signEscape({ tx, sourceOutputs, inputIndex: 3, txFlags: 0x01 });
  tx.inputs[4].unlockingBytecode = vaultA.unlockFollower(0);
  verifyAllInputs(tx, sourceOutputs);
}

// 2d. Negative int32 nVersion (-1 = 0xffffffff and -2^31 = 0x80000000)
for (const ver of [0xffffffff, 0x80000000]) {
  const tx = {
    version: ver,
    locktime: 0xffffffff,
    inputs: [makeInput(40, 0xffffffff, 0xfffffffe)],
    outputs: [p2shOut(vaultB.lockingBytecode, 99000n)],
  };
  const sourceOutputs = [p2shOut(vaultA.lockingBytecode, 100000n)];
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({
    tx,
    sourceOutputs,
    inputIndex: 0,
    txFlags: 0x00,
  });
  verifyEvalAllInputs(tx, sourceOutputs, '2d')
}

// 2e. Mixed BCH-only + CashTokens (FT, immutable NFT, mutable NFT, minting NFT) + 982B/983B bc
{
  const cat1 = sha256(Uint8Array.of(0x01));
  const cat2 = sha256(Uint8Array.of(0x02));
  const cat3 = sha256(Uint8Array.of(0x03));
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(50), makeInput(51), makeInput(52), makeInput(53)],
    outputs: [
      p2shOut(vaultB.lockingBytecode, 1000n, { amount: 500n, category: cat1 }),
      p2shOut(vaultB.lockingBytecode, 1000n, {
        amount: 0n,
        category: cat2,
        nft: { capability: 'mutable', commitment: unhex('deadbeef') },
      }),
      p2shOut(new Uint8Array(982).fill(0x51), 1000n), // exact <= 982B raw bc
      p2shOut(new Uint8Array(983).fill(0x51), 1000n), // > 982B SHA256(bc)
    ],
  };
  const sourceOutputs = [
    p2shOut(vaultA.lockingBytecode, 10000n), // BCH-only
    p2shOut(vaultA.lockingBytecode, 10000n, { amount: 500n, category: cat1 }),
    p2shOut(vaultA.lockingBytecode, 10000n, {
      amount: 0n,
      category: cat2,
      nft: { capability: 'mutable', commitment: unhex('cafe') },
    }),
    p2shOut(vaultA.lockingBytecode, 10000n, {
      amount: 0n,
      category: cat3,
      nft: { capability: 'minting', commitment: new Uint8Array() },
    }),
  ];
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs, inputIndex: 0, txFlags: 0x01 });
  tx.inputs[1].unlockingBytecode = vaultA.unlockFollower(0);
  tx.inputs[2].unlockingBytecode = vaultA.unlockFollower(0);
  tx.inputs[3].unlockingBytecode = vaultA.unlockFollower(0);
  verifyEvalAllInputs(tx, sourceOutputs, '2e')
}

// 2f. Stream 1 1,014B boundary (23 inputs = 966B <= 982 vs 24 inputs = 1,008B > 982)
for (const n of [23, 24]) {
  const tx = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) => makeInput(100 + i)),
    outputs: [p2shOut(vaultB.lockingBytecode, 1000n)],
  };
  const sourceOutputs = tx.inputs.map(() => p2shOut(vaultA.lockingBytecode, 1000n));
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs, inputIndex: 0, txFlags: 0x01 });
  for (let i = 1; i < n; i++) tx.inputs[i].unlockingBytecode = vaultA.unlockFollower(0);
  verifyAllInputs(tx, sourceOutputs);
}
console.log('PASS: all positive & boundary spend vectors');

// ============================================================================
// 3. Adversarial Negative Vectors
// ============================================================================
const expectFail = (tx, sourceOutputs, idx, label) => {
  assert.equal(
    evalInputPasses(tx, sourceOutputs, idx),
    false,
    `expected input ${idx} eval failure: ${label}`,
  );
  assert.notEqual(
    vm.verify({ inputIndex: 0, sourceOutputs, transaction: tx }),
    true,
    `expected tx verify failure: ${label}`,
  );
};

// 3a. Follower self-delegation (leader_idx == INPUTINDEX)
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(60)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n)];
  tx.inputs[0].unlockingBytecode = vaultA.unlockFollower(0);
  expectFail(tx, src, 0, 'follower self-delegation');
}

// 3b. Follower with prepended 0x21 0x01... dummy push (CLEANSTACK)
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(61)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n)];
  const dummy = concat(Uint8Array.of(0x01), new Uint8Array(32));
  tx.inputs[0].unlockingBytecode = concat(pushBytes(dummy), vaultA.unlockFollower(0));
  expectFail(tx, src, 0, 'follower prepended 0x2101 CLEANSTACK');
}

// 3c. Follower pointing to tx_flags = 0x00 leader
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(62), makeInput(63)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n), p2shOut(vaultA.lockingBytecode, 2000n)];
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs: src, inputIndex: 0, txFlags: 0x00 });
  tx.inputs[1].unlockingBytecode = vaultA.unlockFollower(0);
  assert.equal(evalInputPasses(tx, src, 0), true, '3c: 0x00 leader input 0 itself passes');
  expectFail(tx, src, 1, 'follower pointing to 0x00 leader');
}

// 3d. Follower pointing to different scriptPubKey 0x01 leader
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(64), makeInput(65)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultB.lockingBytecode, 2000n), p2shOut(vaultA.lockingBytecode, 2000n)];
  tx.inputs[0].unlockingBytecode = vaultB.signHybrid({ tx, sourceOutputs: src, inputIndex: 0, txFlags: 0x01 });
  tx.inputs[1].unlockingBytecode = vaultA.unlockFollower(0);
  expectFail(tx, src, 1, 'follower pointing to foreign scriptPubKey');
}

// 3e. Two tx_flags = 0x01 leaders of the same scriptPubKey (rejected by uniqueness guard)
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(66), makeInput(67)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n), p2shOut(vaultA.lockingBytecode, 2000n)];
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs: src, inputIndex: 0, txFlags: 0x01 });
  tx.inputs[1].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs: src, inputIndex: 1, txFlags: 0x01 });
  expectFail(tx, src, 0, 'dual 0x01 leaders input 0');
  expectFail(tx, src, 1, 'dual 0x01 leaders input 1');
}

// 3f. Mixed 0x01 + 0x00 leaders of the same scriptPubKey (rejected by 0x01 leader)
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(68), makeInput(69)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n), p2shOut(vaultA.lockingBytecode, 2000n)];
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs: src, inputIndex: 0, txFlags: 0x01 });
  tx.inputs[1].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs: src, inputIndex: 1, txFlags: 0x00 });
  expectFail(tx, src, 0, 'mixed 0x01 + 0x00 rejected by 0x01 leader');
}

// 3g. Invalid tx_flags (0x02, 0x80)
for (const badFlag of [0x02, 0x80]) {
  const tx = { version: 2, locktime: 0, inputs: [makeInput(70)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n)];
  tx.inputs[0].unlockingBytecode = vaultA.signHybrid({ tx, sourceOutputs: src, inputIndex: 0, txFlags: badFlag });
  expectFail(tx, src, 0, `invalid tx_flags 0x${badFlag.toString(16)}`);
}

// 3h. Strict NULLFAIL: empty compound_sig -> clean <0> soft-fail; 0-byte pq_sig -> abort
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(71)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n)];
  const digest = computeHybAggDigest({ tx, sourceOutputs: src, inputIndex: 0, txFlags: 0x00 });
  const flagMsg = concat(Uint8Array.of(0x00), digest);

  // Empty compound_sig: no VM error, leaves single empty byte array (false) on stack
  tx.inputs[0].unlockingBytecode = concat(
    pushBytes(flagMsg),
    pushBytes(new Uint8Array()),
    pushBytes(vaultA.compoundPk),
    pushBytes(vaultA.mockBody),
    pushBytes(vaultA.txBuilder),
    pushNum(1),
    pushBytes(vaultA.redeem),
  );
  const emptyEval = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  assert.equal(emptyEval.error, undefined, 'empty sig should soft-fail without abort');
  assert.equal(emptyEval.stack.length, 1);
  assert.equal(emptyEval.stack[0].length, 0);

  // Non-empty compound_sig with 0-byte pq_sig: must abort
  const secpSig = libauth.secp256k1.signMessageHashSchnorr(vaultA.secpPriv, sha256(digest));
  tx.inputs[0].unlockingBytecode = concat(
    pushBytes(flagMsg),
    pushBytes(concat(Uint8Array.of(0x40), secpSig)),
    pushBytes(vaultA.compoundPk),
    pushBytes(vaultA.mockBody),
    pushBytes(vaultA.txBuilder),
    pushNum(1),
    pushBytes(vaultA.redeem),
  );
  const zeroPqEval = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  assert.ok(zeroPqEval.error, '0-byte pq_sig must abort');
}

// 3i. Non-canonical branch selector 0x0100 & out-of-range follower index
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(72)], outputs: [p2shOut(vaultB.lockingBytecode, 1000n)] };
  const src = [p2shOut(vaultA.lockingBytecode, 2000n)];
  tx.inputs[0].unlockingBytecode = concat(pushNum(5), pushNum(2), pushBytes(vaultA.redeem));
  expectFail(tx, src, 0, 'out-of-range follower index');
  tx.inputs[0].unlockingBytecode = concat(pushBytes(unhex('0100')), pushBytes(vaultA.redeem));
  expectFail(tx, src, 0, 'non-canonical selector 0x0100');
}
console.log('PASS: all adversarial negative vectors');

// ============================================================================
// 4. Multi-Input Fan-In Benchmark (Exact Wrapper + tx_builder opCost & Hash Iters)
// ============================================================================
// Uses enableFillers: true (exact 326B redeemScript) to measure exact leader & follower overhead.
const benchVault = makeVault(9, { enableFillers: true, sigLen: 7856 });
assert.equal(benchVault.redeem.length, 326);

// Measure mock PQ body cost alone so we isolate exact (prevout_0 + tx_builder + hybrid_cds_prefix) cost
const mockSoloCost = (() => {
  const msg = sha256(Uint8Array.of(0x99));
  const sig = mockPqSign(benchVault.pqPk, msg, 7856);
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [{ ...makeInput(999), unlockingBytecode: concat(pushBytes(sig), pushBytes(msg), pushBytes(benchVault.pqPk)) }],
    outputs: [p2shOut(unhex('6a'), 0n)],
  };
  return getMetrics({ inputIndex: 0, sourceOutputs: [p2shOut(benchVault.mockBody, 1000n)], transaction: tx });
})();

// SLH-DSA-128s reference limits at L = 10,000B (F_main = 673): opCostLimit = 8,032,800; hashLimit = 5,020.
// Approx slhdsa_cds_body alone: ~6,960,000 avg opCost, ~4,325 avg hashIters (WOTS+ sigma ~159 iters).
const SLH_L10K_OP_LIMIT = (10000 + 41) * 800;
const SLH_L10K_HASH_LIMIT = Math.floor((10000 + 41) / 2);
const SLH_BODY_AVG_OP = 6_960_000;
const SLH_BODY_AVG_HASH = 4_325;

const rows = [];
for (const n of [1, 10, 23, 24, 50, 75, 90, 100, 115, 130, 150, 200]) {
  const tx = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) => makeInput(1000 + i)),
    outputs: [p2shOut(vaultB.lockingBytecode, 1000n)],
  };
  const src = tx.inputs.map(() => p2shOut(benchVault.lockingBytecode, 1000n));
  tx.inputs[0].unlockingBytecode = benchVault.signHybrid({
    tx,
    sourceOutputs: src,
    inputIndex: 0,
    txFlags: n === 1 ? 0x00 : 0x01,
  });
  for (let i = 1; i < n; i++) tx.inputs[i].unlockingBytecode = benchVault.unlockFollower(0);
  verifyAllInputs(tx, src);

  const leaderM = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  const followerM = n > 1 ? getMetrics({ inputIndex: 1, sourceOutputs: src, transaction: tx }) : null;
  const wrapperOp = leaderM.opCost - mockSoloCost.opCost;
  const wrapperHash = leaderM.hashIters - mockSoloCost.hashIters + 10; // +10 for real 613B slhdsa_cds_body SHA256 vs mock
  const projSlhOp = wrapperOp + SLH_BODY_AVG_OP;
  const projSlhHash = wrapperHash + SLH_BODY_AVG_HASH;
  const estTxBytes = 10 + 10041 + (n - 1) * (41 + 331) + 43; // real 10,000B SLH leader + followers

  rows.push({
    inputs: n,
    wrapperOpCost: wrapperOp,
    wrapperHashIters: wrapperHash,
    followerOpCost: followerM?.opCost ?? 0,
    followerHashIters: followerM?.hashIters ?? 0,
    estSlhTxBytes: estTxBytes,
    projSlhAvgOpCost: projSlhOp,
    opHeadroom: SLH_L10K_OP_LIMIT - projSlhOp,
    projSlhAvgHash: projSlhHash,
    hashHeadroom: SLH_L10K_HASH_LIMIT - projSlhHash,
  });
}

console.log('\nFan-In Benchmark (BCH-only P2SH32 inputs, 326B redeemScript, projected SLH-DSA-128s at L=10,000B):');
console.table(rows);
