// BCH_2026_05 VM verification and multi-input fan-in benchmark for Universal PQ Vault v4.1 (Profiles A, B, C).
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v4-slhdsa-128s.template.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

const TEMPLATE_URL = new URL(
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

const compactSizeBig = (n) => {
  const v = BigInt(n);
  if (v < 0xfdn) return Uint8Array.of(Number(v));
  if (v <= 0xffffn) return Uint8Array.of(0xfd, Number(v & 0xffn), Number((v >> 8n) & 0xffn));
  if (v <= 0xffffffffn) return concat(Uint8Array.of(0xfe), u32le(Number(v)));
  return concat(Uint8Array.of(0xff), u64le(v));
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
  assert.equal(abs, 0n, `num2bin overflow for ${value} in ${len}B`);
  if (neg) {
    assert.equal(out[len - 1] & 0x80, 0);
    out[len - 1] |= 0x80;
  }
  return out;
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

const bindOutpoint = (spendScript, tx, inputIndex) => {
  const curr = tx.inputs[inputIndex];
  return concat(
    spendScript,
    rev(curr.outpointTransactionHash),
    num2bin(BigInt(curr.outpointIndex >>> 0), 5),
  );
};

// BIP143 + BCH SIGHASH_FORKID + SIGHASH_UTXOS preimage (supports plain BCH and CashTokens outputs)
const encodeTxOut = (out) => {
  let prefix = new Uint8Array();
  if (out.token) {
    const capMap = { none: 0, mutable: 1, minting: 2 };
    const hasAmt = out.token.amount > 0n;
    const nft = out.token.nft;
    const hasNft = nft !== undefined;
    const comm = nft?.commitment ?? new Uint8Array();
    const hasComm = hasNft && comm.length > 0;
    const bitfield =
      (hasComm ? 0x40 : 0) |
      (hasNft ? 0x20 : 0) |
      (hasAmt ? 0x10 : 0) |
      (hasNft ? capMap[nft.capability] : 0);
    prefix = concat(
      Uint8Array.of(0xef),
      rev(out.token.category),
      Uint8Array.of(bitfield),
      ...(hasComm ? [compactSize(comm.length), comm] : []),
      ...(hasAmt ? [compactSizeBig(out.token.amount)] : []),
    );
  }
  const scriptWithPrefix = concat(prefix, out.lockingBytecode);
  return concat(u64le(out.valueSatoshis), compactSize(scriptWithPrefix.length), scriptWithPrefix);
};

const computeBchSighashMid = ({ tx, sourceOutputs, inputIndex, scriptCode, ht }) => {
  const base = ht & 0x1f;
  const anyoneCanPay = (ht & 0x80) !== 0;
  const utxos = (ht & 0x20) !== 0;
  const zero32 = new Uint8Array(32);

  const hashPrevouts = anyoneCanPay
    ? zero32
    : hash256(
        concat(
          ...tx.inputs.map((inp) =>
            concat(rev(inp.outpointTransactionHash), u32le(inp.outpointIndex)),
          ),
        ),
      );

  const hashUtxos = utxos
    ? hash256(concat(...sourceOutputs.map(encodeTxOut)))
    : new Uint8Array();

  const hashSequence =
    anyoneCanPay || base === 2 || base === 3
      ? zero32
      : hash256(concat(...tx.inputs.map((inp) => u32le(inp.sequenceNumber))));

  let hashOutputs = zero32;
  if (base !== 2 && base !== 3) {
    hashOutputs = hash256(concat(...tx.outputs.map(encodeTxOut)));
  } else if (base === 3 && inputIndex < tx.outputs.length) {
    hashOutputs = hash256(encodeTxOut(tx.outputs[inputIndex]));
  }

  const curr = tx.inputs[inputIndex];
  const preimage = concat(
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
  );
  return sha256(preimage);
};

// Off-chain SHA256-S16 & 'HYB-AGG\x01' digest
const s16Hash = (ivNum, chunks) => {
  let state = num2bin(BigInt(ivNum), 32);
  let len = 0n;
  for (const data of chunks) {
    len += BigInt(data.length);
    let off = 0;
    while (data.length - off > 1014 - state.length) {
      const space = 1014 - state.length;
      state = sha256(concat(state, data.subarray(off, off + space), Uint8Array.of(0x00)));
      off += space;
    }
    state = concat(state, data.subarray(off));
  }
  return sha256(concat(state, num2bin(len, 8), Uint8Array.of(0x01)));
};

const encodeAggTxOut = (out) => {
  if (!out.token) {
    return concat(num2bin(out.valueSatoshis, 8), Uint8Array.of(0x00), sha256(out.lockingBytecode));
  }
  const capByte =
    out.token.nft?.capability === 'mutable'
      ? 0x01
      : out.token.nft?.capability === 'minting'
        ? 0x02
        : 0x00;
  const pad33Cat = concat(rev(out.token.category), Uint8Array.of(capByte));
  const comm = out.token.nft?.commitment ?? new Uint8Array();
  return concat(
    num2bin(out.valueSatoshis, 8),
    Uint8Array.of(0x01),
    num2bin(out.token.amount, 8),
    pad33Cat,
    sha256(comm),
    sha256(out.lockingBytecode),
  );
};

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
    prevRecs.push(encodeAggTxOut(sourceOutputs[i]));
  }
  const outRecs = [];
  for (let j = tx.outputs.length - 1; j >= 0; j--) outRecs.push(encodeAggTxOut(tx.outputs[j]));
  const curr = tx.inputs[inputIndex];
  const preimage = concat(
    unhex('4859422d41474701'),
    Uint8Array.of(txFlags),
    num2bin(BigInt(tx.version | 0), 5),
    num2bin(BigInt(tx.locktime >>> 0), 5),
    num2bin(BigInt(inputIndex), 4),
    num2bin(BigInt(tx.inputs.length), 4),
    num2bin(BigInt(tx.outputs.length), 4),
    rev(curr.outpointTransactionHash),
    num2bin(BigInt(curr.outpointIndex >>> 0), 5),
    s16Hash(1, inRecs),
    s16Hash(2, prevRecs),
    s16Hash(3, outRecs),
  );
  assert.equal(preimage.length, 164);
  return sha256(preimage);
};

// Deterministic strict-NULLFAIL mock PQ plug-in: [sig, raw_msg, pk] -> [valid]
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
const mockPqSign = (pqPk, rawMsg, totalLen = 7856) =>
  concat(sha256(concat(pqPk, rawMsg)), new Uint8Array(totalLen - 32));

const raw = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));
const vm = await libauth.createVirtualMachineBch2026();

// 1. Print exact canonical module sizes & SHA-256 digests from unmodified template
const modSummary = (() => {
  const compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_secp_pk: { script: `<0x02${'11'.repeat(32)}>` },
      param_pq_pk: { script: `<0x${'22'.repeat(32)}>` },
      _redeem_a: { script: raw.scripts.prevout_a.script },
      _redeem_b: { script: raw.scripts.prevout_b.script },
      _redeem_c: { script: raw.scripts.prevout_c.script },
    },
  });
  const c = (id) => {
    const r = compiler.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const ids = [
    '_redeem_a',
    'router_a',
    'router_b',
    'router_c',
    'cs_cds_tail',
    'hybrid_cds_prefix',
    's16_flush',
    'tok_in_prefix',
    'tok_out_prefix',
    'tx_builder',
    'verifier_body',
    'slhdsa_cds_body',
  ];
  return Object.fromEntries(
    ids.map((id) => {
      const b = c(id);
      return [id, { len: b.length, sha256: '0x' + hex(sha256(b)) }];
    }),
  );
})();
console.log('Compiled v4.1 Modules:', modSummary);

// Spend-script builders (Layer 3)
const buildFillerCheck = (F) =>
  F > 0 ? concat(Uint8Array.of(0x00), pushNum(F), unhex('8088')) : new Uint8Array(); // <0> <F> OP_NUM2BIN OP_EQUALVERIFY

const buildCsCdsSpendScript = ({ mid, ht, secpPk, csCdsTail, F, agg }) =>
  concat(
    buildFillerCheck(F),
    pushBytes(mid),
    pushBytes(Uint8Array.of(ht)),
    pushBytes(secpPk),
    pushBytes(csCdsTail),
    unhex('5789578a'), // <7> OP_DEFINE <7> OP_INVOKE
    agg ? unhex('4f88') : new Uint8Array(), // <-1> OP_EQUALVERIFY
  );

const buildTxBuilderSpendScript = ({ digest, txBuilder, F, agg }) =>
  concat(
    buildFillerCheck(F),
    agg ? unhex('4f88') : new Uint8Array(),
    agg ? Uint8Array.of(0x51) : unhex('0100'), // <0x01> vs exact 1-byte <0x00>
    txBuilder,
    pushBytes(digest),
    Uint8Array.of(0x88), // OP_EQUALVERIFY
  );

// Vault factory for Profiles A, B, C
const makeVaults = (seedByte, { sigLen = 7856 } = {}) => {
  const secpPriv = sha256(Uint8Array.of(0x11, seedByte));
  const secpPub = libauth.secp256k1.derivePublicKeyCompressed(secpPriv);
  if (typeof secpPub === 'string') throw new Error(secpPub);
  const pqPk = sha256(Uint8Array.of(0x22, seedByte));
  const escPk = sha256(Uint8Array.of(0x33, seedByte));
  const compoundPk = concat(secpPub, Uint8Array.of(0x08), pqPk);

  const compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_compound_pk: { script: `<0x${hex(compoundPk)}>` },
      param_secp_pk: { script: `<0x${hex(secpPub)}>` },
      param_pq_pk: { script: `<0x${hex(pqPk)}>` },
      param_esc_pq_pk: { script: `<0x${hex(escPk)}>` },
      plugin_main_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
      plugin_esc_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
      _redeem_a: { script: raw.scripts.prevout_a.script },
      _redeem_b: { script: raw.scripts.prevout_b.script },
      _redeem_c: { script: raw.scripts.prevout_c.script },
    },
  });
  const c = (id) => {
    const r = compiler.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };

  const csCdsTail = c('cs_cds_tail');
  const txBuilder = c('tx_builder');
  const verifierBody = c('verifier_body');
  const mockBody = c('plugin_esc_pq_cds_body');
  const routerA = c('router_a');
  const routerB = c('router_b');
  const routerC = c('router_c');
  const redeemA = c('_redeem_a');
  const redeemB = c('_redeem_b');
  const redeemC = c('_redeem_c');
  const lockA = concat(unhex('aa20'), hash256(redeemA), unhex('87'));
  const lockB = concat(unhex('aa20'), hash256(redeemB), unhex('87'));
  const lockC = concat(unhex('aa20'), hash256(redeemC), unhex('87'));

  const signSchnorr = (priv, msgHash) => {
    const s = libauth.secp256k1.signMessageHashSchnorr(priv, msgHash);
    if (typeof s === 'string') throw new Error(s);
    return s;
  };

  const signDer = (priv, msgHash) => {
    const s = libauth.secp256k1.signMessageHashDER(priv, msgHash);
    if (typeof s === 'string') throw new Error(s);
    return s;
  };

  const unlockFollower = (redeem, leaderIdx) => concat(pushNum(leaderIdx), pushBytes(redeem));

  // Profile A Hybrid (cs_cds_tail)
  const signAHybridCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 800, agg = true }) => {
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsTail, ht });
    const secpTxSig = signSchnorr(secpPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: secpPub, csCdsTail, F, agg });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const secpCdsSig = signSchnorr(secpPriv, sha256(signedMsg)); // CDS hashes raw signedMsg internally
    const pqSig = mockPqSign(pqPk, signedMsg, sigLen); // Pure PQ signs raw signedMsg
    const compoundSig = concat(Uint8Array.of(0x40), secpCdsSig, pqSig);
    return {
      spendScript,
      unlockingBytecode: concat(
        ...(agg ? [Uint8Array.of(0x4f)] : []),
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(spendScript),
        pushBytes(compoundSig),
        pushBytes(compoundPk),
        pushBytes(verifierBody),
        pushNum(1),
        pushBytes(routerA),
        pushBytes(redeemA),
      ),
    };
  };

  // Profile A or B Escape (tx_builder, 0 OP_CHECKSIG)
  const signEscapeTxBuilder = ({ profile, tx, sourceOutputs, inputIndex, F = 800, agg = true }) => {
    const router = profile === 'A' ? routerA : routerB;
    const redeem = profile === 'A' ? redeemA : redeemB;
    const digest = computeHybAggDigest({ tx, sourceOutputs, inputIndex, txFlags: agg ? 0x01 : 0x00 });
    const spendScript = buildTxBuilderSpendScript({ digest, txBuilder, F, agg });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const escSig = mockPqSign(escPk, signedMsg, sigLen);
    return {
      spendScript,
      unlockingBytecode: concat(
        ...(agg ? [Uint8Array.of(0x4f)] : []),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(spendScript),
        pushBytes(escSig),
        pushBytes(escPk),
        pushBytes(mockBody),
        pushNum(0),
        pushBytes(router),
        pushBytes(redeem),
      ),
    };
  };

  // Profile B Classical Schnorr (scriptCode = router_b)
  const signBClassical = ({ tx, sourceOutputs, inputIndex, ht = 0x61, useDer = false }) => {
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: routerB, ht });
    const rawSig = useDer ? signDer(secpPriv, sha256(mid)) : signSchnorr(secpPriv, sha256(mid));
    const secpSigHt = concat(rawSig, Uint8Array.of(ht));
    const requireNeg1 = (ht & 0xdf) === 0x41;
    return concat(
      ...(requireNeg1 ? [Uint8Array.of(0x4f)] : []),
      pushBytes(secpSigHt),
      pushBytes(secpPub),
      pushNum(1),
      pushBytes(routerB),
      pushBytes(redeemB),
    );
  };

  // Profile C Pure-PQ with ephemeral cs_cds_tail
  const signCPurePqCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 800, agg = true }) => {
    const ephPriv = sha256(concat(Uint8Array.of(0xee, seedByte), u32le(inputIndex)));
    const ephPub = libauth.secp256k1.derivePublicKeyCompressed(ephPriv);
    if (typeof ephPub === 'string') throw new Error(ephPub);
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsTail, ht });
    const secpTxSig = signSchnorr(ephPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: ephPub, csCdsTail, F, agg });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const pqSig = mockPqSign(pqPk, signedMsg, sigLen);
    return {
      spendScript,
      unlockingBytecode: concat(
        ...(agg ? [Uint8Array.of(0x4f)] : []),
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(spendScript),
        pushBytes(pqSig),
        pushBytes(mockBody),
        pushBytes(routerC),
        pushBytes(redeemC),
      ),
    };
  };

  // Profile C Pure-PQ with tx_builder (0 OP_CHECKSIG)
  const signCPurePqTxBuilder = ({ tx, sourceOutputs, inputIndex, F = 800, agg = true }) => {
    const digest = computeHybAggDigest({ tx, sourceOutputs, inputIndex, txFlags: agg ? 0x01 : 0x00 });
    const spendScript = buildTxBuilderSpendScript({ digest, txBuilder, F, agg });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const pqSig = mockPqSign(pqPk, signedMsg, sigLen);
    return {
      spendScript,
      unlockingBytecode: concat(
        ...(agg ? [Uint8Array.of(0x4f)] : []),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(spendScript),
        pushBytes(pqSig),
        pushBytes(mockBody),
        pushBytes(routerC),
        pushBytes(redeemC),
      ),
    };
  };

  return {
    secpPriv,
    secpPub,
    pqPk,
    escPk,
    compoundPk,
    csCdsTail,
    txBuilder,
    verifierBody,
    mockBody,
    routerA,
    routerB,
    routerC,
    redeemA,
    redeemB,
    redeemC,
    lockA,
    lockB,
    lockC,
    unlockFollower,
    signSchnorr,
    signDer,
    signAHybridCsCds,
    signEscapeTxBuilder,
    signBClassical,
    signCPurePqCsCds,
    signCPurePqTxBuilder,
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

const verifyInputs = (tx, sourceOutputs, indices, label) => {
  for (const i of indices) {
    const res = vm.verify({ inputIndex: i, sourceOutputs, transaction: tx });
    assert.equal(res, true, `${label} input ${i} failed: ${res}`);
  }
};

const verifyAllInputs = (tx, sourceOutputs, label) =>
  verifyInputs(tx, sourceOutputs, tx.inputs.map((_, i) => i), label);

const makeInput = (seed, vout = 0, seq = 0xffffffff) => ({
  outpointTransactionHash: sha256(Uint8Array.of(0xaa, seed & 0xff, (seed >> 8) & 0xff)),
  outpointIndex: vout,
  sequenceNumber: seq,
  unlockingBytecode: new Uint8Array(),
});

const plainOut = (lockingBytecode, valueSatoshis = 100000n) => ({
  lockingBytecode,
  valueSatoshis,
});

const tokenOut = (lockingBytecode, valueSatoshis, token) => ({
  lockingBytecode,
  valueSatoshis,
  token,
});

// ============================================================================
// 1. Core Positive & Negative Sanity Vectors (Profiles A, B, C)
// ============================================================================
const v = makeVaults(1);
const destLock = v.lockC;

// Profile A: Hybrid cs_cds_tail (agg + single), Escape tx_builder (agg)
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(1), makeInput(2), makeInput(3)], outputs: [plainOut(destLock, 299000n)] };
  const src = tx.inputs.map(() => plainOut(v.lockA));
  tx.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemA, 1);
  tx.inputs[1].unlockingBytecode = v.signAHybridCsCds({ tx, sourceOutputs: src, inputIndex: 1, agg: true }).unlockingBytecode;
  tx.inputs[2].unlockingBytecode = v.unlockFollower(v.redeemA, 1);
  verifyAllInputs(tx, src, 'A-hybrid-agg');

  const txS = { version: 2, locktime: 0, inputs: [makeInput(4)], outputs: [plainOut(destLock, 99000n)] };
  const srcS = [plainOut(v.lockA)];
  txS.inputs[0].unlockingBytecode = v.signAHybridCsCds({ tx: txS, sourceOutputs: srcS, inputIndex: 0, ht: 0x43, agg: false }).unlockingBytecode;
  verifyAllInputs(txS, srcS, 'A-hybrid-single-SIGHASH_SINGLE');

  const txE = { version: 2, locktime: 0, inputs: [makeInput(5), makeInput(6)], outputs: [plainOut(destLock, 199000n)] };
  const srcE = txE.inputs.map(() => plainOut(v.lockA));
  txE.inputs[0].unlockingBytecode = v.signEscapeTxBuilder({ profile: 'A', tx: txE, sourceOutputs: srcE, inputIndex: 0, agg: true }).unlockingBytecode;
  txE.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(txE, srcE, 'A-escape-txb-agg');
}

// Profile B: Classical 0x61 (agg), Classical 0x43 (non-agg), Escape tx_builder (agg)
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(10), makeInput(11)], outputs: [plainOut(destLock, 199000n)] };
  const src = tx.inputs.map(() => plainOut(v.lockB));
  tx.inputs[0].unlockingBytecode = v.signBClassical({ tx, sourceOutputs: src, inputIndex: 0, ht: 0x61 });
  tx.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyAllInputs(tx, src, 'B-classical-agg');

  // Profile B Classical also accepts ht = 0x41 (SIGHASH_ALL | FORKID) and legacy DER ECDSA
  const tx41 = { version: 2, locktime: 0, inputs: [makeInput(15), makeInput(16)], outputs: [plainOut(destLock, 199000n)] };
  const src41 = tx41.inputs.map(() => plainOut(v.lockB));
  tx41.inputs[0].unlockingBytecode = v.signBClassical({ tx: tx41, sourceOutputs: src41, inputIndex: 0, ht: 0x41 });
  tx41.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyAllInputs(tx41, src41, 'B-classical-0x41-agg');

  tx41.inputs[0].unlockingBytecode = v.signBClassical({ tx: tx41, sourceOutputs: src41, inputIndex: 0, ht: 0x61, useDer: true });
  verifyAllInputs(tx41, src41, 'B-classical-DER-agg');

  const txS = { version: 2, locktime: 0, inputs: [makeInput(12)], outputs: [plainOut(destLock, 99000n)] };
  const srcS = [plainOut(v.lockB)];
  txS.inputs[0].unlockingBytecode = v.signBClassical({ tx: txS, sourceOutputs: srcS, inputIndex: 0, ht: 0x43 });
  verifyAllInputs(txS, srcS, 'B-classical-SIGHASH_SINGLE');

  const txE = { version: 2, locktime: 0, inputs: [makeInput(13), makeInput(14)], outputs: [plainOut(destLock, 199000n)] };
  const srcE = txE.inputs.map(() => plainOut(v.lockB));
  txE.inputs[0].unlockingBytecode = v.signEscapeTxBuilder({ profile: 'B', tx: txE, sourceOutputs: srcE, inputIndex: 0, agg: true }).unlockingBytecode;
  txE.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyAllInputs(txE, srcE, 'B-escape-txb-agg');
}

// Profile C: Pure-PQ ephemeral cs_cds_tail (agg) & tx_builder (agg)
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(20), makeInput(21)], outputs: [plainOut(destLock, 199000n)] };
  const src = tx.inputs.map(() => plainOut(v.lockC));
  tx.inputs[0].unlockingBytecode = v.signCPurePqCsCds({ tx, sourceOutputs: src, inputIndex: 0, agg: true }).unlockingBytecode;
  tx.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(tx, src, 'C-ephemeral-cs-cds-agg');

  const tx2 = { version: 2, locktime: 0, inputs: [makeInput(22), makeInput(23)], outputs: [plainOut(destLock, 199000n)] };
  const src2 = tx2.inputs.map(() => plainOut(v.lockC));
  tx2.inputs[0].unlockingBytecode = v.signCPurePqTxBuilder({ tx: tx2, sourceOutputs: src2, inputIndex: 0, agg: true }).unlockingBytecode;
  tx2.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(tx2, src2, 'C-txb-agg');
}

// CashTokens runtime vectors: Mode 1 (cs_cds_tail) + Mode 2 (tok_in_prefix, tok_out_prefix, s16_flush)
{
  const catA = sha256(Uint8Array.of(0xc1));
  const catB = sha256(Uint8Array.of(0xc2));
  const catC = sha256(Uint8Array.of(0xc3));
  const catD = sha256(Uint8Array.of(0xc4));
  const sampleTokens = [
    { amount: 500n, category: catA },
    { amount: 0n, category: catB, nft: { capability: 'none', commitment: unhex('deadbeef') } },
    { amount: 0n, category: catC, nft: { capability: 'mutable', commitment: unhex('cafe') } },
    { amount: 100000n, category: catD, nft: { capability: 'minting', commitment: new Uint8Array() } },
  ];

  // Mode 1 (Profile A cs_cds_tail) with mixed BCH-only + all 4 CashTokens flavors
  const srcM1 = [plainOut(v.lockA), ...sampleTokens.map((t) => tokenOut(v.lockA, 10000n, t))];
  const txM1 = {
    version: 2,
    locktime: 0,
    inputs: srcM1.map((_, i) => makeInput(60 + i)),
    outputs: [plainOut(destLock, 99000n), ...sampleTokens.map((t) => tokenOut(destLock, 10000n, t))],
  };
  txM1.inputs[0].unlockingBytecode = v.signAHybridCsCds({ tx: txM1, sourceOutputs: srcM1, inputIndex: 0, agg: true }).unlockingBytecode;
  for (let i = 1; i < txM1.inputs.length; i++) txM1.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(txM1, srcM1, 'A-cs-cds-cashtokens');

  // Mode 2 (Profile A Escape tx_builder) with mixed BCH-only + all 4 CashTokens flavors
  const txM2 = { ...txM1, inputs: srcM1.map((_, i) => makeInput(70 + i)) };
  txM2.inputs[0].unlockingBytecode = v.signEscapeTxBuilder({ profile: 'A', tx: txM2, sourceOutputs: srcM1, inputIndex: 0, agg: true }).unlockingBytecode;
  for (let i = 1; i < txM2.inputs.length; i++) txM2.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(txM2, srcM1, 'A-escape-txb-cashtokens');

  // Mode 2 (Profile C tx_builder) 10 token inputs -> 10 token outputs (1,140B payload + 32B IV > 1,014B -> triggers s16_flush in Streams 2 & 3)
  const tenToks = Array.from({ length: 10 }, (_, i) => sampleTokens[i % sampleTokens.length]);
  const srcFlush = tenToks.map((t) => tokenOut(v.lockC, 10000n, t));
  const txFlush = {
    version: 2,
    locktime: 0,
    inputs: tenToks.map((_, i) => makeInput(80 + i)),
    outputs: tenToks.map((t, i) => tokenOut(destLock, i === 0 ? 9000n : 10000n, t)),
  };
  txFlush.inputs[0].unlockingBytecode = v.signCPurePqTxBuilder({ tx: txFlush, sourceOutputs: srcFlush, inputIndex: 0, agg: true }).unlockingBytecode;
  for (let i = 1; i < txFlush.inputs.length; i++) txFlush.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(txFlush, srcFlush, 'C-txb-cashtokens-s16-flush');
}

// Zero-script-change P2SH20 smoke test (same 57B redeemC under lockingType = 'p2sh20')
{
  const p2sh20Compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      prevout_c: { ...raw.scripts.prevout_c, lockingType: 'p2sh20' },
      param_pq_pk: { script: `<0x${hex(v.pqPk)}>` },
      plugin_main_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
    },
  });
  const lockC20Res = p2sh20Compiler.generateBytecode({ scriptId: 'prevout_c', data: {} });
  assert.equal(lockC20Res.success, true);
  assert.equal(lockC20Res.bytecode.length, 23);
  const src20 = [plainOut(lockC20Res.bytecode), plainOut(lockC20Res.bytecode)];
  const tx20 = { version: 2, locktime: 0, inputs: [makeInput(95), makeInput(96)], outputs: [plainOut(destLock, 199000n)] };
  tx20.inputs[0].unlockingBytecode = v.signCPurePqCsCds({ tx: tx20, sourceOutputs: src20, inputIndex: 0, agg: true }).unlockingBytecode;
  tx20.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(tx20, src20, 'P2SH20-C-cs-cds-agg');
  tx20.inputs[0].unlockingBytecode = v.signCPurePqTxBuilder({ tx: tx20, sourceOutputs: src20, inputIndex: 0, agg: true }).unlockingBytecode;
  verifyAllInputs(tx20, src20, 'P2SH20-C-txb-agg');
}

// Negative & edge-case checks across Layers 1, 2, and 3
{
  // Prepending <-1> to non-agg Profile A fails CLEANSTACK
  const tx1 = { version: 2, locktime: 0, inputs: [makeInput(30)], outputs: [plainOut(destLock, 99000n)] };
  const src1 = [plainOut(v.lockA)];
  const baseUnlock = v.signAHybridCsCds({ tx: tx1, sourceOutputs: src1, inputIndex: 0, agg: false }).unlockingBytecode;
  tx1.inputs[0].unlockingBytecode = concat(Uint8Array.of(0x4f), baseUnlock);
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src1, transaction: tx1 }), true, 'injected <-1> must fail CLEANSTACK');

  // Mixed Profile B classical leader (315B) + Escape tx_builder leader rejected by <64B guard
  const tx2 = { version: 2, locktime: 0, inputs: [makeInput(31), makeInput(32)], outputs: [plainOut(destLock, 199000n)] };
  const src2 = [plainOut(v.lockB), plainOut(v.lockB)];
  tx2.inputs[0].unlockingBytecode = v.signEscapeTxBuilder({ profile: 'B', tx: tx2, sourceOutputs: src2, inputIndex: 0, agg: true }).unlockingBytecode;
  tx2.inputs[1].unlockingBytecode = v.signBClassical({ tx: tx2, sourceOutputs: src2, inputIndex: 1, ht: 0x61 });
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src2, transaction: tx2 }), true, '<64B guard must reject 315B Profile B classical co-leader');

  // Layer 2 outpoint pinning: even a loose spend_script (<1> OP_DROP) cannot be replayed on a sibling UTXO
  const txRep0 = { version: 2, locktime: 0, inputs: [makeInput(100)], outputs: [plainOut(destLock, 99000n)] };
  const srcRep0 = [plainOut(v.lockC)];
  const looseSpend = unhex('5175'); // <1> OP_DROP -> []
  const looseSig = mockPqSign(v.pqPk, bindOutpoint(looseSpend, txRep0, 0));
  const looseUnlock = concat(pushBytes(looseSpend), pushBytes(looseSig), pushBytes(v.mockBody), pushBytes(v.routerC), pushBytes(v.redeemC));
  txRep0.inputs[0].unlockingBytecode = looseUnlock;
  assert.equal(vm.verify({ inputIndex: 0, sourceOutputs: srcRep0, transaction: txRep0 }), true, 'loose spend_script must pass on signed outpoint');
  const txRep1 = { version: 2, locktime: 0, inputs: [makeInput(101)], outputs: [plainOut(destLock, 99000n)] };
  txRep1.inputs[0].unlockingBytecode = looseUnlock;
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcRep0, transaction: txRep1 }), true, 'Layer 2 outpoint pinning must block replay on sibling UTXO');

  // Follower invariants: non-agg leader, Profile B ht=0x43, self-delegation, follower->follower, cross-scriptPubKey
  const txF = { version: 2, locktime: 0, inputs: [makeInput(102), makeInput(103)], outputs: [plainOut(destLock, 199000n)] };
  const srcFA = [plainOut(v.lockA), plainOut(v.lockA)];
  txF.inputs[0].unlockingBytecode = v.signAHybridCsCds({ tx: txF, sourceOutputs: srcFA, inputIndex: 0, agg: false }).unlockingBytecode;
  txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcFA, transaction: txF }), true, 'follower on non-agg Profile A must fail');

  const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
  txF.inputs[0].unlockingBytecode = v.signBClassical({ tx: txF, sourceOutputs: srcFB, inputIndex: 0, ht: 0x43 });
  txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcFB, transaction: txF }), true, 'follower on Profile B ht=0x43 must fail');

  const txSelf = { version: 2, locktime: 0, inputs: [makeInput(102)], outputs: [plainOut(destLock, 99000n)] };
  txSelf.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: [plainOut(v.lockA)], transaction: txSelf }), true, 'self-delegating follower must fail');

  txF.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemA, 1);
  txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcFA, transaction: txF }), true, 'paired follower-to-follower must fail');

  const srcCross = [plainOut(v.lockB), plainOut(v.lockA)];
  txF.inputs[0].unlockingBytecode = v.signBClassical({ tx: txF, sourceOutputs: srcCross, inputIndex: 0, ht: 0x61 });
  txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcCross, transaction: txF }), true, 'cross-scriptPubKey follower must fail');

  // Non-{0, 1} branch selectors (<2>, <-1>, <0x0100>) rejected by router_a & router_b
  const txSel = { version: 2, locktime: 0, inputs: [makeInput(104)], outputs: [plainOut(destLock, 99000n)] };
  const srcSelA = [plainOut(v.lockA)];
  const srcSelB = [plainOut(v.lockB)];
  const validA = v.signAHybridCsCds({ tx: txSel, sourceOutputs: srcSelA, inputIndex: 0, agg: false }).unlockingBytecode;
  const aTailLen = 1 + pushBytes(v.routerA).length + pushBytes(v.redeemA).length;
  const validB = v.signBClassical({ tx: txSel, sourceOutputs: srcSelB, inputIndex: 0, ht: 0x61 });
  const bTailLen = 1 + pushBytes(v.routerB).length + pushBytes(v.redeemB).length;
  for (const badSel of [pushNum(2), pushNum(-1), pushBytes(unhex('0100'))]) {
    txSel.inputs[0].unlockingBytecode = concat(validA.subarray(0, validA.length - aTailLen), badSel, pushBytes(v.routerA), pushBytes(v.redeemA));
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelA, transaction: txSel }), true, `router_a must reject selector ${hex(badSel)}`);
    txSel.inputs[0].unlockingBytecode = concat(validB.subarray(0, validB.length - bTailLen), badSel, pushBytes(v.routerB), pushBytes(v.redeemB));
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelB, transaction: txSel }), true, `router_b must reject selector ${hex(badSel)}`);
  }

  // Profile B classical ht gating: 0x41/0x61 without <-1> fail; 0x43 with <-1> fails CLEANSTACK
  for (const ht of [0x41, 0x61]) {
    const bOk = v.signBClassical({ tx: txSel, sourceOutputs: srcSelB, inputIndex: 0, ht });
    assert.equal(bOk[0], 0x4f);
    txSel.inputs[0].unlockingBytecode = bOk.subarray(1);
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelB, transaction: txSel }), true, `router_b ht=0x${ht.toString(16)} without <-1> must fail`);
  }
  const b43 = v.signBClassical({ tx: txSel, sourceOutputs: srcSelB, inputIndex: 0, ht: 0x43 });
  txSel.inputs[0].unlockingBytecode = concat(Uint8Array.of(0x4f), b43);
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelB, transaction: txSel }), true, 'router_b ht=0x43 with <-1> must fail CLEANSTACK');

  // tx_builder rejects invalid tx_flags (<0> empty and <0x02>)
  const txBadFlag = { version: 2, locktime: 0, inputs: [makeInput(105)], outputs: [plainOut(destLock, 99000n)] };
  const srcBadFlag = [plainOut(v.lockC)];
  const dig0 = computeHybAggDigest({ tx: txBadFlag, sourceOutputs: srcBadFlag, inputIndex: 0, txFlags: 0x00 });
  for (const badFlagPush of [Uint8Array.of(0x00), Uint8Array.of(0x52)]) {
    const badSpend = concat(badFlagPush, v.txBuilder, pushBytes(dig0), Uint8Array.of(0x88));
    const badSig = mockPqSign(v.pqPk, bindOutpoint(badSpend, txBadFlag, 0));
    txBadFlag.inputs[0].unlockingBytecode = concat(pushBytes(badSpend), pushBytes(badSig), pushBytes(v.mockBody), pushBytes(v.routerC), pushBytes(v.redeemC));
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcBadFlag, transaction: txBadFlag }), true, `tx_builder must reject tx_flags push ${hex(badFlagPush)}`);
  }

  // hybrid_cds_prefix strict NULLFAIL: 0x40 || secp_cds_sig (0-byte pq_sig) must abort
  const txNull = { version: 2, locktime: 0, inputs: [makeInput(106)], outputs: [plainOut(destLock, 99000n)] };
  const srcNull = [plainOut(v.lockA)];
  const midNull = computeBchSighashMid({ tx: txNull, sourceOutputs: srcNull, inputIndex: 0, scriptCode: v.csCdsTail, ht: 0x61 });
  const spendNull = buildCsCdsSpendScript({ mid: midNull, ht: 0x61, secpPk: v.secpPub, csCdsTail: v.csCdsTail, F: 0, agg: false });
  const secpCdsOnly = v.signSchnorr(v.secpPriv, sha256(bindOutpoint(spendNull, txNull, 0)));
  txNull.inputs[0].unlockingBytecode = concat(
    pushBytes(v.signSchnorr(v.secpPriv, sha256(midNull))),
    pushBytes(spendNull),
    pushBytes(concat(Uint8Array.of(0x40), secpCdsOnly)),
    pushBytes(v.compoundPk),
    pushBytes(v.verifierBody),
    pushNum(1),
    pushBytes(v.routerA),
    pushBytes(v.redeemA),
  );
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcNull, transaction: txNull }), true, 'hybrid_cds_prefix must reject 0-byte pq_sig');

  // cs_cds_tail strict 64B BCH Schnorr enforcement: valid DER ECDSA sig must abort
  const derTxSig = v.signDer(v.secpPriv, sha256(midNull));
  const validPqSig = mockPqSign(v.pqPk, bindOutpoint(spendNull, txNull, 0));
  txNull.inputs[0].unlockingBytecode = concat(
    pushBytes(derTxSig),
    pushBytes(spendNull),
    pushBytes(concat(Uint8Array.of(0x40), secpCdsOnly, validPqSig)),
    pushBytes(v.compoundPk),
    pushBytes(v.verifierBody),
    pushNum(1),
    pushBytes(v.routerA),
    pushBytes(v.redeemA),
  );
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcNull, transaction: txNull }), true, 'cs_cds_tail must reject DER ECDSA signature');
}

// Real slhdsa_cds_body integration smoke test (Fn <1>..<7> + 'SLH'||0x00..0x11 coexistence + exact L sizing)
{
  const realCompiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_compound_pk: { script: `<0x${hex(v.compoundPk)}>` },
      param_secp_pk: { script: `<0x${hex(v.secpPub)}>` },
      param_pq_pk: { script: `<0x${hex(v.pqPk)}>` },
      param_esc_pq_pk: { script: `<0x${hex(v.escPk)}>` },
      _redeem_a: { script: raw.scripts.prevout_a.script },
      _redeem_c: { script: raw.scripts.prevout_c.script },
    },
  });
  const c = (id) => {
    const r = realCompiler.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const redeemA = c('_redeem_a');
  const routerA = c('router_a');
  const verifierBody = c('verifier_body');
  const lockA = concat(unhex('aa20'), hash256(redeemA), unhex('87'));
  const dummyScript = buildCsCdsSpendScript({
    mid: new Uint8Array(32),
    ht: 0x61,
    secpPk: v.secpPub,
    csCdsTail: v.csCdsTail,
    F: 800,
    agg: true,
  });
  const tx = { version: 2, locktime: 0, inputs: [makeInput(40)], outputs: [plainOut(destLock, 99000n)] };
  const src = [plainOut(lockA)];
  // Empty sig -> slhdsa_init runs, slhdsa_cds_core returns <0>, router_a OP_VERIFY aborts cleanly (zero OP_DEFINE collision)
  tx.inputs[0].unlockingBytecode = concat(
    Uint8Array.of(0x4f),
    pushBytes(new Uint8Array(64)),
    pushBytes(new Uint8Array(800)),
    pushBytes(dummyScript),
    pushBytes(new Uint8Array()),
    pushBytes(v.compoundPk),
    pushBytes(verifierBody),
    pushNum(1),
    pushBytes(routerA),
    pushBytes(redeemA),
  );
  const res = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  assert.ok(res.error && !String(res.error).includes('define'), `unexpected real SLH-DSA error: ${res.error}`);
}
console.log('PASS: Profiles A, B, C positive, CashTokens, P2SH20, negative & real SLH-DSA coexistence vectors');

// ============================================================================
// 2. Exact Accounting Deltas (Mock Body vs Real SLH-DSA-128s Body)
// ============================================================================
const measureMockExecCost = (rawMsgLen) => {
  const msg = new Uint8Array(rawMsgLen).fill(0x42);
  const sig = mockPqSign(v.pqPk, msg, 7856);
  const unlock = concat(pushBytes(sig), pushBytes(msg), pushBytes(v.pqPk));
  const tx = { version: 2, locktime: 0, inputs: [{ ...makeInput(900), unlockingBytecode: unlock }], outputs: [plainOut(unhex('6a'), 0n)] };
  const withBody = getMetrics({ inputIndex: 0, sourceOutputs: [plainOut(v.mockBody, 1000n)], transaction: tx });
  const dropOnly = getMetrics({ inputIndex: 0, sourceOutputs: [plainOut(Uint8Array.of(0x6d), 1000n)], transaction: tx });
  assert.equal(withBody.error, undefined);
  return {
    opCost: withBody.opCost - (dropOnly.opCost - 100),
    hashIters: withBody.hashIters - dropOnly.hashIters,
  };
};

const measureBodySizeDelta = (realLen, mockLen) => {
  const makeNoop = (targetLen) => {
    const ov = targetLen <= 79 ? 4 : targetLen <= 260 ? 5 : 6;
    const b = concat(Uint8Array.of(0x00, 0x63), pushBytes(new Uint8Array(targetLen - ov)), Uint8Array.of(0x68));
    assert.equal(b.length, targetLen);
    return b;
  };
  const pc = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: { probe: { script: 'OP_DUP OP_SHA256 OP_DROP <1> OP_DEFINE <1> OP_INVOKE <1>' } },
  });
  const probeLock = pc.generateBytecode({ scriptId: 'probe', data: {} }).bytecode;
  const evalLen = (len) => {
    const tx = { version: 2, locktime: 0, inputs: [{ ...makeInput(901), unlockingBytecode: pushBytes(makeNoop(len)) }], outputs: [plainOut(unhex('6a'), 0n)] };
    const m = getMetrics({ inputIndex: 0, sourceOutputs: [plainOut(probeLock, 1000n)], transaction: tx });
    assert.equal(m.error, undefined);
    return m;
  };
  const rM = evalLen(realLen);
  const mM = evalLen(mockLen);
  return { opCost: rM.opCost - mM.opCost, hashIters: rM.hashIters - mM.hashIters };
};

const verDelta = measureBodySizeDelta(modSummary.verifier_body.len, v.verifierBody.length);
const slhDelta = measureBodySizeDelta(modSummary.slhdsa_cds_body.len, v.mockBody.length);

// Real slhdsa_cds_body baseline for 32B msg: 6,960,000 avg opCost, 4,316 avg hashIters (576 fixed + 3,740 avg WOTS+).
// Extra H_msg SHA-256 blocks when signing raw spend_script of length M vs 32B:
const hMsgExtraIters = (msgLen) => (1 + Math.floor((msgLen + 58) / 64)) - 2;
const SLH_BASE_OP = 6_960_000;
const SLH_BASE_HASH = 4_316;

const estTxSize = (leaderUnlockLen, n, leaderIdx = 0) => {
  const leaderWire = 36 + compactSize(leaderUnlockLen).length + leaderUnlockLen + 4;
  let followersWire = 0;
  for (let i = 0; i < n; i++) {
    if (i === leaderIdx) continue;
    const fLen = pushNum(leaderIdx).length + 58; // 59B for leaderIdx <= 16
    followersWire += 36 + compactSize(fLen).length + fLen + 4;
  }
  return 8 + compactSize(n).length + 1 + leaderWire + followersWire + 44; // 1 P2SH32 output (44B)
};

// Compute exact F hitting L = 10,000B for each SLH-DSA mode
const exactFillerForL10k = (mockUnlockLen, realBodyLen, mockBodyLen) => {
  const realPushDelta = pushBytes(new Uint8Array(realBodyLen)).length - pushBytes(new Uint8Array(mockBodyLen)).length;
  return 10000 - (mockUnlockLen + realPushDelta);
};

// ============================================================================
// 3. Benchmark Table 1 — O(1) cs_cds_tail Fan-In (Profiles A, B Classical, C)
// ============================================================================
const csRows = [];
for (const n of [1, 10, 50, 100, 500, 880]) {
  // Profile A Hybrid (F = 800)
  const txA = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(1000 + i)), outputs: [plainOut(destLock, 1000n)] };
  const srcA = txA.inputs.map(() => plainOut(v.lockA, 1000n));
  const resA = v.signAHybridCsCds({ tx: txA, sourceOutputs: srcA, inputIndex: 0, F: 800, agg: n > 1 });
  txA.inputs[0].unlockingBytecode = resA.unlockingBytecode;
  for (let i = 1; i < n; i++) txA.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyInputs(txA, srcA, n <= 20 ? txA.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-A-cs-${n}`);

  const mA = getMetrics({ inputIndex: 0, sourceOutputs: srcA, transaction: txA });
  const mF = n > 1 ? getMetrics({ inputIndex: 1, sourceOutputs: srcA, transaction: txA }) : null;
  const mockA = measureMockExecCost(resA.spendScript.length + 37);
  const extraH = hMsgExtraIters(resA.spendScript.length + 37);
  const realLenA = resA.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.verifier_body.len)).length - pushBytes(v.verifierBody).length);
  const wrapOpA = mA.opCost - mockA.opCost + verDelta.opCost + extraH * 192;
  const wrapHashA = mA.hashIters - mockA.hashIters + verDelta.hashIters + extraH;

  // Profile C Pure-PQ ephemeral cs_cds_tail (F = 800)
  const txC = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(2000 + i)), outputs: [plainOut(destLock, 1000n)] };
  const srcC = txC.inputs.map(() => plainOut(v.lockC, 1000n));
  const resC = v.signCPurePqCsCds({ tx: txC, sourceOutputs: srcC, inputIndex: 0, F: 800, agg: n > 1 });
  txC.inputs[0].unlockingBytecode = resC.unlockingBytecode;
  for (let i = 1; i < n; i++) txC.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyInputs(txC, srcC, n <= 20 ? txC.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-C-cs-${n}`);

  const mC = getMetrics({ inputIndex: 0, sourceOutputs: srcC, transaction: txC });
  const mockC = measureMockExecCost(resC.spendScript.length + 37);
  const extraHC = hMsgExtraIters(resC.spendScript.length + 37);
  const realLenC = resC.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.slhdsa_cds_body.len)).length - pushBytes(v.mockBody).length);
  const wrapOpC = mC.opCost - mockC.opCost + slhDelta.opCost + extraHC * 192;
  const wrapHashC = mC.hashIters - mockC.hashIters + slhDelta.hashIters + extraHC;

  // Profile B Classical
  const txB = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(3000 + i)), outputs: [plainOut(destLock, 1000n)] };
  const srcB = txB.inputs.map(() => plainOut(v.lockB, 1000n));
  txB.inputs[0].unlockingBytecode = v.signBClassical({ tx: txB, sourceOutputs: srcB, inputIndex: 0, ht: 0x61 });
  for (let i = 1; i < n; i++) txB.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyInputs(txB, srcB, n <= 20 ? txB.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-B-cls-${n}`);
  const mB = getMetrics({ inputIndex: 0, sourceOutputs: srcB, transaction: txB });

  csRows.push({
    inputs: n,
    A_unlockB: realLenA,
    A_txBytes: estTxSize(realLenA, n),
    A_opHeadroom: (realLenA + 41) * 800 - (wrapOpA + SLH_BASE_OP),
    A_hashHeadroom: Math.floor((realLenA + 41) / 2) - (wrapHashA + SLH_BASE_HASH),
    C_unlockB: realLenC,
    C_opHeadroom: (realLenC + 41) * 800 - (wrapOpC + SLH_BASE_OP),
    C_hashHeadroom: Math.floor((realLenC + 41) / 2) - (wrapHashC + SLH_BASE_HASH),
    B_clsTxBytes: estTxSize(txB.inputs[0].unlockingBytecode.length, n),
    B_clsOpCost: mB.opCost,
    followerOp: mF?.opCost ?? 0,
    followerHash: mF?.hashIters ?? 0,
  });
}

// ============================================================================
// 4. Benchmark Table 2 — O(N) Zero-OP_CHECKSIG tx_builder Fan-In (L = 10,000B)
// ============================================================================
// Derive exact spend-time F hitting L = 10,000B for Profile A Escape, Profile B Escape, and Profile C
const probeTx = { version: 2, locktime: 0, inputs: [makeInput(4000), makeInput(4001)], outputs: [plainOut(destLock, 1000n)] };
const probeF = {
  A_esc: exactFillerForL10k(v.signEscapeTxBuilder({ profile: 'A', tx: probeTx, sourceOutputs: [plainOut(v.lockA), plainOut(v.lockA)], inputIndex: 0, F: 0, agg: true }).unlockingBytecode.length + 3 + 6, modSummary.slhdsa_cds_body.len, v.mockBody.length),
  B_esc: exactFillerForL10k(v.signEscapeTxBuilder({ profile: 'B', tx: probeTx, sourceOutputs: [plainOut(v.lockB), plainOut(v.lockB)], inputIndex: 0, F: 0, agg: true }).unlockingBytecode.length + 3 + 6, modSummary.slhdsa_cds_body.len, v.mockBody.length),
  C_txb: exactFillerForL10k(v.signCPurePqTxBuilder({ tx: probeTx, sourceOutputs: [plainOut(v.lockC), plainOut(v.lockC)], inputIndex: 0, F: 0, agg: true }).unlockingBytecode.length + 3 + 6, modSummary.slhdsa_cds_body.len, v.mockBody.length),
};
console.log('Exact L=10,000B spend-time fillers (tx_builder agg):', probeF);

const L10K_OP_LIMIT = (10000 + 41) * 800;
const L10K_HASH_LIMIT = Math.floor((10000 + 41) / 2);

const txbRows = [];
for (const n of [1, 10, 23, 24, 50, 75, 90, 95, 100]) {
  const tx = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(5000 + i)), outputs: [plainOut(destLock, 1000n)] };
  const src = tx.inputs.map(() => plainOut(v.lockA, 1000n));
  const F = n === 1 ? probeF.A_esc + 2 : probeF.A_esc; // non-agg delta: -1B slot-0 <-1>, -2B (<-1> OP_EQUALVERIFY), +1B (<0x00> vs <0x01>) = -2B
  const res = v.signEscapeTxBuilder({ profile: 'A', tx, sourceOutputs: src, inputIndex: 0, F, agg: n > 1 });
  tx.inputs[0].unlockingBytecode = res.unlockingBytecode;
  for (let i = 1; i < n; i++) tx.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyInputs(tx, src, n <= 25 ? tx.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-A-txb-${n}`);

  const m = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  const mockCost = measureMockExecCost(res.spendScript.length + 37);
  const extraH = hMsgExtraIters(res.spendScript.length + 37);
  const wrapOp = m.opCost - mockCost.opCost + slhDelta.opCost + extraH * 192;
  const wrapHash = m.hashIters - mockCost.hashIters + slhDelta.hashIters + extraH;
  txbRows.push({
    inputs: n,
    txBytes: estTxSize(10000, n),
    wrapperOpCost: wrapOp,
    wrapperHashIters: wrapHash,
    projSlhAvgOpCost: wrapOp + SLH_BASE_OP,
    opHeadroom: L10K_OP_LIMIT - (wrapOp + SLH_BASE_OP),
    projSlhAvgHash: wrapHash + SLH_BASE_HASH,
    hashHeadroom: L10K_HASH_LIMIT - (wrapHash + SLH_BASE_HASH),
  });
}

console.log('\nTable 1 — O(1) cs_cds_tail Fan-In (F=800, 57B shell, 59B / 100B-wire followers):');
console.table(csRows);
console.log('\nTable 2 — O(N) Zero-OP_CHECKSIG tx_builder Fan-In (Profile A Escape, L=10,000B exact):');
console.table(txbRows);
