// BCH_2026_05 VM verification and multi-input fan-in benchmark for Universal PQ Vault v5.0 (Profiles A, B, C).
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v5-slhdsa-128s.template.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

const TEMPLATE_URL = new URL(
  './pq-vault-v5-slhdsa-128s.template.json',
  import.meta.url,
);

const SEQ_FINAL = 0xffffffff;
const SEQ_AGG = 0xfaffffff; // nibble 6 (bits 27..24) == 0xA, BIP68 disabled
const SEQ_AGG_CSV = 0x0a000001; // nibble 6 == 0xA, BIP68 1-block relative locktime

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

// Fixed 69B Layer 2 CDS message: SHA256(spend_script) || curr_txhash (32B) || LE5(curr_vout) (5B)
const bindOutpoint = (spendScript, tx, inputIndex) => {
  const curr = tx.inputs[inputIndex];
  const msg = concat(
    sha256(spendScript),
    rev(curr.outpointTransactionHash),
    num2bin(BigInt(curr.outpointIndex >>> 0), 5),
  );
  assert.equal(msg.length, 69);
  return msg;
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

// Off-chain SHA256-S16 & 'PQV-SH\x05\x00' digest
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

const computeSighashBuilderDigest = ({ tx, sourceOutputs, inputIndex }) => {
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
    unhex('5051562d53480500'), // 'PQV-SH\x05\x00'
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
  assert.equal(preimage.length, 163);
  return sha256(preimage);
};

// Deterministic strict-NULLFAIL mock PQ plug-in: [sig, msg_69B, pk] -> [valid]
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
const mockPqSign = (pqPk, msg, totalLen = 7856) =>
  concat(sha256(concat(pqPk, msg)), new Uint8Array(totalLen - 32));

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
    'cs_cds_sighash',
    'hybrid_cds_prefix',
    's16_flush',
    'tok_in_prefix',
    'tok_out_prefix',
    'sighash_builder',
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
console.log('Compiled v5.0 Modules:', modSummary);

// Spend-script builders (Layer 3 — unified for single & aggregating)
const buildFillerCheck = (F) =>
  F > 0 ? concat(Uint8Array.of(0x00), pushNum(F), unhex('8088')) : new Uint8Array(); // <0> <F> OP_NUM2BIN OP_EQUALVERIFY

const buildCsCdsSpendScript = ({ mid, ht, secpPk, csCdsSighash, F }) =>
  concat(
    buildFillerCheck(F),
    pushBytes(mid),
    pushBytes(Uint8Array.of(ht)),
    pushBytes(secpPk),
    pushBytes(csCdsSighash),
    unhex('5389538a'), // <3> OP_DEFINE <3> OP_INVOKE
  );

const buildSighashBuilderSpendScript = ({ digest, sighashBuilder, F }) =>
  concat(
    buildFillerCheck(F),
    sighashBuilder,
    pushBytes(digest),
    Uint8Array.of(0x88), // OP_EQUALVERIFY
  );

// Vault factory for Profiles A (secp0 OR scheme1), B (scheme0 OR scheme1), C (scheme0)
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
      param_secp_pk: { script: `<0x${hex(secpPub)}>` },
      param_compound_pk: { script: `<0x${hex(compoundPk)}>` },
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

  const csCdsSighash = c('cs_cds_sighash');
  const sighashBuilder = c('sighash_builder');
  const verifierBody = c('verifier_body');
  const mockBody = c('plugin_esc_pq_cds_body');
  const mainBranchHash = sha256(concat(sha256(verifierBody), sha256(compoundPk)));
  const escBranchHash = sha256(concat(sha256(mockBody), sha256(escPk)));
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

  // Profile A Classical Schnorr (scriptCode = router_a)
  const signAClassical = ({ tx, sourceOutputs, inputIndex, ht = 0x61, useDer = false }) => {
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: routerA, ht });
    const rawSig = useDer ? signDer(secpPriv, sha256(mid)) : signSchnorr(secpPriv, sha256(mid));
    const secpSigHt = concat(rawSig, Uint8Array.of(ht));
    return concat(
      pushBytes(secpSigHt),
      pushBytes(secpPub),
      pushNum(1),
      pushBytes(routerA),
      pushBytes(redeemA),
    );
  };

  // Profile A Escape (sighash_builder, 0 OP_CHECKSIG)
  const signAEscapeSighash = ({ tx, sourceOutputs, inputIndex, F = 800 }) => {
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({ digest, sighashBuilder, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const escSig = mockPqSign(escPk, signedMsg, sigLen);
    return {
      spendScript,
      unlockingBytecode: concat(
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(escSig),
        pushBytes(escPk),
        pushBytes(spendScript),
        pushBytes(mockBody),
        pushNum(0),
        pushBytes(routerA),
        pushBytes(redeemA),
      ),
    };
  };

  // Profile B Hybrid (cs_cds_sighash; sel = <1>, sibling_hash = escBranchHash)
  const signBHybridCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 800 }) => {
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsSighash, ht });
    const secpTxSig = signSchnorr(secpPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: secpPub, csCdsSighash, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const secpCdsSig = signSchnorr(secpPriv, sha256(signedMsg));
    const pqSig = mockPqSign(pqPk, signedMsg, sigLen);
    const compoundSig = concat(Uint8Array.of(0x40), secpCdsSig, pqSig);
    return {
      spendScript,
      unlockingBytecode: concat(
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(compoundSig),
        pushBytes(compoundPk),
        pushBytes(spendScript),
        pushNum(1),
        pushBytes(escBranchHash),
        pushBytes(verifierBody),
        pushBytes(routerB),
        pushBytes(redeemB),
      ),
    };
  };

  // Profile B Escape (sighash_builder, 0 OP_CHECKSIG; sel = <0>, sibling_hash = mainBranchHash)
  const signBEscapeSighash = ({ tx, sourceOutputs, inputIndex, F = 800 }) => {
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({ digest, sighashBuilder, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const escSig = mockPqSign(escPk, signedMsg, sigLen);
    return {
      spendScript,
      unlockingBytecode: concat(
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(escSig),
        pushBytes(escPk),
        pushBytes(spendScript),
        pushNum(0),
        pushBytes(mainBranchHash),
        pushBytes(mockBody),
        pushBytes(routerB),
        pushBytes(redeemB),
      ),
    };
  };

  // Profile C Pure-PQ with ephemeral cs_cds_sighash
  const signCPurePqCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 800 }) => {
    const ephPriv = sha256(concat(Uint8Array.of(0xee, seedByte), u32le(inputIndex)));
    const ephPub = libauth.secp256k1.derivePublicKeyCompressed(ephPriv);
    if (typeof ephPub === 'string') throw new Error(ephPub);
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsSighash, ht });
    const secpTxSig = signSchnorr(ephPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: ephPub, csCdsSighash, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const pqSig = mockPqSign(pqPk, signedMsg, sigLen);
    return {
      spendScript,
      unlockingBytecode: concat(
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(pqSig),
        pushBytes(pqPk),
        pushBytes(spendScript),
        pushBytes(mockBody),
        pushBytes(routerC),
        pushBytes(redeemC),
      ),
    };
  };

  // Profile C Pure-PQ with sighash_builder (0 OP_CHECKSIG)
  const signCPurePqSighash = ({ tx, sourceOutputs, inputIndex, F = 800 }) => {
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({ digest, sighashBuilder, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const pqSig = mockPqSign(pqPk, signedMsg, sigLen);
    return {
      spendScript,
      unlockingBytecode: concat(
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(pqSig),
        pushBytes(pqPk),
        pushBytes(spendScript),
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
    mainBranchHash,
    escBranchHash,
    csCdsSighash,
    sighashBuilder,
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
    signAClassical,
    signAEscapeSighash,
    signBHybridCsCds,
    signBEscapeSighash,
    signCPurePqCsCds,
    signCPurePqSighash,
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

const makeInput = (seed, vout = 0, seq = SEQ_FINAL) => ({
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

// Profile A: Classical 0x61 (agg & non-agg), 0x41, DER, 0x43, BIP68/CSV agg, Escape sighash_builder
{
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(10, 0, SEQ_AGG), makeInput(11, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  const src = tx.inputs.map(() => plainOut(v.lockA));
  tx.inputs[0].unlockingBytecode = v.signAClassical({ tx, sourceOutputs: src, inputIndex: 0, ht: 0x61 });
  tx.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(tx, src, 'A-classical-0x61-agg');

  // BIP68 / OP_CSV compatible aggregating leader (nSequence = 0x0a000001)
  const txCsv = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(17, 0, SEQ_AGG_CSV), makeInput(18, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  txCsv.inputs[0].unlockingBytecode = v.signAClassical({ tx: txCsv, sourceOutputs: src, inputIndex: 0, ht: 0x61 });
  txCsv.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(txCsv, src, 'A-classical-0x61-csv-agg');

  // Classical 0x41 and legacy DER ECDSA
  const tx41 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(15, 0, SEQ_AGG), makeInput(16, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  tx41.inputs[0].unlockingBytecode = v.signAClassical({ tx: tx41, sourceOutputs: src, inputIndex: 0, ht: 0x41 });
  tx41.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(tx41, src, 'A-classical-0x41-agg');

  tx41.inputs[0].unlockingBytecode = v.signAClassical({ tx: tx41, sourceOutputs: src, inputIndex: 0, ht: 0x61, useDer: true });
  verifyAllInputs(tx41, src, 'A-classical-DER-agg');

  // Non-aggregating classical 0x61 & SIGHASH_SINGLE 0x43 (SEQ_FINAL)
  const txS = { version: 2, locktime: 0, inputs: [makeInput(12, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 99000n)] };
  const srcS = [plainOut(v.lockA)];
  txS.inputs[0].unlockingBytecode = v.signAClassical({ tx: txS, sourceOutputs: srcS, inputIndex: 0, ht: 0x61 });
  verifyAllInputs(txS, srcS, 'A-classical-0x61-single');
  txS.inputs[0].unlockingBytecode = v.signAClassical({ tx: txS, sourceOutputs: srcS, inputIndex: 0, ht: 0x43 });
  verifyAllInputs(txS, srcS, 'A-classical-0x43-single');

  // Profile A Escape (sighash_builder, agg)
  const txE = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(13, 0, SEQ_AGG), makeInput(14, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  txE.inputs[0].unlockingBytecode = v.signAEscapeSighash({ tx: txE, sourceOutputs: src, inputIndex: 0 }).unlockingBytecode;
  txE.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(txE, src, 'A-escape-sighash-agg');
}

// Profile B: Hybrid cs_cds_sighash (agg + single), Escape sighash_builder (agg)
{
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(1, 0, SEQ_FINAL), makeInput(2, 0, SEQ_AGG), makeInput(3, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 299000n)],
  };
  const src = tx.inputs.map(() => plainOut(v.lockB));
  tx.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemB, 1);
  tx.inputs[1].unlockingBytecode = v.signBHybridCsCds({ tx, sourceOutputs: src, inputIndex: 1 }).unlockingBytecode;
  tx.inputs[2].unlockingBytecode = v.unlockFollower(v.redeemB, 1);
  verifyAllInputs(tx, src, 'B-hybrid-agg');

  const txS = { version: 2, locktime: 0, inputs: [makeInput(4, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 99000n)] };
  const srcS = [plainOut(v.lockB)];
  txS.inputs[0].unlockingBytecode = v.signBHybridCsCds({ tx: txS, sourceOutputs: srcS, inputIndex: 0, ht: 0x43 }).unlockingBytecode;
  verifyAllInputs(txS, srcS, 'B-hybrid-single-SIGHASH_SINGLE');

  const txE = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(5, 0, SEQ_AGG), makeInput(6, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  const srcE = txE.inputs.map(() => plainOut(v.lockB));
  txE.inputs[0].unlockingBytecode = v.signBEscapeSighash({ tx: txE, sourceOutputs: srcE, inputIndex: 0 }).unlockingBytecode;
  txE.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyAllInputs(txE, srcE, 'B-escape-sighash-agg');
}

// Profile C: Pure-PQ ephemeral cs_cds_sighash (agg) & sighash_builder (agg + single)
{
  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(20, 0, SEQ_AGG), makeInput(21, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  const src = tx.inputs.map(() => plainOut(v.lockC));
  tx.inputs[0].unlockingBytecode = v.signCPurePqCsCds({ tx, sourceOutputs: src, inputIndex: 0 }).unlockingBytecode;
  tx.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(tx, src, 'C-ephemeral-cs-cds-agg');

  const tx2 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(22, 0, SEQ_AGG), makeInput(23, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  tx2.inputs[0].unlockingBytecode = v.signCPurePqSighash({ tx: tx2, sourceOutputs: src, inputIndex: 0 }).unlockingBytecode;
  tx2.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(tx2, src, 'C-sighash-agg');

  const tx3 = { version: 2, locktime: 0, inputs: [makeInput(24, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 99000n)] };
  tx3.inputs[0].unlockingBytecode = v.signCPurePqSighash({ tx: tx3, sourceOutputs: [plainOut(v.lockC)], inputIndex: 0 }).unlockingBytecode;
  verifyAllInputs(tx3, [plainOut(v.lockC)], 'C-sighash-single');
}

// CashTokens runtime vectors: Mode 1 (cs_cds_sighash) + Mode 2 (tok_in_prefix, tok_out_prefix, s16_flush)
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

  const srcM1 = [plainOut(v.lockB), ...sampleTokens.map((t) => tokenOut(v.lockB, 10000n, t))];
  const txM1 = {
    version: 2,
    locktime: 0,
    inputs: srcM1.map((_, i) => makeInput(60 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)),
    outputs: [plainOut(destLock, 99000n), ...sampleTokens.map((t) => tokenOut(destLock, 10000n, t))],
  };
  txM1.inputs[0].unlockingBytecode = v.signBHybridCsCds({ tx: txM1, sourceOutputs: srcM1, inputIndex: 0 }).unlockingBytecode;
  for (let i = 1; i < txM1.inputs.length; i++) txM1.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyAllInputs(txM1, srcM1, 'B-cs-cds-cashtokens');

  const txM2 = {
    ...txM1,
    inputs: srcM1.map((_, i) => makeInput(70 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)),
  };
  txM2.inputs[0].unlockingBytecode = v.signBEscapeSighash({ tx: txM2, sourceOutputs: srcM1, inputIndex: 0 }).unlockingBytecode;
  for (let i = 1; i < txM2.inputs.length; i++) txM2.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyAllInputs(txM2, srcM1, 'B-escape-sighash-cashtokens');

  // Mode 2 (Profile C) 10 token inputs -> 10 token outputs (triggers s16_flush in Streams 2 & 3)
  const tenToks = Array.from({ length: 10 }, (_, i) => sampleTokens[i % sampleTokens.length]);
  const srcFlush = tenToks.map((t) => tokenOut(v.lockC, 10000n, t));
  const txFlush = {
    version: 2,
    locktime: 0,
    inputs: tenToks.map((_, i) => makeInput(80 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)),
    outputs: tenToks.map((t, i) => tokenOut(destLock, i === 0 ? 9000n : 10000n, t)),
  };
  txFlush.inputs[0].unlockingBytecode = v.signCPurePqSighash({ tx: txFlush, sourceOutputs: srcFlush, inputIndex: 0 }).unlockingBytecode;
  for (let i = 1; i < txFlush.inputs.length; i++) txFlush.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(txFlush, srcFlush, 'C-sighash-cashtokens-s16-flush');
}

// Zero-script-change P2SH20 smoke test (same 62B redeemC under lockingType = 'p2sh20')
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
  const tx20 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(95, 0, SEQ_AGG), makeInput(96, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  tx20.inputs[0].unlockingBytecode = v.signCPurePqCsCds({ tx: tx20, sourceOutputs: src20, inputIndex: 0 }).unlockingBytecode;
  tx20.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(tx20, src20, 'P2SH20-C-cs-cds-agg');
  tx20.inputs[0].unlockingBytecode = v.signCPurePqSighash({ tx: tx20, sourceOutputs: src20, inputIndex: 0 }).unlockingBytecode;
  verifyAllInputs(tx20, src20, 'P2SH20-C-sighash-agg');
}

// Negative & edge-case checks across Layers 1, 2, and 3
{
  // Extra stack item fails CLEANSTACK
  const tx1 = { version: 2, locktime: 0, inputs: [makeInput(30, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 99000n)] };
  const src1 = [plainOut(v.lockB)];
  const baseUnlock = v.signBHybridCsCds({ tx: tx1, sourceOutputs: src1, inputIndex: 0 }).unlockingBytecode;
  tx1.inputs[0].unlockingBytecode = concat(Uint8Array.of(0x51), baseUnlock);
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src1, transaction: tx1 }), true, 'injected stack item must fail CLEANSTACK');

  // Stream 1 commits to every input's nSequence: mutating sibling nSequence to 0xA fails sighash_builder digest
  const tx2 = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(31, 0, SEQ_AGG), makeInput(32, 0, SEQ_FINAL)],
    outputs: [plainOut(destLock, 199000n)],
  };
  const src2 = [plainOut(v.lockA), plainOut(v.lockA)];
  tx2.inputs[0].unlockingBytecode = v.signAEscapeSighash({ tx: tx2, sourceOutputs: src2, inputIndex: 0 }).unlockingBytecode;
  tx2.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  const tx2Mut = { ...tx2, inputs: [tx2.inputs[0], { ...tx2.inputs[1], sequenceNumber: SEQ_AGG }] };
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src2, transaction: tx2Mut }), true, 'sighash_builder must reject mutated sibling nSequence');

  // Layer 2 outpoint pinning: even a loose spend_script (<1> OP_DROP) cannot be replayed on a sibling UTXO
  const txRep0 = { version: 2, locktime: 0, inputs: [makeInput(100)], outputs: [plainOut(destLock, 99000n)] };
  const srcRep0 = [plainOut(v.lockC)];
  const looseSpend = unhex('5175'); // <1> OP_DROP -> []
  const looseSig = mockPqSign(v.pqPk, bindOutpoint(looseSpend, txRep0, 0));
  const looseUnlock = concat(pushBytes(looseSig), pushBytes(v.pqPk), pushBytes(looseSpend), pushBytes(v.mockBody), pushBytes(v.routerC), pushBytes(v.redeemC));
  txRep0.inputs[0].unlockingBytecode = looseUnlock;
  assert.equal(vm.verify({ inputIndex: 0, sourceOutputs: srcRep0, transaction: txRep0 }), true, 'loose spend_script must pass on signed outpoint');
  const txRep1 = { version: 2, locktime: 0, inputs: [makeInput(101)], outputs: [plainOut(destLock, 99000n)] };
  txRep1.inputs[0].unlockingBytecode = looseUnlock;
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcRep0, transaction: txRep1 }), true, 'Layer 2 outpoint pinning must block replay on sibling UTXO');

  // Layer 1 follower nSequence invariants:
  // (a) leader without nibble 6 == 0xA (0xffffffff, 0x00000001, 0xafffffff)
  for (const badLeaderSeq of [SEQ_FINAL, 0x00000001, 0xafffffff, 0xfbffffff]) {
    const txF = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, badLeaderSeq), makeInput(103, 0, SEQ_FINAL)],
      outputs: [plainOut(destLock, 199000n)],
    };
    const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
    txF.inputs[0].unlockingBytecode = v.signBHybridCsCds({ tx: txF, sourceOutputs: srcFB, inputIndex: 0 }).unlockingBytecode;
    txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(
      vm.verify({ inputIndex: 1, sourceOutputs: srcFB, transaction: txF }),
      true,
      `follower must reject leader nSequence 0x${badLeaderSeq.toString(16)}`,
    );
  }

  // (b) follower itself having nibble 6 == 0xA (mutual exclusion blocks chaining)
  {
    const txF = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, SEQ_AGG), makeInput(103, 0, SEQ_AGG)],
      outputs: [plainOut(destLock, 199000n)],
    };
    const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
    txF.inputs[0].unlockingBytecode = v.signBHybridCsCds({ tx: txF, sourceOutputs: srcFB, inputIndex: 0 }).unlockingBytecode;
    txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcFB, transaction: txF }), true, 'follower with own nSequence nibble 0xA must fail');
  }

  // (c) self-delegating follower (both SEQ_FINAL and SEQ_AGG)
  for (const seq of [SEQ_FINAL, SEQ_AGG]) {
    const txSelf = { version: 2, locktime: 0, inputs: [makeInput(102, 0, seq)], outputs: [plainOut(destLock, 99000n)] };
    txSelf.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: [plainOut(v.lockB)], transaction: txSelf }), true, 'self-delegating follower must fail');
  }

  // (d) paired follower-to-follower (no matter how nSequence is assigned, at least one input fails)
  {
    const txPair = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, SEQ_AGG), makeInput(103, 0, SEQ_FINAL)],
      outputs: [plainOut(destLock, 199000n)],
    };
    const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
    txPair.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemB, 1);
    txPair.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcFB, transaction: txPair }), true, 'paired follower with SEQ_AGG must fail');
  }

  // (e) cross-scriptPubKey follower
  {
    const txCross = {
      version: 2,
      locktime: 0,
      inputs: [makeInput(102, 0, SEQ_AGG), makeInput(103, 0, SEQ_FINAL)],
      outputs: [plainOut(destLock, 199000n)],
    };
    const srcCross = [plainOut(v.lockA), plainOut(v.lockB)];
    txCross.inputs[0].unlockingBytecode = v.signAClassical({ tx: txCross, sourceOutputs: srcCross, inputIndex: 0, ht: 0x61 });
    txCross.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcCross, transaction: txCross }), true, 'cross-scriptPubKey follower must fail');
  }

  // Non-{0, 1} branch selectors (<2>, <-1>, <0x0100>) rejected by router_a & router_b
  const txSel = { version: 2, locktime: 0, inputs: [makeInput(104)], outputs: [plainOut(destLock, 99000n)] };
  const srcSelA = [plainOut(v.lockA)];
  const srcSelB = [plainOut(v.lockB)];
  const validA = v.signAClassical({ tx: txSel, sourceOutputs: srcSelA, inputIndex: 0, ht: 0x61 });
  const aTailLen = 1 + pushBytes(v.routerA).length + pushBytes(v.redeemA).length;
  const midB = computeBchSighashMid({ tx: txSel, sourceOutputs: srcSelB, inputIndex: 0, scriptCode: v.csCdsSighash, ht: 0x61 });
  const spendB = buildCsCdsSpendScript({ mid: midB, ht: 0x61, secpPk: v.secpPub, csCdsSighash: v.csCdsSighash, F: 0 });
  const msgB = bindOutpoint(spendB, txSel, 0);
  const compSigB = concat(Uint8Array.of(0x40), v.signSchnorr(v.secpPriv, sha256(msgB)), mockPqSign(v.pqPk, msgB));
  const txSigB = v.signSchnorr(v.secpPriv, sha256(midB));
  for (const badSel of [pushNum(2), pushNum(-1), pushBytes(unhex('0100'))]) {
    txSel.inputs[0].unlockingBytecode = concat(validA.subarray(0, validA.length - aTailLen), badSel, pushBytes(v.routerA), pushBytes(v.redeemA));
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelA, transaction: txSel }), true, `router_a must reject selector ${hex(badSel)}`);
    txSel.inputs[0].unlockingBytecode = concat(
      pushBytes(txSigB),
      pushBytes(compSigB),
      pushBytes(v.compoundPk),
      pushBytes(spendB),
      badSel,
      pushBytes(v.escBranchHash),
      pushBytes(v.verifierBody),
      pushBytes(v.routerB),
      pushBytes(v.redeemB),
    );
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelB, transaction: txSel }), true, `router_b must reject selector ${hex(badSel)}`);
  }

  // router_b rejects swapped sel (0 instead of 1) and wrong sibling_hash
  txSel.inputs[0].unlockingBytecode = concat(
    pushBytes(txSigB),
    pushBytes(compSigB),
    pushBytes(v.compoundPk),
    pushBytes(spendB),
    pushNum(0),
    pushBytes(v.escBranchHash),
    pushBytes(v.verifierBody),
    pushBytes(v.routerB),
    pushBytes(v.redeemB),
  );
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelB, transaction: txSel }), true, 'router_b must reject swapped sel');

  // hybrid_cds_prefix strict NULLFAIL: 0x40 || secp_cds_sig (0-byte pq_sig) must abort
  const txNull = { version: 2, locktime: 0, inputs: [makeInput(106)], outputs: [plainOut(destLock, 99000n)] };
  const srcNull = [plainOut(v.lockB)];
  const midNull = computeBchSighashMid({ tx: txNull, sourceOutputs: srcNull, inputIndex: 0, scriptCode: v.csCdsSighash, ht: 0x61 });
  const spendNull = buildCsCdsSpendScript({ mid: midNull, ht: 0x61, secpPk: v.secpPub, csCdsSighash: v.csCdsSighash, F: 0 });
  const secpCdsOnly = v.signSchnorr(v.secpPriv, sha256(bindOutpoint(spendNull, txNull, 0)));
  txNull.inputs[0].unlockingBytecode = concat(
    pushBytes(v.signSchnorr(v.secpPriv, sha256(midNull))),
    pushBytes(concat(Uint8Array.of(0x40), secpCdsOnly)),
    pushBytes(v.compoundPk),
    pushBytes(spendNull),
    pushNum(1),
    pushBytes(v.escBranchHash),
    pushBytes(v.verifierBody),
    pushBytes(v.routerB),
    pushBytes(v.redeemB),
  );
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcNull, transaction: txNull }), true, 'hybrid_cds_prefix must reject 0-byte pq_sig');

  // cs_cds_sighash strict 64B BCH Schnorr enforcement: valid DER ECDSA sig must abort
  const derTxSig = v.signDer(v.secpPriv, sha256(midNull));
  const validPqSig = mockPqSign(v.pqPk, bindOutpoint(spendNull, txNull, 0));
  txNull.inputs[0].unlockingBytecode = concat(
    pushBytes(derTxSig),
    pushBytes(concat(Uint8Array.of(0x40), secpCdsOnly, validPqSig)),
    pushBytes(v.compoundPk),
    pushBytes(spendNull),
    pushNum(1),
    pushBytes(v.escBranchHash),
    pushBytes(v.verifierBody),
    pushBytes(v.routerB),
    pushBytes(v.redeemB),
  );
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcNull, transaction: txNull }), true, 'cs_cds_sighash must reject DER ECDSA signature');
}

// Real slhdsa_cds_body integration smoke test (Fn <0>..<5> + 'SLH'||0x00..0x11 coexistence)
{
  const realCompiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_secp_pk: { script: `<0x${hex(v.secpPub)}>` },
      param_compound_pk: { script: `<0x${hex(v.compoundPk)}>` },
      param_pq_pk: { script: `<0x${hex(v.pqPk)}>` },
      param_esc_pq_pk: { script: `<0x${hex(v.escPk)}>` },
      _redeem_b: { script: raw.scripts.prevout_b.script },
    },
  });
  const c = (id) => {
    const r = realCompiler.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };
  const redeemB = c('_redeem_b');
  const routerB = c('router_b');
  const verifierBody = c('verifier_body');
  const slhBody = c('slhdsa_cds_body');
  const escBh = sha256(concat(sha256(slhBody), sha256(v.escPk)));
  const lockB = concat(unhex('aa20'), hash256(redeemB), unhex('87'));
  const dummyScript = buildCsCdsSpendScript({
    mid: new Uint8Array(32),
    ht: 0x61,
    secpPk: v.secpPub,
    csCdsSighash: v.csCdsSighash,
    F: 800,
  });
  const tx = { version: 2, locktime: 0, inputs: [makeInput(40, 0, SEQ_AGG)], outputs: [plainOut(destLock, 99000n)] };
  const src = [plainOut(lockB)];
  // Empty sig -> slhdsa_init runs, slhdsa_cds_core returns <0>, router_b OP_VERIFY aborts cleanly (zero OP_DEFINE collision)
  tx.inputs[0].unlockingBytecode = concat(
    pushBytes(new Uint8Array(64)),
    pushBytes(new Uint8Array(800)),
    pushBytes(new Uint8Array()),
    pushBytes(v.compoundPk),
    pushBytes(dummyScript),
    pushNum(1),
    pushBytes(escBh),
    pushBytes(verifierBody),
    pushBytes(routerB),
    pushBytes(redeemB),
  );
  const res = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  assert.ok(res.error && !String(res.error).includes('define'), `unexpected real SLH-DSA error: ${res.error}`);
}
console.log('PASS: Profiles A, B, C positive, BIP68/CSV, CashTokens, P2SH20, negative & real SLH-DSA coexistence vectors');

// ============================================================================
// 2. Exact Accounting Deltas (Mock Body vs Real SLH-DSA-128s Body)
// ============================================================================
const measureMockExecCost = (msgLen) => {
  const msg = new Uint8Array(msgLen).fill(0x42);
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
    scripts: { probe: { script: 'OP_DUP <1> OP_DEFINE OP_SHA256 OP_DROP <1> OP_INVOKE <1>' } },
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
const mockExec69 = measureMockExecCost(69);

// Fixed 69B CDS msg -> H_msg inner is 16+16+16+2+69 = 119B (exact 2 SHA-256 blocks, 0 extra iters vs 32B baseline)
const SLH_BASE_OP = 6_960_000;
const SLH_BASE_HASH = 4_316;

const estTxSize = (leaderUnlockLen, n, leaderIdx = 0) => {
  const leaderWire = 36 + compactSize(leaderUnlockLen).length + leaderUnlockLen + 4;
  let followersWire = 0;
  for (let i = 0; i < n; i++) {
    if (i === leaderIdx) continue;
    const fLen = pushNum(leaderIdx).length + 63; // 64B for leaderIdx <= 16 (62B shell + 1B push)
    followersWire += 36 + compactSize(fLen).length + fLen + 4;
  }
  return 8 + compactSize(n).length + 1 + leaderWire + followersWire + 44; // 1 P2SH32 output (44B)
};

const exactFillerForL10k = (mockUnlockLenNoFiller, realBodyLen, mockBodyLen) => {
  const realPushDelta = pushBytes(new Uint8Array(realBodyLen)).length - pushBytes(new Uint8Array(mockBodyLen)).length;
  // Adding F >= 256 adds: F + 3 (OP_PUSHDATA2) for filler_push + 6 (<0> <F> OP_NUM2BIN OP_EQUALVERIFY) inside spend_script
  return 10000 - (mockUnlockLenNoFiller + realPushDelta + 9);
};

// ============================================================================
// 3. Benchmark Table 1 — O(1) cs_cds_sighash & Profile A Classical Fan-In
// ============================================================================
const csRows = [];
for (const n of [1, 10, 50, 100, 500, 840]) {
  // Profile B Hybrid (F = 800)
  const txB = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) => makeInput(1000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)),
    outputs: [plainOut(destLock, 1000n)],
  };
  const srcB = txB.inputs.map(() => plainOut(v.lockB, 1000n));
  const resB = v.signBHybridCsCds({ tx: txB, sourceOutputs: srcB, inputIndex: 0, F: 800 });
  txB.inputs[0].unlockingBytecode = resB.unlockingBytecode;
  for (let i = 1; i < n; i++) txB.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyInputs(txB, srcB, n <= 20 ? txB.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-B-cs-${n}`);

  const mB = getMetrics({ inputIndex: 0, sourceOutputs: srcB, transaction: txB });
  const mF = n > 1 ? getMetrics({ inputIndex: 1, sourceOutputs: srcB, transaction: txB }) : null;
  const realLenB = resB.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.verifier_body.len)).length - pushBytes(v.verifierBody).length);
  const wrapOpB = mB.opCost - mockExec69.opCost + verDelta.opCost;
  const wrapHashB = mB.hashIters - mockExec69.hashIters + verDelta.hashIters;

  // Profile C Pure-PQ ephemeral cs_cds_sighash (F = 800)
  const txC = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) => makeInput(2000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)),
    outputs: [plainOut(destLock, 1000n)],
  };
  const srcC = txC.inputs.map(() => plainOut(v.lockC, 1000n));
  const resC = v.signCPurePqCsCds({ tx: txC, sourceOutputs: srcC, inputIndex: 0, F: 800 });
  txC.inputs[0].unlockingBytecode = resC.unlockingBytecode;
  for (let i = 1; i < n; i++) txC.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyInputs(txC, srcC, n <= 20 ? txC.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-C-cs-${n}`);

  const mC = getMetrics({ inputIndex: 0, sourceOutputs: srcC, transaction: txC });
  const realLenC = resC.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.slhdsa_cds_body.len)).length - pushBytes(v.mockBody).length);
  const wrapOpC = mC.opCost - mockExec69.opCost + slhDelta.opCost;
  const wrapHashC = mC.hashIters - mockExec69.hashIters + slhDelta.hashIters;

  // Profile A Classical
  const txA = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) => makeInput(3000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)),
    outputs: [plainOut(destLock, 1000n)],
  };
  const srcA = txA.inputs.map(() => plainOut(v.lockA, 1000n));
  txA.inputs[0].unlockingBytecode = v.signAClassical({ tx: txA, sourceOutputs: srcA, inputIndex: 0, ht: 0x61 });
  for (let i = 1; i < n; i++) txA.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyInputs(txA, srcA, n <= 20 ? txA.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-A-cls-${n}`);
  const mA = getMetrics({ inputIndex: 0, sourceOutputs: srcA, transaction: txA });

  csRows.push({
    inputs: n,
    A_clsUnlockB: txA.inputs[0].unlockingBytecode.length,
    A_clsTxBytes: estTxSize(txA.inputs[0].unlockingBytecode.length, n),
    A_clsOpCost: mA.opCost,
    B_unlockB: realLenB,
    B_txBytes: estTxSize(realLenB, n),
    B_opHeadroom: (realLenB + 41) * 800 - (wrapOpB + SLH_BASE_OP),
    B_hashHeadroom: Math.floor((realLenB + 41) / 2) - (wrapHashB + SLH_BASE_HASH),
    C_unlockB: realLenC,
    C_opHeadroom: (realLenC + 41) * 800 - (wrapOpC + SLH_BASE_OP),
    C_hashHeadroom: Math.floor((realLenC + 41) / 2) - (wrapHashC + SLH_BASE_HASH),
    followerOp: mF?.opCost ?? 0,
    followerHash: mF?.hashIters ?? 0,
  });
}

// ============================================================================
// 4. Benchmark Table 2 — O(N) Zero-OP_CHECKSIG sighash_builder Fan-In (L = 10,000B)
// ============================================================================
const probeTx = {
  version: 2,
  locktime: 0,
  inputs: [makeInput(4000, 0, SEQ_AGG), makeInput(4001, 0, SEQ_FINAL)],
  outputs: [plainOut(destLock, 1000n)],
};
const probeF = {
  A_esc: exactFillerForL10k(v.signAEscapeSighash({ tx: probeTx, sourceOutputs: [plainOut(v.lockA), plainOut(v.lockA)], inputIndex: 0, F: 0 }).unlockingBytecode.length, modSummary.slhdsa_cds_body.len, v.mockBody.length),
  B_esc: exactFillerForL10k(v.signBEscapeSighash({ tx: probeTx, sourceOutputs: [plainOut(v.lockB), plainOut(v.lockB)], inputIndex: 0, F: 0 }).unlockingBytecode.length, modSummary.slhdsa_cds_body.len, v.mockBody.length),
  C_sh: exactFillerForL10k(v.signCPurePqSighash({ tx: probeTx, sourceOutputs: [plainOut(v.lockC), plainOut(v.lockC)], inputIndex: 0, F: 0 }).unlockingBytecode.length, modSummary.slhdsa_cds_body.len, v.mockBody.length),
};
console.log('Exact L=10,000B spend-time fillers (sighash_builder):', probeF);

const L10K_OP_LIMIT = (10000 + 41) * 800;
const L10K_HASH_LIMIT = Math.floor((10000 + 41) / 2);

const shRows = [];
for (const n of [1, 10, 24, 50, 75, 95, 100, 115, 120, 125]) {
  const tx = {
    version: 2,
    locktime: 0,
    inputs: Array.from({ length: n }, (_, i) => makeInput(5000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)),
    outputs: [plainOut(destLock, 1000n)],
  };
  const src = tx.inputs.map(() => plainOut(v.lockB, 1000n));
  const res = v.signBEscapeSighash({ tx, sourceOutputs: src, inputIndex: 0, F: probeF.B_esc });
  const realLen = res.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.slhdsa_cds_body.len)).length - pushBytes(v.mockBody).length);
  assert.equal(realLen, 10000, `expected exact L=10000, got ${realLen}`);
  tx.inputs[0].unlockingBytecode = res.unlockingBytecode;
  for (let i = 1; i < n; i++) tx.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyInputs(tx, src, n <= 25 ? tx.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-B-sh-${n}`);

  const m = getMetrics({ inputIndex: 0, sourceOutputs: src, transaction: tx });
  const wrapOp = m.opCost - mockExec69.opCost + slhDelta.opCost;
  const wrapHash = m.hashIters - mockExec69.hashIters + slhDelta.hashIters;
  shRows.push({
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

console.log('\nTable 1 — O(1) cs_cds_sighash & Profile A Classical Fan-In (F=800, 62B shell, 64B / 105B-wire followers):');
console.table(csRows);
console.log('\nTable 2 — O(N) Zero-OP_CHECKSIG sighash_builder Fan-In (Profile B Escape, L=10,000B exact):');
console.table(shRows);
