// BCH_2026_05 VM verification (real FIPS 205 SLH-DSA-SHA2-128s via @noble/post-quantum) and fan-in benchmark for Universal PQ Vault v5.0.
// Prerequisites: npm i @bitauth/libauth@next @noble/post-quantum
// Usage: node templates/pq-vault-v5-slhdsa-128s.template.test.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';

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

const p2sh32 = (redeem) => concat(unhex('aa20'), hash256(redeem), unhex('87'));

const u32le = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
};

const u32be = (n) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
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

// Version-resilient @noble/post-quantum Pure SLH-DSA-SHA2-128s signer (supports both v0.5+ (msg, sk) and pre-v0.5 (sk, msg))
let slhMsgFirst = null;
const slhKeygen = (seedTag) => {
  const seed48 = concat(
    sha256(Uint8Array.of(0x51, seedTag)),
    sha256(Uint8Array.of(0x52, seedTag)).subarray(0, 16),
  );
  return slh_dsa_sha2_128s.keygen(seed48);
};
const slhSign = (secretKey, msg) => {
  if (slhMsgFirst === null) {
    try {
      const sig = slh_dsa_sha2_128s.sign(msg, secretKey);
      if (sig instanceof Uint8Array && sig.length === 7856) {
        slhMsgFirst = true;
        return sig;
      }
    } catch {
      // Fallback to pre-v0.5 (secretKey, msg) argument order
    }
    slhMsgFirst = false;
  }
  return slhMsgFirst
    ? slh_dsa_sha2_128s.sign(msg, secretKey)
    : slh_dsa_sha2_128s.sign(secretKey, msg);
};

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

// Fast deterministic strict-NULLFAIL mock PQ plug-in (used only for high-iteration sweeps)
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

// Canonical module sizes & SHA-256 digests from unmodified template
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
    'hybrid_cds',
    'slhdsa_cds',
    'slhdsa_init',
    'slhdsa_cds_core',
    'fn_merkle',
    'fn_wots_pk',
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
  F > 0 ? concat(Uint8Array.of(0x00), pushNum(F), unhex('8088')) : new Uint8Array();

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

// Vault factory supporting BOTH real FIPS 205 SLH-DSA-128s ({ useRealSlh: true }) and fast mock mode
const makeVaults = (seedByte, { useRealSlh = false, sigLen = 7856 } = {}) => {
  const secpPriv = sha256(Uint8Array.of(0x11, seedByte));
  const secpPub = libauth.secp256k1.derivePublicKeyCompressed(secpPriv);
  if (typeof secpPub === 'string') throw new Error(secpPub);

  const mainKey = useRealSlh ? slhKeygen(seedByte * 3 + 1) : null;
  const escKey = useRealSlh ? slhKeygen(seedByte * 3 + 2) : null;
  const pqPk = useRealSlh ? mainKey.publicKey : sha256(Uint8Array.of(0x22, seedByte));
  const escPk = useRealSlh ? escKey.publicKey : sha256(Uint8Array.of(0x33, seedByte));
  const compoundPk = concat(secpPub, Uint8Array.of(0x08), pqPk);

  const signMainPq = (msg) => (useRealSlh ? slhSign(mainKey.secretKey, msg) : mockPqSign(pqPk, msg, sigLen));
  const signEscPq = (msg) => (useRealSlh ? slhSign(escKey.secretKey, msg) : mockPqSign(escPk, msg, sigLen));

  const compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      param_secp_pk: { script: `<0x${hex(secpPub)}>` },
      param_compound_pk: { script: `<0x${hex(compoundPk)}>` },
      param_pq_pk: { script: `<0x${hex(pqPk)}>` },
      param_esc_pq_pk: { script: `<0x${hex(escPk)}>` },
      ...(useRealSlh
        ? {}
        : {
            plugin_main_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
            plugin_esc_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
          }),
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
  const hybridCds = c('hybrid_cds');
  const pqCdsBody = c('plugin_main_pq_cds_body');
  const escCdsBody = c('plugin_esc_pq_cds_body');
  const mainBranchHash = sha256(concat(sha256(hybridCds), sha256(compoundPk)));
  const escBranchHash = sha256(concat(sha256(escCdsBody), sha256(escPk)));
  const routerA = c('router_a');
  const routerB = c('router_b');
  const routerC = c('router_c');
  const redeemA = c('_redeem_a');
  const redeemB = c('_redeem_b');
  const redeemC = c('_redeem_c');
  const lockA = p2sh32(redeemA);
  const lockB = p2sh32(redeemB);
  const lockC = p2sh32(redeemC);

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

  const signAClassical = ({ tx, sourceOutputs, inputIndex, ht = 0x61, useDer = false }) => {
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: routerA, ht });
    const rawSig = useDer ? signDer(secpPriv, sha256(mid)) : signSchnorr(secpPriv, sha256(mid));
    return concat(pushBytes(concat(rawSig, Uint8Array.of(ht))), pushBytes(secpPub), pushNum(1), pushBytes(routerA), pushBytes(redeemA));
  };

  const signAEscapeCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 850 }) => {
    const ephPriv = sha256(concat(Uint8Array.of(0xea, seedByte), u32le(inputIndex)));
    const ephPub = libauth.secp256k1.derivePublicKeyCompressed(ephPriv);
    if (typeof ephPub === 'string') throw new Error(ephPub);
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsSighash, ht });
    const secpTxSig = signSchnorr(ephPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: ephPub, csCdsSighash, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const escSig = signEscPq(signedMsg);
    return {
      spendScript,
      signedMsg,
      pqSig: escSig,
      unlockingBytecode: concat(
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(escSig),
        pushBytes(escPk),
        pushBytes(spendScript),
        pushBytes(escCdsBody),
        pushNum(0),
        pushBytes(routerA),
        pushBytes(redeemA),
      ),
    };
  };

  const signAEscapeSighash = ({ tx, sourceOutputs, inputIndex, F = 850 }) => {
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({ digest, sighashBuilder, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const escSig = signEscPq(signedMsg);
    return {
      spendScript,
      signedMsg,
      pqSig: escSig,
      unlockingBytecode: concat(
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(escSig),
        pushBytes(escPk),
        pushBytes(spendScript),
        pushBytes(escCdsBody),
        pushNum(0),
        pushBytes(routerA),
        pushBytes(redeemA),
      ),
    };
  };

  const signBHybridCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 850 }) => {
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsSighash, ht });
    const secpTxSig = signSchnorr(secpPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: secpPub, csCdsSighash, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const secpCdsSig = signSchnorr(secpPriv, sha256(signedMsg));
    const pqSig = signMainPq(signedMsg);
    const compoundSig = concat(Uint8Array.of(0x40), secpCdsSig, pqSig);
    return {
      spendScript,
      signedMsg,
      pqSig,
      unlockingBytecode: concat(
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(compoundSig),
        pushBytes(compoundPk),
        pushBytes(spendScript),
        pushNum(1),
        pushBytes(escBranchHash),
        pushBytes(hybridCds),
        pushBytes(routerB),
        pushBytes(redeemB),
      ),
    };
  };

  const signBHybridSighash = ({ tx, sourceOutputs, inputIndex, F = 916 }) => {
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({ digest, sighashBuilder, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const secpCdsSig = signSchnorr(secpPriv, sha256(signedMsg));
    const pqSig = signMainPq(signedMsg);
    const compoundSig = concat(Uint8Array.of(0x40), secpCdsSig, pqSig);
    return {
      spendScript,
      signedMsg,
      pqSig,
      unlockingBytecode: concat(
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(compoundSig),
        pushBytes(compoundPk),
        pushBytes(spendScript),
        pushNum(1),
        pushBytes(escBranchHash),
        pushBytes(hybridCds),
        pushBytes(routerB),
        pushBytes(redeemB),
      ),
    };
  };

  const signBEscapeCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 850 }) => {
    const ephPriv = sha256(concat(Uint8Array.of(0xeb, seedByte), u32le(inputIndex)));
    const ephPub = libauth.secp256k1.derivePublicKeyCompressed(ephPriv);
    if (typeof ephPub === 'string') throw new Error(ephPub);
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsSighash, ht });
    const secpTxSig = signSchnorr(ephPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: ephPub, csCdsSighash, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const escSig = signEscPq(signedMsg);
    return {
      spendScript,
      signedMsg,
      pqSig: escSig,
      unlockingBytecode: concat(
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(escSig),
        pushBytes(escPk),
        pushBytes(spendScript),
        pushNum(0),
        pushBytes(mainBranchHash),
        pushBytes(escCdsBody),
        pushBytes(routerB),
        pushBytes(redeemB),
      ),
    };
  };

  const signBEscapeSighash = ({ tx, sourceOutputs, inputIndex, F = 850 }) => {
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({ digest, sighashBuilder, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const escSig = signEscPq(signedMsg);
    return {
      spendScript,
      signedMsg,
      pqSig: escSig,
      unlockingBytecode: concat(
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(escSig),
        pushBytes(escPk),
        pushBytes(spendScript),
        pushNum(0),
        pushBytes(mainBranchHash),
        pushBytes(escCdsBody),
        pushBytes(routerB),
        pushBytes(redeemB),
      ),
    };
  };

  const signCPurePqCsCds = ({ tx, sourceOutputs, inputIndex, ht = 0x61, F = 850 }) => {
    const ephPriv = sha256(concat(Uint8Array.of(0xee, seedByte), u32le(inputIndex)));
    const ephPub = libauth.secp256k1.derivePublicKeyCompressed(ephPriv);
    if (typeof ephPub === 'string') throw new Error(ephPub);
    const mid = computeBchSighashMid({ tx, sourceOutputs, inputIndex, scriptCode: csCdsSighash, ht });
    const secpTxSig = signSchnorr(ephPriv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({ mid, ht, secpPk: ephPub, csCdsSighash, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const pqSig = signMainPq(signedMsg);
    return {
      spendScript,
      signedMsg,
      pqSig,
      unlockingBytecode: concat(
        pushBytes(secpTxSig),
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(pqSig),
        pushBytes(pqPk),
        pushBytes(spendScript),
        pushBytes(pqCdsBody),
        pushBytes(routerC),
        pushBytes(redeemC),
      ),
    };
  };

  const signCPurePqSighash = ({ tx, sourceOutputs, inputIndex, F = 850 }) => {
    const digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex });
    const spendScript = buildSighashBuilderSpendScript({ digest, sighashBuilder, F });
    const signedMsg = bindOutpoint(spendScript, tx, inputIndex);
    const pqSig = signMainPq(signedMsg);
    return {
      spendScript,
      signedMsg,
      pqSig,
      unlockingBytecode: concat(
        ...(F > 0 ? [pushBytes(new Uint8Array(F))] : []),
        pushBytes(pqSig),
        pushBytes(pqPk),
        pushBytes(spendScript),
        pushBytes(pqCdsBody),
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
    hybridCds,
    pqCdsBody,
    escCdsBody,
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
    signAEscapeCsCds,
    signAEscapeSighash,
    signBHybridCsCds,
    signBHybridSighash,
    signBEscapeCsCds,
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

const sampleTokens = [
  { amount: 500n, category: sha256(Uint8Array.of(0xc1)) },
  { amount: 0n, category: sha256(Uint8Array.of(0xc2)), nft: { capability: 'none', commitment: unhex('deadbeef') } },
  { amount: 0n, category: sha256(Uint8Array.of(0xc3)), nft: { capability: 'mutable', commitment: unhex('cafe') } },
  { amount: 100000n, category: sha256(Uint8Array.of(0xc4)), nft: { capability: 'minting', commitment: new Uint8Array() } },
];

// ============================================================================
// 0. Direct CashVM Unit Tests for Optimized slhdsa_init, fn_merkle & fn_wots_pk
// ============================================================================
{
  const realCompiler = libauth.walletTemplateToCompilerBCH(raw);
  const slhInit = realCompiler.generateBytecode({ scriptId: 'slhdsa_init', data: {} }).bytecode;
  const invokeMerkle = concat(slhInit, pushBytes(unhex('534c4810')), Uint8Array.of(0x8a));
  const invokeWots = concat(slhInit, pushBytes(unhex('534c4811')), Uint8Array.of(0x8a));

  const refMerkle = (adrsPrefix, authPath, leafIdx, leafNode) => {
    let node = leafNode;
    let idx = leafIdx;
    const levels = authPath.length / 16;
    for (let h = 1; h <= levels; h++) {
      const sib = authPath.subarray((h - 1) * 16, h * 16);
      const children = (idx & 1) === 1 ? concat(sib, node) : concat(node, sib);
      idx >>= 1;
      node = sha256(concat(adrsPrefix, Uint8Array.of(h), u32be(idx), children)).subarray(0, 16);
    }
    return node;
  };

  for (const { H, idx, zeroSibs } of [
    { H: 12, idx: 0x35a, zeroSibs: true },
    { H: 9, idx: 0, zeroSibs: false },
    { H: 9, idx: 0x1ff, zeroSibs: true },
  ]) {
    const adrs = concat(new Uint8Array(78).fill(0x31), new Uint8Array(3));
    const auth = concat(
      ...Array.from({ length: H }, (_, i) =>
        zeroSibs && (i === 0 || i === H - 1)
          ? new Uint8Array(16)
          : sha256(Uint8Array.of(0x90, H, i)).subarray(0, 16),
      ),
    );
    const leaf = sha256(Uint8Array.of(0x91, H, idx & 0xff)).subarray(0, 16);
    const expected = refMerkle(adrs, auth, idx, leaf);
    const redeem = concat(Uint8Array.of(0x75), invokeMerkle, pushBytes(expected), Uint8Array.of(0x87));
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        {
          ...makeInput(800 + H),
          unlockingBytecode: concat(pushBytes(adrs), pushBytes(auth), pushNum(idx), pushBytes(leaf), pushBytes(new Uint8Array(200)), pushBytes(redeem)),
        },
      ],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    const res = vm.verify({ inputIndex: 0, sourceOutputs: [plainOut(p2sh32(redeem), 1000n)], transaction: tx });
    assert.equal(res, true, `fn_merkle unit test (H=${H}, idx=${idx}) failed: ${res}`);
  }

  const refWotsPk = (layerTreePrefix, kpBe4, wotsSig, msg16) => {
    const wotsPkAdrs = concat(layerTreePrefix, Uint8Array.of(1), kpBe4, new Uint8Array(8));
    const wotsHashAdrs = concat(layerTreePrefix, Uint8Array.of(0), kpBe4, new Uint8Array(3));
    const digits = [];
    let sum = 0;
    for (let i = 0; i < 16; i++) {
      const hi = (msg16[i] >> 4) & 0x0f;
      const lo = msg16[i] & 0x0f;
      digits.push(hi, lo);
      sum += hi + lo;
    }
    const csum = 480 - sum;
    digits.push((csum >> 8) & 0x0f, (csum >> 4) & 0x0f, csum & 0x0f);
    const endpoints = [];
    for (let c = 0; c < 35; c++) {
      const prefix = concat(wotsHashAdrs, Uint8Array.of(c), new Uint8Array(3));
      let x = wotsSig.subarray(c * 16, (c + 1) * 16);
      for (let step = digits[c]; step < 15; step++) {
        x = sha256(concat(prefix, Uint8Array.of(step), x)).subarray(0, 16);
      }
      endpoints.push(x);
    }
    return sha256(concat(wotsPkAdrs, ...endpoints)).subarray(0, 16);
  };

  const layerTree = new Uint8Array(73).fill(0x27);
  const kpBe4 = unhex('000001ab');
  const wotsSig = concat(...Array.from({ length: 35 }, (_, c) => sha256(Uint8Array.of(0x95, c)).subarray(0, 16)));
  for (const [idx, msg16] of [
    [0, new Uint8Array(16).fill(0x00)],
    [1, new Uint8Array(16).fill(0xff)],
    [2, unhex('0123456789abcdef1032547698badcfe')],
  ]) {
    const expected = refWotsPk(layerTree, kpBe4, wotsSig, msg16);
    const redeem = concat(Uint8Array.of(0x75), invokeWots, pushBytes(expected), Uint8Array.of(0x87));
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [
        {
          ...makeInput(820 + idx),
          unlockingBytecode: concat(pushBytes(layerTree), pushBytes(kpBe4), pushBytes(wotsSig), pushBytes(msg16), pushBytes(new Uint8Array(1600)), pushBytes(redeem)),
        },
      ],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    const res = vm.verify({ inputIndex: 0, sourceOutputs: [plainOut(p2sh32(redeem), 1000n)], transaction: tx });
    assert.equal(res, true, `fn_wots_pk unit test #${idx} failed: ${res}`);
  }
  console.log('PASS: Direct CashVM unit tests for optimized slhdsa_init, fn_merkle (48B) & fn_wots_pk (121B)');
}

// ============================================================================
// 1. Real FIPS 205 SLH-DSA-SHA2-128s End-to-End Suite (@noble/post-quantum)
// ============================================================================
const rV = makeVaults(7, { useRealSlh: true });
const realSamples = [];
const measurePureSlhCds = (sig, msg, pk) => {
  // Exact standalone measurement of slhdsa_cds (570B) inside P2SH32 with matching-length 570B baseline
  const filler = pushBytes(new Uint8Array(1000));
  const slhRedeem = concat(Uint8Array.of(0x75), rV.pqCdsBody); // OP_DROP || slhdsa_cds (571B)
  const noopBody = concat(unhex('6d75510063'), pushBytes(new Uint8Array(rV.pqCdsBody.length - 9)), Uint8Array.of(0x68)); // 570B exact
  assert.equal(noopBody.length, rV.pqCdsBody.length);
  const noopRedeem = concat(Uint8Array.of(0x75), noopBody); // 571B exact

  const evalRedeem = (redeem) => {
    const tx = {
      version: 2,
      locktime: 0,
      inputs: [{ ...makeInput(860), unlockingBytecode: concat(pushBytes(sig), pushBytes(msg), pushBytes(pk), filler, pushBytes(redeem)) }],
      outputs: [plainOut(unhex('6a'), 0n)],
    };
    const m = getMetrics({ inputIndex: 0, sourceOutputs: [plainOut(p2sh32(redeem), 1000n)], transaction: tx });
    assert.equal(m.error, undefined, `standalone slhdsa_cds failed: ${m.error}`);
    return m;
  };

  const m = evalRedeem(slhRedeem);
  const mBase = evalRedeem(noopRedeem);
  // noopBody executes OP_2DROP(100) OP_DROP(100) <1>(101) OP_0(100) OP_IF(100) <skipped push>(100) OP_ENDIF(100) = 701 opCost, 0 hash iters
  const slhOp = m.opCost - (mBase.opCost - 701);
  const slhHash = m.hashIters - mBase.hashIters;
  // Each WOTS+ step = 2 hash iters & 1,620 opCost (810 opCost/iter); normalize to FIPS 205 mean 4,316 hash iters
  const normOp = slhOp + (4316 - slhHash) * 810;
  realSamples.push({ slhOp, slhHash, normOp });
};

{
  const realDest = rV.lockC;

  // (a) Profile A Escape — Mode 1 (ephemeral cs_cds_sighash, agg) & Mode 2 (sighash_builder, L=10,000B exact)
  {
    const src = [plainOut(rV.lockA), plainOut(rV.lockA)];
    const tx1 = { version: 2, locktime: 0, inputs: [makeInput(701, 0, SEQ_AGG), makeInput(702, 0, SEQ_FINAL)], outputs: [plainOut(realDest, 199000n)] };
    const s1 = rV.signAEscapeCsCds({ tx: tx1, sourceOutputs: src, inputIndex: 0, F: 1000 });
    tx1.inputs[0].unlockingBytecode = s1.unlockingBytecode;
    tx1.inputs[1].unlockingBytecode = rV.unlockFollower(rV.redeemA, 0);
    verifyAllInputs(tx1, src, 'REAL-SLH A-escape-Mode1-agg');
    measurePureSlhCds(s1.pqSig, s1.signedMsg, rV.escPk);

    const tx2 = { version: 2, locktime: 0, inputs: [makeInput(703, 0, SEQ_AGG), makeInput(704, 0, SEQ_FINAL)], outputs: [plainOut(realDest, 199000n)] };
    const s2 = rV.signAEscapeSighash({ tx: tx2, sourceOutputs: src, inputIndex: 0, F: 1048 });
    assert.equal(s2.unlockingBytecode.length, 10000);
    tx2.inputs[0].unlockingBytecode = s2.unlockingBytecode;
    tx2.inputs[1].unlockingBytecode = rV.unlockFollower(rV.redeemA, 0);
    verifyAllInputs(tx2, src, 'REAL-SLH A-escape-Mode2-agg');
    measurePureSlhCds(s2.pqSig, s2.signedMsg, rV.escPk);
  }

  // (b) Profile B Hybrid Mode 1 (cs_cds_sighash + CashTokens) & Escape Mode 2 (sighash_builder + CashTokens, L=10,000B exact)
  {
    const src = [plainOut(rV.lockB), ...sampleTokens.map((t) => tokenOut(rV.lockB, 10000n, t))];
    const outs = [plainOut(realDest, 99000n), ...sampleTokens.map((t) => tokenOut(realDest, 10000n, t))];

    const tx1 = { version: 2, locktime: 0, inputs: src.map((_, i) => makeInput(710 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)), outputs: outs };
    const s1 = rV.signBHybridCsCds({ tx: tx1, sourceOutputs: src, inputIndex: 0, F: 850 });
    assert.equal(s1.unlockingBytecode.length, 9780);
    tx1.inputs[0].unlockingBytecode = s1.unlockingBytecode;
    for (let i = 1; i < tx1.inputs.length; i++) tx1.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemB, 0);
    verifyAllInputs(tx1, src, 'REAL-SLH B-hybrid-Mode1-CashTokens');
    measurePureSlhCds(s1.pqSig, s1.signedMsg, rV.pqPk);

    const tx2 = { version: 2, locktime: 0, inputs: src.map((_, i) => makeInput(720 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)), outputs: outs };
    const s2 = rV.signBEscapeSighash({ tx: tx2, sourceOutputs: src, inputIndex: 0, F: 1052 });
    assert.equal(s2.unlockingBytecode.length, 10000);
    tx2.inputs[0].unlockingBytecode = s2.unlockingBytecode;
    for (let i = 1; i < tx2.inputs.length; i++) tx2.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemB, 0);
    verifyAllInputs(tx2, src, 'REAL-SLH B-escape-Mode2-CashTokens');
    measurePureSlhCds(s2.pqSig, s2.signedMsg, rV.escPk);

    const tx3 = { version: 2, locktime: 0, inputs: src.map((_, i) => makeInput(725 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)), outputs: outs };
    const s3 = rV.signBHybridSighash({ tx: tx3, sourceOutputs: src, inputIndex: 0, F: 916 });
    assert.equal(s3.unlockingBytecode.length, 10000);
    tx3.inputs[0].unlockingBytecode = s3.unlockingBytecode;
    for (let i = 1; i < tx3.inputs.length; i++) tx3.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemB, 0);
    verifyAllInputs(tx3, src, 'REAL-SLH B-hybrid-Mode2-CashTokens');
  }

  // (c) Profile C Pure-PQ — Mode 1 (N=840 real 98 KB TX) & Mode 2 (N=100 real 20.5 KB 0-CS TX, L=10,000B exact)
  {
    const n1 = 840;
    const tx1 = { version: 2, locktime: 0, inputs: Array.from({ length: n1 }, (_, i) => makeInput(730 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)), outputs: [plainOut(realDest, 1000n)] };
    const src1 = tx1.inputs.map(() => plainOut(rV.lockC, 1000n));
    const s1 = rV.signCPurePqCsCds({ tx: tx1, sourceOutputs: src1, inputIndex: 0, F: 1000 });
    tx1.inputs[0].unlockingBytecode = s1.unlockingBytecode;
    for (let i = 1; i < n1; i++) tx1.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemC, 0);
    verifyInputs(tx1, src1, [0, 1, n1 - 1], 'REAL-SLH C-Mode1-N840');
    measurePureSlhCds(s1.pqSig, s1.signedMsg, rV.pqPk);

    const n2 = 100;
    const tx2 = { version: 2, locktime: 0, inputs: Array.from({ length: n2 }, (_, i) => makeInput(1700 + i, 0, i === 0 ? SEQ_AGG : SEQ_FINAL)), outputs: [plainOut(realDest, 1000n)] };
    const src2 = tx2.inputs.map(() => plainOut(rV.lockC, 1000n));
    const s2 = rV.signCPurePqSighash({ tx: tx2, sourceOutputs: src2, inputIndex: 0, F: 1093 });
    assert.equal(s2.unlockingBytecode.length, 10000);
    tx2.inputs[0].unlockingBytecode = s2.unlockingBytecode;
    for (let i = 1; i < n2; i++) tx2.inputs[i].unlockingBytecode = rV.unlockFollower(rV.redeemC, 0);
    verifyInputs(tx2, src2, [0, 1, n2 - 1], 'REAL-SLH C-Mode2-N100');
    measurePureSlhCds(s2.pqSig, s2.signedMsg, rV.pqPk);

    // Real SLH-DSA negative checks: bit-flip in R (0), SIG_FORS (100), SIG_HT (5000); outpoint replay; strict NULLFAIL
    const sigOff = pushBytes(new Uint8Array(1093)).length + 3; // after filler push + OP_PUSHDATA2 header of pqSig
    for (const bitOff of [0, 100, 5000]) {
      const badUnlock = Uint8Array.from(s2.unlockingBytecode);
      badUnlock[sigOff + bitOff] ^= 0x01;
      const badTx = { ...tx2, inputs: [{ ...tx2.inputs[0], unlockingBytecode: badUnlock }, ...tx2.inputs.slice(1)] };
      assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src2, transaction: badTx }), true, `corrupted real SLH-DSA sig byte ${bitOff} must fail`);
    }
    const replayTx = { ...tx2, inputs: [{ ...tx2.inputs[0], outpointIndex: 1 }, ...tx2.inputs.slice(1)] };
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src2, transaction: replayTx }), true, 'real SLH-DSA outpoint replay must fail');

    // Empty sig -> hybrid_cds_prefix OP_ELSE -> slhdsa_init -> slhdsa_cds_core returns <0> -> router_b OP_VERIFY aborts
    const txEmpty = { version: 2, locktime: 0, inputs: [makeInput(40, 0, SEQ_AGG)], outputs: [plainOut(realDest, 99000n)] };
    const srcEmpty = [plainOut(rV.lockB)];
    const dummyScript = buildCsCdsSpendScript({ mid: new Uint8Array(32), ht: 0x61, secpPk: rV.secpPub, csCdsSighash: rV.csCdsSighash, F: 850 });
    txEmpty.inputs[0].unlockingBytecode = concat(
      pushBytes(new Uint8Array(64)),
      pushBytes(new Uint8Array(850)),
      pushBytes(new Uint8Array()),
      pushBytes(rV.compoundPk),
      pushBytes(dummyScript),
      pushNum(1),
      pushBytes(rV.escBranchHash),
      pushBytes(rV.hybridCds),
      pushBytes(rV.routerB),
      pushBytes(rV.redeemB),
    );
    const emptyRes = getMetrics({ inputIndex: 0, sourceOutputs: srcEmpty, transaction: txEmpty });
    assert.ok(emptyRes.error && String(emptyRes.error).toLowerCase().includes('verify'), `expected OP_VERIFY failure on empty sig, got: ${emptyRes.error}`);

    // Real SLH-DSA length checks (sig != 7,856B; pk != 32B) & Profile C strict NULLFAIL empty sig
    {
      const slhRedeem = concat(Uint8Array.of(0x75), rV.pqCdsBody);
      const slhLock = p2sh32(slhRedeem);
      const filler = pushBytes(new Uint8Array(1000));
      for (const [badSig, badPk, label] of [
        [s2.pqSig.subarray(0, 7855), rV.pqPk, '7855B sig'],
        [concat(s2.pqSig, Uint8Array.of(0)), rV.pqPk, '7857B sig'],
        [s2.pqSig, rV.pqPk.subarray(0, 31), '31B pk'],
        [s2.pqSig, concat(rV.pqPk, Uint8Array.of(0)), '33B pk'],
      ]) {
        const txLen = {
          version: 2,
          locktime: 0,
          inputs: [{ ...makeInput(861), unlockingBytecode: concat(pushBytes(badSig), pushBytes(s2.signedMsg), pushBytes(badPk), filler, pushBytes(slhRedeem)) }],
          outputs: [plainOut(unhex('6a'), 0n)],
        };
        assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: [plainOut(slhLock, 1000n)], transaction: txLen }), true, `slhdsa_cds must reject ${label}`);
      }

      const txEmptyC = { version: 2, locktime: 0, inputs: [makeInput(41, 0, SEQ_FINAL)], outputs: [plainOut(realDest, 99000n)] };
      const srcEmptyC = [plainOut(rV.lockC)];
      const dummySpendC = buildSighashBuilderSpendScript({ digest: new Uint8Array(32), sighashBuilder: rV.sighashBuilder, F: 1093 });
      txEmptyC.inputs[0].unlockingBytecode = concat(
        pushBytes(new Uint8Array(1093)),
        pushBytes(new Uint8Array()),
        pushBytes(rV.pqPk),
        pushBytes(dummySpendC),
        pushBytes(rV.pqCdsBody),
        pushBytes(rV.routerC),
        pushBytes(rV.redeemC),
      );
      const emptyCRes = getMetrics({ inputIndex: 0, sourceOutputs: srcEmptyC, transaction: txEmptyC });
      assert.ok(emptyCRes.error && String(emptyCRes.error).toLowerCase().includes('verify'), `expected OP_VERIFY failure on Profile C empty sig, got: ${emptyCRes.error}`);
    }
  }
}

const SLH_BASE_OP = Math.round(realSamples.reduce((s, x) => s + x.normOp, 0) / realSamples.length);
const SLH_BASE_HASH = 4_316;
console.log('PASS: Real FIPS 205 SLH-DSA-SHA2-128s end-to-end suite (Profiles A/B/C, Mode 1 N=840, Mode 2 N=100, CashTokens & negative checks)');
console.log('Calibrated real slhdsa_cds (570B) samples & mean-normalized SLH_BASE_OP:', { realSamples, SLH_BASE_OP, SLH_BASE_HASH });

// ============================================================================
// 2. Exhaustive Fast Matrix: Classical, Partial Sighash, Boundaries, P2SH20 & Negative Checks
// ============================================================================
const v = makeVaults(1, { useRealSlh: false });
const destLock = v.lockC;

// Profile A Classical (0x61 agg/single, BIP68/CSV agg, 0x41, DER, 0x43)
{
  const src = [plainOut(v.lockA), plainOut(v.lockA)];
  const tx = { version: 2, locktime: 0, inputs: [makeInput(10, 0, SEQ_AGG), makeInput(11, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
  tx.inputs[0].unlockingBytecode = v.signAClassical({ tx, sourceOutputs: src, inputIndex: 0, ht: 0x61 });
  tx.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(tx, src, 'A-classical-0x61-agg');

  const txCsv = { version: 2, locktime: 0, inputs: [makeInput(17, 0, SEQ_AGG_CSV), makeInput(18, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
  txCsv.inputs[0].unlockingBytecode = v.signAClassical({ tx: txCsv, sourceOutputs: src, inputIndex: 0, ht: 0x61 });
  txCsv.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(txCsv, src, 'A-classical-0x61-csv-agg');

  const tx41 = { version: 2, locktime: 0, inputs: [makeInput(15, 0, SEQ_AGG), makeInput(16, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
  tx41.inputs[0].unlockingBytecode = v.signAClassical({ tx: tx41, sourceOutputs: src, inputIndex: 0, ht: 0x41 });
  tx41.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  verifyAllInputs(tx41, src, 'A-classical-0x41-agg');

  tx41.inputs[0].unlockingBytecode = v.signAClassical({ tx: tx41, sourceOutputs: src, inputIndex: 0, ht: 0x61, useDer: true });
  verifyAllInputs(tx41, src, 'A-classical-DER-agg');

  const txS = { version: 2, locktime: 0, inputs: [makeInput(12, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 99000n)] };
  const srcS = [plainOut(v.lockA)];
  txS.inputs[0].unlockingBytecode = v.signAClassical({ tx: txS, sourceOutputs: srcS, inputIndex: 0, ht: 0x61 });
  verifyAllInputs(txS, srcS, 'A-classical-0x61-single');
  txS.inputs[0].unlockingBytecode = v.signAClassical({ tx: txS, sourceOutputs: srcS, inputIndex: 0, ht: 0x43 });
  verifyAllInputs(txS, srcS, 'A-classical-0x43-single');
}

// Profile B partial sighash, non-zero leader index, Escape Mode 1; Profile C sign-bit boundaries, 10x10 token s16_flush & P2SH20
{
  const tx = { version: 2, locktime: 0, inputs: [makeInput(1, 0, SEQ_FINAL), makeInput(2, 0, SEQ_AGG), makeInput(3, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 299000n)] };
  const src = tx.inputs.map(() => plainOut(v.lockB));
  tx.inputs[0].unlockingBytecode = v.unlockFollower(v.redeemB, 1);
  tx.inputs[1].unlockingBytecode = v.signBHybridCsCds({ tx, sourceOutputs: src, inputIndex: 1 }).unlockingBytecode;
  tx.inputs[2].unlockingBytecode = v.unlockFollower(v.redeemB, 1);
  verifyAllInputs(tx, src, 'B-hybrid-non0-leader');

  const txS = { version: 2, locktime: 0, inputs: [makeInput(4, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 99000n)] };
  txS.inputs[0].unlockingBytecode = v.signBHybridCsCds({ tx: txS, sourceOutputs: [plainOut(v.lockB)], inputIndex: 0, ht: 0x43 }).unlockingBytecode;
  verifyAllInputs(txS, [plainOut(v.lockB)], 'B-hybrid-single-SIGHASH_SINGLE');

  const txBE1 = { version: 2, locktime: 0, inputs: [makeInput(7, 0, SEQ_AGG), makeInput(8, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
  const srcBE1 = [plainOut(v.lockB), plainOut(v.lockB)];
  txBE1.inputs[0].unlockingBytecode = v.signBEscapeCsCds({ tx: txBE1, sourceOutputs: srcBE1, inputIndex: 0 }).unlockingBytecode;
  txBE1.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyAllInputs(txBE1, srcBE1, 'B-escape-cs-cds-agg');

  // Sign-bit / high-value boundary vector for sighash_builder (LE5/LE8/LE9 OP_NUM2BIN parity)
  const maxFt = (1n << 63n) - 1n;
  const hiSats = 2_000_000_000_000_000n;
  const catEdge = sha256(Uint8Array.of(0xcf));
  const txEdge = {
    version: 2,
    locktime: 0xffffffff,
    inputs: [makeInput(26, 0x80000000, SEQ_FINAL)],
    outputs: [tokenOut(destLock, hiSats - 1000n, { amount: maxFt, category: catEdge })],
  };
  const srcEdge = [tokenOut(v.lockC, hiSats, { amount: maxFt, category: catEdge })];
  txEdge.inputs[0].unlockingBytecode = v.signCPurePqSighash({ tx: txEdge, sourceOutputs: srcEdge, inputIndex: 0 }).unlockingBytecode;
  verifyAllInputs(txEdge, srcEdge, 'C-sighash-sign-bit-boundaries');

  // 10 token inputs -> 10 token outputs (triggers s16_flush in Streams 2 & 3)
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

  // Exact SHA256-S16 1,014B (no 2nd flush) & 1,015B (1B-remainder 2nd flush) Stream 3 boundaries
  const bndCat = sha256(Uint8Array.of(0xce));
  for (const [plainCnt, tokCnt, label] of [
    [34, 5, '1014B-no-flush'],
    [9, 14, '1015B-1B-rem-flush'],
  ]) {
    const outs = [
      ...Array.from({ length: plainCnt }, () => plainOut(destLock, 1000n)),
      ...Array.from({ length: tokCnt }, () => tokenOut(destLock, 1000n, { amount: 100n, category: bndCat })),
    ];
    const srcBnd = [tokenOut(v.lockC, 1_000_000n, { amount: 10_000n, category: bndCat })];
    const txBnd = { version: 2, locktime: 0, inputs: [makeInput(90 + tokCnt, 0, SEQ_FINAL)], outputs: outs };
    txBnd.inputs[0].unlockingBytecode = v.signCPurePqSighash({ tx: txBnd, sourceOutputs: srcBnd, inputIndex: 0 }).unlockingBytecode;
    verifyAllInputs(txBnd, srcBnd, `C-sighash-s16-boundary-${label}`);
  }

  // Zero-script-change P2SH20 smoke test
  const p2sh20Compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      prevout_c: { ...raw.scripts.prevout_c, lockingType: 'p2sh20' },
      param_pq_pk: { script: `<0x${hex(v.pqPk)}>` },
      plugin_main_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
    },
  });
  const lockC20 = p2sh20Compiler.generateBytecode({ scriptId: 'prevout_c', data: {} }).bytecode;
  assert.equal(lockC20.length, 23);
  const src20 = [plainOut(lockC20), plainOut(lockC20)];
  const tx20 = { version: 2, locktime: 0, inputs: [makeInput(95, 0, SEQ_AGG), makeInput(96, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
  tx20.inputs[0].unlockingBytecode = v.signCPurePqCsCds({ tx: tx20, sourceOutputs: src20, inputIndex: 0 }).unlockingBytecode;
  tx20.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyAllInputs(tx20, src20, 'P2SH20-C-cs-cds-agg');
  tx20.inputs[0].unlockingBytecode = v.signCPurePqSighash({ tx: tx20, sourceOutputs: src20, inputIndex: 0 }).unlockingBytecode;
  verifyAllInputs(tx20, src20, 'P2SH20-C-sighash-agg');
}

// Negative & malleability matrix across Layers 1, 2, and 3
{
  const tx1 = { version: 2, locktime: 0, inputs: [makeInput(30, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 99000n)] };
  const src1 = [plainOut(v.lockB)];
  tx1.inputs[0].unlockingBytecode = concat(Uint8Array.of(0x51), v.signBHybridCsCds({ tx: tx1, sourceOutputs: src1, inputIndex: 0 }).unlockingBytecode);
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src1, transaction: tx1 }), true, 'injected stack item must fail CLEANSTACK');

  const tx2 = { version: 2, locktime: 0, inputs: [makeInput(31, 0, SEQ_AGG), makeInput(32, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
  const src2 = [plainOut(v.lockA), plainOut(v.lockA)];
  tx2.inputs[0].unlockingBytecode = v.signAEscapeSighash({ tx: tx2, sourceOutputs: src2, inputIndex: 0 }).unlockingBytecode;
  tx2.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemA, 0);
  const tx2Mut = { ...tx2, inputs: [tx2.inputs[0], { ...tx2.inputs[1], sequenceNumber: SEQ_AGG }] };
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: src2, transaction: tx2Mut }), true, 'sighash_builder must reject mutated sibling nSequence');

  const txRep0 = { version: 2, locktime: 0, inputs: [makeInput(100)], outputs: [plainOut(destLock, 99000n)] };
  const srcRep0 = [plainOut(v.lockC)];
  const looseSpend = unhex('5175');
  const looseSig = mockPqSign(v.pqPk, bindOutpoint(looseSpend, txRep0, 0));
  const looseUnlock = concat(pushBytes(looseSig), pushBytes(v.pqPk), pushBytes(looseSpend), pushBytes(v.pqCdsBody), pushBytes(v.routerC), pushBytes(v.redeemC));
  txRep0.inputs[0].unlockingBytecode = looseUnlock;
  assert.equal(vm.verify({ inputIndex: 0, sourceOutputs: srcRep0, transaction: txRep0 }), true);
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcRep0, transaction: { ...txRep0, inputs: [{ ...makeInput(101), unlockingBytecode: looseUnlock }] } }), true, 'outpoint pinning must block replay');

  for (const badLeaderSeq of [SEQ_FINAL, 0x00000001, 0xafffffff, 0xfbffffff]) {
    const txF = { version: 2, locktime: 0, inputs: [makeInput(102, 0, badLeaderSeq), makeInput(103, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
    const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
    txF.inputs[0].unlockingBytecode = v.signBHybridCsCds({ tx: txF, sourceOutputs: srcFB, inputIndex: 0 }).unlockingBytecode;
    txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcFB, transaction: txF }), true, `follower must reject leader nSeq 0x${badLeaderSeq.toString(16)}`);
  }

  {
    const txF = { version: 2, locktime: 0, inputs: [makeInput(102, 0, SEQ_AGG), makeInput(103, 0, SEQ_AGG)], outputs: [plainOut(destLock, 199000n)] };
    const srcFB = [plainOut(v.lockB), plainOut(v.lockB)];
    txF.inputs[0].unlockingBytecode = v.signBHybridCsCds({ tx: txF, sourceOutputs: srcFB, inputIndex: 0 }).unlockingBytecode;
    txF.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcFB, transaction: txF }), true, 'follower with own 0xA must fail');
  }

  for (const seq of [SEQ_FINAL, SEQ_AGG]) {
    const txSelf = { version: 2, locktime: 0, inputs: [{ ...makeInput(102, 0, seq), unlockingBytecode: v.unlockFollower(v.redeemB, 0) }], outputs: [plainOut(destLock, 99000n)] };
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: [plainOut(v.lockB)], transaction: txSelf }), true, 'self-delegating follower must fail');
  }

  {
    const txPair = { version: 2, locktime: 0, inputs: [{ ...makeInput(102, 0, SEQ_AGG), unlockingBytecode: v.unlockFollower(v.redeemB, 1) }, { ...makeInput(103, 0, SEQ_FINAL), unlockingBytecode: v.unlockFollower(v.redeemB, 0) }], outputs: [plainOut(destLock, 199000n)] };
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: [plainOut(v.lockB), plainOut(v.lockB)], transaction: txPair }), true, 'paired follower must fail');
  }

  {
    const txCross = { version: 2, locktime: 0, inputs: [makeInput(102, 0, SEQ_AGG), makeInput(103, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 199000n)] };
    const srcCross = [plainOut(v.lockA), plainOut(v.lockB)];
    txCross.inputs[0].unlockingBytecode = v.signAClassical({ tx: txCross, sourceOutputs: srcCross, inputIndex: 0, ht: 0x61 });
    txCross.inputs[1].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
    assert.notEqual(vm.verify({ inputIndex: 1, sourceOutputs: srcCross, transaction: txCross }), true, 'cross-scriptPubKey follower must fail');
  }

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
    txSel.inputs[0].unlockingBytecode = concat(pushBytes(txSigB), pushBytes(compSigB), pushBytes(v.compoundPk), pushBytes(spendB), badSel, pushBytes(v.escBranchHash), pushBytes(v.hybridCds), pushBytes(v.routerB), pushBytes(v.redeemB));
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelB, transaction: txSel }), true, `router_b must reject selector ${hex(badSel)}`);
  }

  txSel.inputs[0].unlockingBytecode = concat(pushBytes(txSigB), pushBytes(compSigB), pushBytes(v.compoundPk), pushBytes(spendB), pushNum(0), pushBytes(v.escBranchHash), pushBytes(v.hybridCds), pushBytes(v.routerB), pushBytes(v.redeemB));
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcSelB, transaction: txSel }), true, 'router_b must reject swapped sel');

  const txNull = { version: 2, locktime: 0, inputs: [makeInput(106)], outputs: [plainOut(destLock, 99000n)] };
  const srcNull = [plainOut(v.lockB)];
  const midNull = computeBchSighashMid({ tx: txNull, sourceOutputs: srcNull, inputIndex: 0, scriptCode: v.csCdsSighash, ht: 0x61 });
  const spendNull = buildCsCdsSpendScript({ mid: midNull, ht: 0x61, secpPk: v.secpPub, csCdsSighash: v.csCdsSighash, F: 0 });
  const secpCdsOnly = v.signSchnorr(v.secpPriv, sha256(bindOutpoint(spendNull, txNull, 0)));
  txNull.inputs[0].unlockingBytecode = concat(pushBytes(v.signSchnorr(v.secpPriv, sha256(midNull))), pushBytes(concat(Uint8Array.of(0x40), secpCdsOnly)), pushBytes(v.compoundPk), pushBytes(spendNull), pushNum(1), pushBytes(v.escBranchHash), pushBytes(v.hybridCds), pushBytes(v.routerB), pushBytes(v.redeemB));
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcNull, transaction: txNull }), true, 'hybrid_cds_prefix must reject 0-byte pq_sig');

  txNull.inputs[0].unlockingBytecode = concat(pushBytes(v.signDer(v.secpPriv, sha256(midNull))), pushBytes(concat(Uint8Array.of(0x40), secpCdsOnly, mockPqSign(v.pqPk, bindOutpoint(spendNull, txNull, 0)))), pushBytes(v.compoundPk), pushBytes(spendNull), pushNum(1), pushBytes(v.escBranchHash), pushBytes(v.hybridCds), pushBytes(v.routerB), pushBytes(v.redeemB));
  assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcNull, transaction: txNull }), true, 'cs_cds_sighash must reject DER ECDSA signature');

  // hybrid_cds_prefix: mismatched pq_tag (0x09 != 0x08) & non-0x40 sig length prefix
  {
    const badTagPk = concat(v.secpPub, Uint8Array.of(0x09), v.pqPk);
    const badComp = libauth.walletTemplateToCompilerBCH({
      ...raw,
      scripts: {
        ...raw.scripts,
        param_compound_pk: { script: `<0x${hex(badTagPk)}>` },
        param_esc_pq_pk: { script: `<0x${hex(v.escPk)}>` },
        plugin_main_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
        plugin_esc_pq_cds_body: { script: MOCK_PQ_CDS_SCRIPT },
        _redeem_b: { script: raw.scripts.prevout_b.script },
      },
    });
    const bc = (id) => badComp.generateBytecode({ scriptId: id, data: {} }).bytecode;
    const badRedeemB = bc('_redeem_b');
    const badRouterB = bc('router_b');
    const badLockB = p2sh32(badRedeemB);
    const srcTag = [plainOut(badLockB)];
    const txTag = { version: 2, locktime: 0, inputs: [makeInput(107)], outputs: [plainOut(destLock, 99000n)] };
    const midTag = computeBchSighashMid({ tx: txTag, sourceOutputs: srcTag, inputIndex: 0, scriptCode: v.csCdsSighash, ht: 0x61 });
    const spendTag = buildCsCdsSpendScript({ mid: midTag, ht: 0x61, secpPk: v.secpPub, csCdsSighash: v.csCdsSighash, F: 0 });
    const msgTag = bindOutpoint(spendTag, txTag, 0);
    const sigTag = concat(Uint8Array.of(0x40), v.signSchnorr(v.secpPriv, sha256(msgTag)), mockPqSign(v.pqPk, msgTag));
    txTag.inputs[0].unlockingBytecode = concat(
      pushBytes(v.signSchnorr(v.secpPriv, sha256(midTag))),
      pushBytes(sigTag),
      pushBytes(badTagPk),
      pushBytes(spendTag),
      pushNum(1),
      pushBytes(v.escBranchHash),
      pushBytes(v.hybridCds),
      pushBytes(badRouterB),
      pushBytes(badRedeemB),
    );
    assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcTag, transaction: txTag }), true, 'hybrid_cds_prefix must reject mismatched pq_tag');

    const msgNull = bindOutpoint(spendNull, txNull, 0);
    const validPqNull = mockPqSign(v.pqPk, msgNull);
    const derCdsNull = v.signDer(v.secpPriv, sha256(msgNull));
    for (const [badCompSig, label] of [
      [concat(Uint8Array.of(0x41), secpCdsOnly, validPqNull), '0x41 prefix'],
      [concat(Uint8Array.of(derCdsNull.length), derCdsNull, validPqNull), 'DER ECDSA prefix'],
    ]) {
      txNull.inputs[0].unlockingBytecode = concat(
        pushBytes(v.signSchnorr(v.secpPriv, sha256(midNull))),
        pushBytes(badCompSig),
        pushBytes(v.compoundPk),
        pushBytes(spendNull),
        pushNum(1),
        pushBytes(v.escBranchHash),
        pushBytes(v.hybridCds),
        pushBytes(v.routerB),
        pushBytes(v.redeemB),
      );
      assert.notEqual(vm.verify({ inputIndex: 0, sourceOutputs: srcNull, transaction: txNull }), true, `hybrid_cds_prefix must reject ${label}`);
    }
  }
}
console.log('PASS: Classical, BIP68/CSV, boundaries, 10x10 token s16_flush, P2SH20 & Layer 1/2/3 negative matrix');

// ============================================================================
// 3. Benchmark Sweeps Using Real Calibrated SLH_BASE_OP
// ============================================================================
const measureMockExecCost = (msgLen) => {
  const msg = new Uint8Array(msgLen).fill(0x42);
  const sig = mockPqSign(v.pqPk, msg, 7856);
  const unlock = concat(pushBytes(sig), pushBytes(msg), pushBytes(v.pqPk));
  const tx = { version: 2, locktime: 0, inputs: [{ ...makeInput(900), unlockingBytecode: unlock }], outputs: [plainOut(unhex('6a'), 0n)] };
  const withBody = getMetrics({ inputIndex: 0, sourceOutputs: [plainOut(v.pqCdsBody, 1000n)], transaction: tx });
  const dropOnly = getMetrics({ inputIndex: 0, sourceOutputs: [plainOut(Uint8Array.of(0x6d), 1000n)], transaction: tx });
  assert.equal(withBody.error, undefined);
  return { opCost: withBody.opCost - (dropOnly.opCost - 100), hashIters: withBody.hashIters - dropOnly.hashIters };
};

const measureBodySizeDelta = (realLen, mockLen) => {
  const makeNoop = (targetLen) => {
    const ov = targetLen <= 79 ? 4 : targetLen <= 260 ? 5 : 6;
    const b = concat(Uint8Array.of(0x00, 0x63), pushBytes(new Uint8Array(targetLen - ov)), Uint8Array.of(0x68));
    assert.equal(b.length, targetLen);
    return b;
  };
  const probeLock = libauth
    .walletTemplateToCompilerBCH({ ...raw, scripts: { probe: { script: 'OP_DUP <1> OP_DEFINE OP_SHA256 OP_DROP <1> OP_INVOKE <1>' } } })
    .generateBytecode({ scriptId: 'probe', data: {} }).bytecode;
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

const hybDelta = measureBodySizeDelta(modSummary.hybrid_cds.len, v.hybridCds.length);
const slhDelta = measureBodySizeDelta(modSummary.slhdsa_cds.len, v.pqCdsBody.length);
const mockExec69 = measureMockExecCost(69);

const estTxSize = (leaderUnlockLen, n, leaderIdx = 0) => {
  const leaderWire = 36 + compactSize(leaderUnlockLen).length + leaderUnlockLen + 4;
  let followersWire = 0;
  for (let i = 0; i < n; i++) {
    if (i === leaderIdx) continue;
    const fLen = pushNum(leaderIdx).length + 63;
    followersWire += 36 + compactSize(fLen).length + fLen + 4;
  }
  return 8 + compactSize(n).length + 1 + leaderWire + followersWire + 44;
};

const exactFillerForL10k = (mockUnlockLenNoFiller, realBodyLen, mockBodyLen) => {
  const realPushDelta = pushBytes(new Uint8Array(realBodyLen)).length - pushBytes(new Uint8Array(mockBodyLen)).length;
  return 10000 - (mockUnlockLenNoFiller + realPushDelta + 9);
};

// Table 1 — O(1) cs_cds_sighash & Profile A Classical Fan-In (F=850)
const csRows = [];
for (const n of [1, 10, 50, 100, 500, 840]) {
  const txB = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(1000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)), outputs: [plainOut(destLock, 1000n)] };
  const srcB = txB.inputs.map(() => plainOut(v.lockB, 1000n));
  const resB = v.signBHybridCsCds({ tx: txB, sourceOutputs: srcB, inputIndex: 0, F: 850 });
  txB.inputs[0].unlockingBytecode = resB.unlockingBytecode;
  for (let i = 1; i < n; i++) txB.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemB, 0);
  verifyInputs(txB, srcB, n <= 20 ? txB.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-B-cs-${n}`);

  const mB = getMetrics({ inputIndex: 0, sourceOutputs: srcB, transaction: txB });
  const mF = n > 1 ? getMetrics({ inputIndex: 1, sourceOutputs: srcB, transaction: txB }) : null;
  const realLenB = resB.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.hybrid_cds.len)).length - pushBytes(v.hybridCds).length);
  const wrapOpB = mB.opCost - mockExec69.opCost + hybDelta.opCost;
  const wrapHashB = mB.hashIters - mockExec69.hashIters + hybDelta.hashIters;

  const txC = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(2000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)), outputs: [plainOut(destLock, 1000n)] };
  const srcC = txC.inputs.map(() => plainOut(v.lockC, 1000n));
  const resC = v.signCPurePqCsCds({ tx: txC, sourceOutputs: srcC, inputIndex: 0, F: 850 });
  txC.inputs[0].unlockingBytecode = resC.unlockingBytecode;
  for (let i = 1; i < n; i++) txC.inputs[i].unlockingBytecode = v.unlockFollower(v.redeemC, 0);
  verifyInputs(txC, srcC, n <= 20 ? txC.inputs.map((_, i) => i) : [0, 1, n - 1], `bench-C-cs-${n}`);

  const mC = getMetrics({ inputIndex: 0, sourceOutputs: srcC, transaction: txC });
  const realLenC = resC.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.slhdsa_cds.len)).length - pushBytes(v.pqCdsBody).length);
  const wrapOpC = mC.opCost - mockExec69.opCost + slhDelta.opCost;
  const wrapHashC = mC.hashIters - mockExec69.hashIters + slhDelta.hashIters;

  const txA = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(3000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)), outputs: [plainOut(destLock, 1000n)] };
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
    C_txBytes: estTxSize(realLenC, n),
    C_opHeadroom: (realLenC + 41) * 800 - (wrapOpC + SLH_BASE_OP),
    C_hashHeadroom: Math.floor((realLenC + 41) / 2) - (wrapHashC + SLH_BASE_HASH),
    followerOp: mF?.opCost ?? 0,
    followerHash: mF?.hashIters ?? 0,
  });
}

// Table 2 — O(N) Zero-OP_CHECKSIG sighash_builder Fan-In (Profile B Escape, L=10,000B exact)
const probeTx = { version: 2, locktime: 0, inputs: [makeInput(4000, 0, SEQ_AGG), makeInput(4001, 0, SEQ_FINAL)], outputs: [plainOut(destLock, 1000n)] };
const probeF = {
  A_esc: exactFillerForL10k(v.signAEscapeSighash({ tx: probeTx, sourceOutputs: [plainOut(v.lockA), plainOut(v.lockA)], inputIndex: 0, F: 0 }).unlockingBytecode.length, modSummary.slhdsa_cds.len, v.pqCdsBody.length),
  B_esc: exactFillerForL10k(v.signBEscapeSighash({ tx: probeTx, sourceOutputs: [plainOut(v.lockB), plainOut(v.lockB)], inputIndex: 0, F: 0 }).unlockingBytecode.length, modSummary.slhdsa_cds.len, v.pqCdsBody.length),
  C_sh: exactFillerForL10k(v.signCPurePqSighash({ tx: probeTx, sourceOutputs: [plainOut(v.lockC), plainOut(v.lockC)], inputIndex: 0, F: 0 }).unlockingBytecode.length, modSummary.slhdsa_cds.len, v.pqCdsBody.length),
};
console.log('Exact L=10,000B spend-time fillers (sighash_builder):', probeF);

const L10K_OP_LIMIT = (10000 + 41) * 800;
const L10K_HASH_LIMIT = Math.floor((10000 + 41) / 2);

const shRows = [];
for (const n of [1, 10, 50, 100, 150, 200, 225, 245, 246, 247]) {
  const tx = { version: 2, locktime: 0, inputs: Array.from({ length: n }, (_, i) => makeInput(5000 + i, 0, i === 0 && n > 1 ? SEQ_AGG : SEQ_FINAL)), outputs: [plainOut(destLock, 1000n)] };
  const src = tx.inputs.map(() => plainOut(v.lockB, 1000n));
  const res = v.signBEscapeSighash({ tx, sourceOutputs: src, inputIndex: 0, F: probeF.B_esc });
  const realLen = res.unlockingBytecode.length + (pushBytes(new Uint8Array(modSummary.slhdsa_cds.len)).length - pushBytes(v.pqCdsBody).length);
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

console.log('\nTable 1 — O(1) cs_cds_sighash & Profile A Classical Fan-In (F=850, 62B shell, 64B / 105B-wire followers):');
console.table(csRows);
console.log('\nTable 2 — O(N) Zero-OP_CHECKSIG sighash_builder Fan-In (Profile B Escape, L=10,000B exact):');
console.table(shRows);
