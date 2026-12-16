// RESEARCH / TEST-FIXTURE REFERENCE IMPLEMENTATION ONLY.
// createVaultSuite() derives deterministic test keys from a 1-byte seed and
// defaults to a mock PQ verifier (useRealSlh = false) for fast test sweeps.
// Do NOT use createVaultSuite() or deriveEphKey() to generate funded wallets
// or secure real assets.
import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
import {
  buildFillerCheck,
  concat,
  hasAggNibble,
  hex,
  p2sh20,
  p2sh32,
  pushBytes,
  pushNum,
  sha256,
  u32le,
  unhex,
} from './encoding.mjs';
import { computeBchSighashMid } from './sighash-bch.mjs';
import {
  computeSighashBuilderDigest,
  validateMode2CashTokensPolicy,
} from './sighash-pqv.mjs';
import {
  MOCK_PQ_CDS_SCRIPT,
  SLHDSA_128S_SIG_LEN,
  bindOutpoint,
  mockPqSign,
  slhDeterministicKeygen,
  slhSign,
  tagSlhdsaPk,
} from './slhdsa.mjs';
import { loadVaultTemplate } from './templates.mjs';

export { loadVaultTemplate };

export const buildCsCdsSpendScript = ({
  mid,
  ht,
  secpPk,
  csCdsSighash,
  F = 850,
  extraBytecode = new Uint8Array(),
}) =>
  concat(
    buildFillerCheck(F),
    pushBytes(mid),
    pushBytes(Uint8Array.of(ht)),
    pushBytes(secpPk),
    pushBytes(csCdsSighash),
    unhex('5389538a'), // <3> OP_DEFINE <3> OP_INVOKE
    extraBytecode,
  );

export const buildSighashBuilderSpendScript = ({
  digest,
  sighashBuilder,
  F = 850,
  extraBytecode = new Uint8Array(),
}) =>
  concat(
    buildFillerCheck(F),
    sighashBuilder,
    pushBytes(digest),
    Uint8Array.of(0x88), // OP_EQUALVERIFY
    extraBytecode,
  );

export const assertAggregationPolicy = ({
  tx,
  sourceOutputs,
  inputIndex,
  ht = null,
}) => {
  const currSeq = tx.inputs[inputIndex].sequenceNumber;
  if (!hasAggNibble(currSeq)) return;

  if (ht !== null && ht !== 0x61) {
    throw new Error(
      `Aggregating leader requires SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS (0x61), got 0x${ht.toString(16)}`,
    );
  }

  const ownLockHex = hex(sourceOutputs[inputIndex].lockingBytecode);
  for (let i = 0; i < tx.inputs.length; i++) {
    if (i === inputIndex) continue;
    if (
      hex(sourceOutputs[i].lockingBytecode) === ownLockHex &&
      hasAggNibble(tx.inputs[i].sequenceNumber)
    ) {
      throw new Error(
        `Multiple nSequence-0xA leaders for same scriptPubKey at inputs ${inputIndex} and ${i}`,
      );
    }
  }
};

export const createVaultSuite = (
  seedByte,
  {
    useRealSlh = false,
    sigLen = SLHDSA_128S_SIG_LEN,
    lockingType = 'p2sh32',
    rawTemplate,
  } = {},
) => {
  const raw = rawTemplate ?? loadVaultTemplate();
  const secpPriv = sha256(Uint8Array.of(0x11, seedByte));
  const secpPub = libauth.secp256k1.derivePublicKeyCompressed(secpPriv);
  if (typeof secpPub === 'string') throw new Error(secpPub);

  const mainKey = useRealSlh ? slhDeterministicKeygen(seedByte * 3 + 1) : null;
  const escKey = useRealSlh ? slhDeterministicKeygen(seedByte * 3 + 2) : null;
  const pqPk = tagSlhdsaPk(
    useRealSlh ? mainKey.publicKey : sha256(Uint8Array.of(0x22, seedByte)),
  );
  const escPk = tagSlhdsaPk(
    useRealSlh ? escKey.publicKey : sha256(Uint8Array.of(0x33, seedByte)),
  );
  const compoundPk = concat(secpPub, pqPk);

  const signMainPq = (msg) =>
    useRealSlh
      ? slhSign(mainKey.secretKey, msg)
      : mockPqSign(pqPk, msg, sigLen);
  const signEscPq = (msg) =>
    useRealSlh
      ? slhSign(escKey.secretKey, msg)
      : mockPqSign(escPk, msg, sigLen);

  const compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      prevout_a: { ...raw.scripts.prevout_a, lockingType },
      prevout_b: { ...raw.scripts.prevout_b, lockingType },
      prevout_c: { ...raw.scripts.prevout_c, lockingType },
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

  const compile = (id) => {
    const r = compiler.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };

  const csCdsSighash = compile('cs_cds_sighash');
  const sighashBuilder = compile('sighash_builder');
  const hybridCds = compile('hybrid_cds');
  const pqCdsBody = compile('plugin_main_pq_cds_body');
  const escCdsBody = compile('plugin_esc_pq_cds_body');
  const mainBranchHash = sha256(concat(sha256(hybridCds), sha256(compoundPk)));
  const escBranchHash = sha256(concat(sha256(escCdsBody), sha256(escPk)));
  const routerA = compile('router_a');
  const routerB = compile('router_b');
  const routerC = compile('router_c');
  const redeemA = compile('_redeem_a');
  const redeemB = compile('_redeem_b');
  const redeemC = compile('_redeem_c');
  const lockFn = lockingType === 'p2sh20' ? p2sh20 : p2sh32;
  const lockA = lockFn(redeemA);
  const lockB = lockFn(redeemB);
  const lockC = lockFn(redeemC);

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

  const deriveEphKey = (tag, inputIndex) => {
    const priv = sha256(concat(Uint8Array.of(tag, seedByte), u32le(inputIndex)));
    const pub = libauth.secp256k1.derivePublicKeyCompressed(priv);
    if (typeof pub === 'string') throw new Error(pub);
    return { priv, pub };
  };

  const checkMode2 = ({ tx, sourceOutputs, inputIndex, enforcePolicy }) => {
    if (!enforcePolicy) return;
    assertAggregationPolicy({ tx, sourceOutputs, inputIndex });
    const policy = validateMode2CashTokensPolicy({ tx, sourceOutputs });
    assert.equal(policy.ok, true, policy.reason);
  };

  const unlockFollower = (redeem, leaderIdx) =>
    concat(pushNum(leaderIdx), pushBytes(redeem));

  const signAClassical = ({
    tx,
    sourceOutputs,
    inputIndex,
    ht = 0x61,
    useDer = false,
    enforcePolicy = true,
  }) => {
    if (enforcePolicy) {
      assertAggregationPolicy({ tx, sourceOutputs, inputIndex, ht });
    }
    const mid = computeBchSighashMid({
      tx,
      sourceOutputs,
      inputIndex,
      scriptCode: routerA,
      ht,
    });
    const rawSig = useDer
      ? signDer(secpPriv, sha256(mid))
      : signSchnorr(secpPriv, sha256(mid));
    return concat(
      pushBytes(concat(rawSig, Uint8Array.of(ht))),
      pushBytes(secpPub),
      pushNum(1),
      pushBytes(routerA),
      pushBytes(redeemA),
    );
  };

  const signAEscapeCsCds = ({
    tx,
    sourceOutputs,
    inputIndex,
    ht = 0x61,
    F = 850,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    if (enforcePolicy) {
      assertAggregationPolicy({ tx, sourceOutputs, inputIndex, ht });
    }
    const eph = deriveEphKey(0xea, inputIndex);
    const mid = computeBchSighashMid({
      tx,
      sourceOutputs,
      inputIndex,
      scriptCode: csCdsSighash,
      ht,
    });
    const secpTxSig = signSchnorr(eph.priv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({
      mid,
      ht,
      secpPk: eph.pub,
      csCdsSighash,
      F,
      extraBytecode: extraSpendBytecode,
    });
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

  const signAEscapeSighash = ({
    tx,
    sourceOutputs,
    inputIndex,
    F = 850,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    checkMode2({ tx, sourceOutputs, inputIndex, enforcePolicy });
    const digest = computeSighashBuilderDigest({
      tx,
      sourceOutputs,
      inputIndex,
    });
    const spendScript = buildSighashBuilderSpendScript({
      digest,
      sighashBuilder,
      F,
      extraBytecode: extraSpendBytecode,
    });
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

  const signBHybridCsCds = ({
    tx,
    sourceOutputs,
    inputIndex,
    ht = 0x61,
    F = 850,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    if (enforcePolicy) {
      assertAggregationPolicy({ tx, sourceOutputs, inputIndex, ht });
    }
    const eph = deriveEphKey(0xec, inputIndex);
    const mid = computeBchSighashMid({
      tx,
      sourceOutputs,
      inputIndex,
      scriptCode: csCdsSighash,
      ht,
    });
    const secpTxSig = signSchnorr(eph.priv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({
      mid,
      ht,
      secpPk: eph.pub,
      csCdsSighash,
      F,
      extraBytecode: extraSpendBytecode,
    });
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

  const signBHybridSighash = ({
    tx,
    sourceOutputs,
    inputIndex,
    F = 919,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    checkMode2({ tx, sourceOutputs, inputIndex, enforcePolicy });
    const digest = computeSighashBuilderDigest({
      tx,
      sourceOutputs,
      inputIndex,
    });
    const spendScript = buildSighashBuilderSpendScript({
      digest,
      sighashBuilder,
      F,
      extraBytecode: extraSpendBytecode,
    });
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

  const signBEscapeCsCds = ({
    tx,
    sourceOutputs,
    inputIndex,
    ht = 0x61,
    F = 850,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    if (enforcePolicy) {
      assertAggregationPolicy({ tx, sourceOutputs, inputIndex, ht });
    }
    const eph = deriveEphKey(0xeb, inputIndex);
    const mid = computeBchSighashMid({
      tx,
      sourceOutputs,
      inputIndex,
      scriptCode: csCdsSighash,
      ht,
    });
    const secpTxSig = signSchnorr(eph.priv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({
      mid,
      ht,
      secpPk: eph.pub,
      csCdsSighash,
      F,
      extraBytecode: extraSpendBytecode,
    });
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

  const signBEscapeSighash = ({
    tx,
    sourceOutputs,
    inputIndex,
    F = 850,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    checkMode2({ tx, sourceOutputs, inputIndex, enforcePolicy });
    const digest = computeSighashBuilderDigest({
      tx,
      sourceOutputs,
      inputIndex,
    });
    const spendScript = buildSighashBuilderSpendScript({
      digest,
      sighashBuilder,
      F,
      extraBytecode: extraSpendBytecode,
    });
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

  const signCPurePqCsCds = ({
    tx,
    sourceOutputs,
    inputIndex,
    ht = 0x61,
    F = 850,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    if (enforcePolicy) {
      assertAggregationPolicy({ tx, sourceOutputs, inputIndex, ht });
    }
    const eph = deriveEphKey(0xee, inputIndex);
    const mid = computeBchSighashMid({
      tx,
      sourceOutputs,
      inputIndex,
      scriptCode: csCdsSighash,
      ht,
    });
    const secpTxSig = signSchnorr(eph.priv, sha256(mid));
    const spendScript = buildCsCdsSpendScript({
      mid,
      ht,
      secpPk: eph.pub,
      csCdsSighash,
      F,
      extraBytecode: extraSpendBytecode,
    });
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

  const signCPurePqSighash = ({
    tx,
    sourceOutputs,
    inputIndex,
    F = 850,
    extraSpendBytecode = new Uint8Array(),
    enforcePolicy = true,
  }) => {
    checkMode2({ tx, sourceOutputs, inputIndex, enforcePolicy });
    const digest = computeSighashBuilderDigest({
      tx,
      sourceOutputs,
      inputIndex,
    });
    const spendScript = buildSighashBuilderSpendScript({
      digest,
      sighashBuilder,
      F,
      extraBytecode: extraSpendBytecode,
    });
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
