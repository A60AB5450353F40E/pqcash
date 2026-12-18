// PUBLIC DEMO / MAINNET TEST-MATRIX GENERATOR ONLY — hardcoded public seeds.
// NEVER use generated addresses for real custody.
//
// Dry-run entire chained matrix locally in BCH_2026_05 CashVM (no funding needed):
//   node scripts/matrix-demo-tx.mjs --suite shrincs --dry-run [--only id1,id2]
//
// Generate entry funding address + input JSON template:
//   node scripts/matrix-demo-tx.mjs --suite shrincs --generate-addresses [--template matrix-inputs.json]
//
// Build, sign, verify every TX in BCH_2026_05 CashVM, and write raw hex files + bundle.json + summary.md:
//   node scripts/matrix-demo-tx.mjs --suite shrincs --build matrix-inputs.json [--out-dir out-shrincs] [--fee-rate 1.15]
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import * as libauth from '@bitauth/libauth';
import {
  SEQ_AGG,
  SEQ_FINAL,
  compactSize,
  concat,
  hex,
  p2sh32,
  pushBytes,
  pushNum,
  rev,
  sha256,
  u32le,
  unhex,
} from '../src/encoding.mjs';
import { createMultisigVault } from '../src/mmr.mjs';
import {
  FXMSS_SHAPE_BALANCED,
  FXMSS_SHAPE_UNBALANCED,
  createShrincsVaultSuite,
} from '../src/shrincs.mjs';
import { encodeTxOut } from '../src/sighash-bch.mjs';
import { createVaultSuite } from '../src/vault.mjs';

const TOKEN_DUST = 1000n;
const SIGNER_DUST = 1000n;
const MIN_BCH_DUST = 546n;
const MIN_TOKEN_DUST = 800n;

// ============================================================================
// Self-contained CashAddr (regular + token-aware, P2PKH / P2SH20 / P2SH32)
// ============================================================================
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const CHARSET_MAP = new Map([...CHARSET].map((c, i) => [c, i]));

const cashAddrPolymod = (values) => {
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);
    if (c0 & 1n) c ^= 0x98f2bc8e61n;
    if (c0 & 2n) c ^= 0x79b76d99e2n;
    if (c0 & 4n) c ^= 0xf33e5fb3c4n;
    if (c0 & 8n) c ^= 0xae2eabe2a8n;
    if (c0 & 16n) c ^= 0x1e4f43e470n;
  }
  return c ^ 1n;
};

const convertBits = (data, fromBits, toBits, pad) => {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) {
      throw new Error(`Invalid bit group: ${value}`);
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid CashAddr padding');
  }
  return out;
};

const lockToCashAddr = (bc, { prefix = 'bitcoincash', tokenAware = false } = {}) => {
  let type;
  let sizeBits;
  let hash;
  if (
    bc.length === 25 &&
    bc[0] === 0x76 &&
    bc[1] === 0xa9 &&
    bc[2] === 0x14 &&
    bc[23] === 0x88 &&
    bc[24] === 0xac
  ) {
    type = tokenAware ? 2 : 0;
    sizeBits = 0;
    hash = bc.subarray(3, 23);
  } else if (
    bc.length === 23 &&
    bc[0] === 0xa9 &&
    bc[1] === 0x14 &&
    bc[22] === 0x87
  ) {
    type = tokenAware ? 3 : 1;
    sizeBits = 0;
    hash = bc.subarray(2, 22);
  } else if (
    bc.length === 35 &&
    bc[0] === 0xaa &&
    bc[1] === 0x20 &&
    bc[34] === 0x87
  ) {
    type = tokenAware ? 3 : 1;
    sizeBits = 3;
    hash = bc.subarray(2, 34);
  } else {
    throw new Error(`Unsupported lockingBytecode for CashAddr: ${hex(bc)}`);
  }
  const payload = concat(Uint8Array.of((type << 3) | sizeBits), hash);
  const data5 = convertBits(payload, 8, 5, true);
  const prefixData = [...prefix].map((ch) => ch.charCodeAt(0) & 0x1f);
  const chk = cashAddrPolymod([...prefixData, 0, ...data5, 0, 0, 0, 0, 0, 0, 0, 0]);
  const chk5 = Array.from({ length: 8 }, (_, i) =>
    Number((chk >> BigInt(5 * (7 - i))) & 31n),
  );
  return `${prefix}:${[...data5, ...chk5].map((v) => CHARSET[v]).join('')}`;
};

const cashAddrToLock = (address) => {
  const lower = address.trim().toLowerCase();
  const colon = lower.indexOf(':');
  const prefix = colon >= 0 ? lower.slice(0, colon) : 'bitcoincash';
  const body = colon >= 0 ? lower.slice(colon + 1) : lower;
  const values = [...body].map((ch) => {
    const v = CHARSET_MAP.get(ch);
    if (v === undefined) throw new Error(`Invalid CashAddr char '${ch}' in ${address}`);
    return v;
  });
  const prefixData = [...prefix].map((ch) => ch.charCodeAt(0) & 0x1f);
  if (cashAddrPolymod([...prefixData, 0, ...values]) !== 0n) {
    throw new Error(`Invalid CashAddr checksum: ${address}`);
  }
  const raw = Uint8Array.from(convertBits(values.slice(0, -8), 5, 8, false));
  const version = raw[0];
  const type = version >> 3;
  const sizeBits = version & 0x07;
  const hash = raw.subarray(1);
  if (sizeBits === 0 && hash.length === 20) {
    if (type === 0 || type === 2) return concat(unhex('76a914'), hash, unhex('88ac'));
    if (type === 1 || type === 3) return concat(unhex('a914'), hash, unhex('87'));
  }
  if (sizeBits === 3 && hash.length === 32 && (type === 1 || type === 3)) {
    return concat(unhex('aa20'), hash, unhex('87'));
  }
  throw new Error(`Unsupported CashAddr type=${type} sizeBits=${sizeBits}: ${address}`);
};

const serializeTx = (tx) =>
  concat(
    u32le(tx.version),
    compactSize(tx.inputs.length),
    ...tx.inputs.map((inp) =>
      concat(
        rev(inp.outpointTransactionHash),
        u32le(inp.outpointIndex),
        compactSize(inp.unlockingBytecode.length),
        inp.unlockingBytecode,
        u32le(inp.sequenceNumber),
      ),
    ),
    compactSize(tx.outputs.length),
    ...tx.outputs.map(encodeTxOut),
    u32le(tx.locktime),
  );

const parseToken = (tok) => {
  if (!tok) return undefined;
  return {
    category: unhex(tok.category),
    amount: BigInt(tok.amount),
    ...(tok.nft
      ? {
          nft: {
            capability: tok.nft.capability,
            commitment: unhex(tok.nft.commitment ?? ''),
          },
        }
      : {}),
  };
};

// ============================================================================
// Suite Definitions (rev7.1 SHRINCS & v7.0 SLH-DSA-128s)
// ============================================================================
const buildShrincsSteps = () => {
  const u = createShrincsVaultSuite(201, {
    sfShape: FXMSS_SHAPE_UNBALANCED,
    sfDepth: 31,
    lockingType: 'p2sh32',
  });
  const b = createShrincsVaultSuite(202, {
    sfShape: FXMSS_SHAPE_BALANCED,
    sfDepth: 5,
    lockingType: 'p2sh32',
  });
  const msSigners = [211, 212, 213].map((seed) =>
    createShrincsVaultSuite(seed, {
      sfShape: FXMSS_SHAPE_UNBALANCED,
      sfDepth: 15,
      lockingType: 'p2sh32',
    }),
  );
  const ms = createMultisigVault(
    2,
    msSigners.map((s) => s.lockBPlain),
    { lockingType: 'p2sh32' },
  );

  return [
    {
      id: '01-a-escape-m2',
      kind: 'single',
      profilePath: 'Profile A Escape (0xf2 stateless)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=500)',
      tokenOn: 'leader',
      estBytes: 7500,
      lock: u.lockA,
      redeem: u.redeemA,
      router: u.routerA,
      unlockFollower: (leaderIdx) => u.unlockFollower(u.redeemA, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        u.signAEscapeStateless({
          mode: 2,
          F: 500,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile A Escape 0xf2 | Mode 2 0-CS | 2-in agg BCH+Token',
    },
    {
      id: '02-b-hyb-uxmss-m1',
      kind: 'single',
      profilePath: 'Profile B Hybrid (secp AND 0xf1 UXMSS D=1)',
      bindingMode: 'Mode 1 cs_cds_sighash (F=0)',
      tokenOn: 'follower',
      estBytes: 1800,
      lock: u.lockBHybrid,
      redeem: u.redeemBHybrid,
      router: u.routerBHybrid,
      unlockFollower: (leaderIdx) => u.unlockFollower(u.redeemBHybrid, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        u.signBHybridStateful({
          mode: 1,
          F: 0,
          stateCtr: 0,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile B Hybrid 0xf1 UXMSS D=1 | Mode 1 F=0 | 2-in agg BCH+Token',
    },
    {
      id: '03-b-hyb-bxmss-m2',
      kind: 'single',
      profilePath: 'Profile B Hybrid (secp AND 0xf1 BXMSS D=5)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=0)',
      tokenOn: 'leader',
      estBytes: 2000,
      lock: b.lockBHybrid,
      redeem: b.redeemBHybrid,
      router: b.routerBHybrid,
      unlockFollower: (leaderIdx) => b.unlockFollower(b.redeemBHybrid, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        b.signBHybridStateful({
          mode: 2,
          F: 0,
          stateCtr: 17,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile B Hybrid 0xf1 BXMSS D=5 | Mode 2 F=0 | 2-in agg BCH+Token',
    },
    {
      id: '04-b-hyb-escape-m2',
      kind: 'single',
      profilePath: 'Profile B Hybrid Escape (0xf2 stateless)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=500)',
      tokenOn: 'leader',
      estBytes: 7600,
      lock: u.lockBHybrid,
      redeem: u.redeemBHybrid,
      router: u.routerBHybrid,
      unlockFollower: (leaderIdx) => u.unlockFollower(u.redeemBHybrid, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        u.signBHybridEscapeStateless({
          mode: 2,
          F: 500,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile B Hybrid Escape 0xf2 | Mode 2 0-CS | 2-in agg BCH+Token',
    },
    {
      id: '05-b-plain-uxmss-m2',
      kind: 'single',
      profilePath: 'Profile B Plain (0xf1 UXMSS D=8)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=0)',
      tokenOn: 'follower',
      estBytes: 1900,
      lock: u.lockBPlain,
      redeem: u.redeemBPlain,
      router: u.routerBPlain,
      unlockFollower: (leaderIdx) => u.unlockFollower(u.redeemBPlain, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        u.signBPlainStateful({
          mode: 2,
          F: 0,
          stateCtr: 7,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile B Plain 0xf1 UXMSS D=8 | Mode 2 0-CS F=0 | 2-in agg BCH+Token',
    },
    {
      id: '06-b-plain-escape-m1',
      kind: 'single',
      profilePath: 'Profile B Plain Escape (0xf2 stateless)',
      bindingMode: 'Mode 1 ephemeral cs_cds_sighash (F=450)',
      tokenOn: 'leader',
      estBytes: 7500,
      lock: u.lockBPlain,
      redeem: u.redeemBPlain,
      router: u.routerBPlain,
      unlockFollower: (leaderIdx) => u.unlockFollower(u.redeemBPlain, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        u.signBPlainEscapeStateless({
          mode: 1,
          F: 450,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile B Plain Escape 0xf2 | Mode 1 eph | 2-in agg BCH+Token',
    },
    {
      id: '07-c-stateless-m1',
      kind: 'single',
      profilePath: 'Profile C (0xf2 stateless)',
      bindingMode: 'Mode 1 ephemeral cs_cds_sighash (F=450)',
      tokenOn: 'leader',
      estBytes: 7400,
      lock: u.lockC,
      redeem: u.redeemC,
      router: u.routerC,
      unlockFollower: (leaderIdx) => u.unlockFollower(u.redeemC, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        u.signCStateless({
          mode: 1,
          F: 450,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile C 0xf2 | Mode 1 eph | 2-in agg BCH+Token',
    },
    {
      id: '08-c-stateless-m2',
      kind: 'single',
      profilePath: 'Profile C (0xf2 stateless)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=500)',
      tokenOn: 'follower',
      estBytes: 7600,
      lock: u.lockC,
      redeem: u.redeemC,
      router: u.routerC,
      unlockFollower: (leaderIdx) => u.unlockFollower(u.redeemC, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        u.signCStateless({
          mode: 2,
          F: 500,
          tx,
          sourceOutputs,
          inputIndex: 0,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | SHRINCS Profile C 0xf2 | Mode 2 0-CS | 2-in agg BCH+Token',
    },
    {
      id: '09-mmr-2of3-sf',
      kind: 'mmr',
      profilePath: 'MMR Multisig (2-of-3, 0xf1 co-signers)',
      bindingMode: 'router_ms + Profile B Plain 0xf1 Mode 1 (F=0) + 3B ms_witness_pin',
      tokenOn: 'leader',
      estBytes: 3800,
      ms,
      lock: ms.lock,
      redeem: ms.redeem,
      router: ms.router,
      coSigners: [
        { leafIdx: 0, suite: msSigners[0], lock: msSigners[0].lockBPlain },
        { leafIdx: 2, suite: msSigners[2], lock: msSigners[2].lockBPlain },
      ],
      signCoSigner: ({ suite, tx, sourceOutputs, inputIndex, pinBytecode }) =>
        suite.signBPlainStateful({
          mode: 1,
          F: 0,
          stateCtr: 0,
          tx,
          sourceOutputs,
          inputIndex,
          extraSpendBytecode: pinBytecode,
        }).unlockingBytecode,
      memo: 'pqcash rev7.1 | MMR 2-of-3 + 2x SHRINCS 0xf1 UXMSS + 3B ms_witness_pin | 2-in agg BCH+Token',
    },
  ];
};

const buildSlhdsaSteps = () => {
  const aCls = createVaultSuite(111, { useRealSlh: true, lockingType: 'p2sh32' });
  const aEsc = createVaultSuite(112, { useRealSlh: true, lockingType: 'p2sh32' });
  const vB = createVaultSuite(113, { useRealSlh: true, lockingType: 'p2sh32' });
  const vC = createVaultSuite(114, { useRealSlh: true, lockingType: 'p2sh32' });
  const msSigners = [101, 102, 103].map((seed) =>
    createVaultSuite(seed, { useRealSlh: true, lockingType: 'p2sh32' }),
  );
  const ms = createMultisigVault(
    2,
    msSigners.map((s) => s.lockC),
    { lockingType: 'p2sh32' },
  );

  return [
    {
      id: '01-a-classical',
      kind: 'single',
      profilePath: 'Profile A (Classical)',
      bindingMode: 'Native Schnorr 0x61 (router_a)',
      tokenOn: 'leader',
      estBytes: 700,
      lock: aCls.lockA,
      redeem: aCls.redeemA,
      router: aCls.routerA,
      unlockFollower: (leaderIdx) => aCls.unlockFollower(aCls.redeemA, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        aCls.signAClassical({ tx, sourceOutputs, inputIndex: 0, ht: 0x61 }),
      memo: 'pqcash rev7.0 | Profile A Classical 0x61 | 2-in agg BCH+Token',
    },
    {
      id: '02-a-escape-m2',
      kind: 'single',
      profilePath: 'Profile A (Escape)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=1042)',
      tokenOn: 'leader',
      estBytes: 10300,
      lock: aEsc.lockA,
      redeem: aEsc.redeemA,
      router: aEsc.routerA,
      unlockFollower: (leaderIdx) => aEsc.unlockFollower(aEsc.redeemA, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        aEsc.signAEscapeSighash({
          tx,
          sourceOutputs,
          inputIndex: 0,
          F: 1042,
        }).unlockingBytecode,
      memo: 'pqcash rev7.0 | Profile A Escape 0x08 | Mode 2 0-CS | 2-in agg BCH+Token',
    },
    {
      id: '03-b-hybrid-m1',
      kind: 'single',
      profilePath: 'Profile B (Hybrid)',
      bindingMode: 'Mode 1 cs_cds_sighash (F=850)',
      tokenOn: 'follower',
      estBytes: 10100,
      lock: vB.lockB,
      redeem: vB.redeemB,
      router: vB.routerB,
      unlockFollower: (leaderIdx) => vB.unlockFollower(vB.redeemB, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        vB.signBHybridCsCds({
          tx,
          sourceOutputs,
          inputIndex: 0,
          F: 850,
        }).unlockingBytecode,
      memo: 'pqcash rev7.0 | Profile B Hybrid 0x08 | Mode 1 | 2-in agg BCH+Token',
    },
    {
      id: '04-b-escape-m2',
      kind: 'single',
      profilePath: 'Profile B (Escape)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=1046)',
      tokenOn: 'leader',
      estBytes: 10300,
      lock: vB.lockB,
      redeem: vB.redeemB,
      router: vB.routerB,
      unlockFollower: (leaderIdx) => vB.unlockFollower(vB.redeemB, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        vB.signBEscapeSighash({
          tx,
          sourceOutputs,
          inputIndex: 0,
          F: 1046,
        }).unlockingBytecode,
      memo: 'pqcash rev7.0 | Profile B Escape 0x08 | Mode 2 0-CS | 2-in agg BCH+Token',
    },
    {
      id: '05-c-m1',
      kind: 'single',
      profilePath: 'Profile C (Pure-PQ)',
      bindingMode: 'Mode 1 ephemeral cs_cds_sighash (F=1000)',
      tokenOn: 'leader',
      estBytes: 10100,
      lock: vC.lockC,
      redeem: vC.redeemC,
      router: vC.routerC,
      unlockFollower: (leaderIdx) => vC.unlockFollower(vC.redeemC, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        vC.signCPurePqCsCds({
          tx,
          sourceOutputs,
          inputIndex: 0,
          F: 1000,
        }).unlockingBytecode,
      memo: 'pqcash rev7.0 | Profile C Pure-PQ 0x08 | Mode 1 eph | 2-in agg BCH+Token',
    },
    {
      id: '06-c-m2',
      kind: 'single',
      profilePath: 'Profile C (Pure-PQ)',
      bindingMode: 'Mode 2 sighash_builder (0-CS, F=1087)',
      tokenOn: 'follower',
      estBytes: 10300,
      lock: vC.lockC,
      redeem: vC.redeemC,
      router: vC.routerC,
      unlockFollower: (leaderIdx) => vC.unlockFollower(vC.redeemC, leaderIdx),
      signLeader: ({ tx, sourceOutputs }) =>
        vC.signCPurePqSighash({
          tx,
          sourceOutputs,
          inputIndex: 0,
          F: 1087,
        }).unlockingBytecode,
      memo: 'pqcash rev7.0 | Profile C Pure-PQ 0x08 | Mode 2 0-CS | 2-in agg BCH+Token',
    },
    {
      id: '07-mmr-2of3',
      kind: 'mmr',
      profilePath: 'MMR Multisig (2-of-3, Profile C)',
      bindingMode: 'router_ms + Profile C Mode 1 (F=960) + 3B ms_witness_pin',
      tokenOn: 'leader',
      estBytes: 20400,
      ms,
      lock: ms.lock,
      redeem: ms.redeem,
      router: ms.router,
      coSigners: [
        { leafIdx: 0, suite: msSigners[0], lock: msSigners[0].lockC },
        { leafIdx: 2, suite: msSigners[2], lock: msSigners[2].lockC },
      ],
      signCoSigner: ({ suite, tx, sourceOutputs, inputIndex, pinBytecode }) =>
        suite.signCPurePqCsCds({
          tx,
          sourceOutputs,
          inputIndex,
          F: 960,
          extraSpendBytecode: pinBytecode,
        }).unlockingBytecode,
      memo: 'pqcash rev7.0 | MMR Multisig 2-of-3 | router_ms + ms_witness_pin | Profile C Mode 1 | 2-in agg BCH+Token',
    },
  ];
};

const loadSteps = (suiteName, onlyArg) => {
  let steps;
  if (suiteName === 'shrincs') {
    steps = buildShrincsSteps();
  } else if (suiteName === 'slhdsa') {
    steps = buildSlhdsaSteps();
  } else if (suiteName === 'all') {
    steps = [
      ...buildSlhdsaSteps().map((s) => ({ ...s, id: `v70-${s.id}` })),
      ...buildShrincsSteps().map((s) => ({ ...s, id: `v71-${s.id}` })),
    ];
  } else {
    throw new Error(`Unknown --suite '${suiteName}' (expected shrincs, slhdsa, or all)`);
  }

  if (onlyArg) {
    const wanted = onlyArg.split(',').map((x) => x.trim()).filter(Boolean);
    steps = steps.filter((s) =>
      wanted.some((w) => s.id === w || s.id.startsWith(w) || s.id.includes(w)),
    );
    assert.ok(steps.length > 0, `No steps matched --only '${onlyArg}'`);
  }
  return steps;
};

// ============================================================================
// Chained TX Builder + BCH_2026_05 CashVM Verifier
// ============================================================================
const buildOutputs = ({ nextStep, destLock, availSats, carriedToken, opReturnLock }) => {
  if (!nextStep) {
    const minDest = carriedToken ? MIN_TOKEN_DUST : MIN_BCH_DUST;
    assert.ok(
      availSats >= minDest,
      `Insufficient BCH at final step: remaining=${availSats} sats (need >= ${minDest} sats)`,
    );
    return [
      {
        valueSatoshis: availSats,
        lockingBytecode: destLock,
        ...(carriedToken ? { token: carriedToken } : {}),
      },
      { valueSatoshis: 0n, lockingBytecode: opReturnLock },
    ];
  }

  if (nextStep.kind === 'single') {
    const bchSats = availSats - TOKEN_DUST;
    assert.ok(
      bchSats >= MIN_TOKEN_DUST,
      `Insufficient BCH before step ${nextStep.id}: bchOut=${bchSats} sats`,
    );
    const tokOut = {
      valueSatoshis: TOKEN_DUST,
      lockingBytecode: nextStep.lock,
      ...(carriedToken ? { token: carriedToken } : {}),
    };
    const bchOut = { valueSatoshis: bchSats, lockingBytecode: nextStep.lock };
    return [
      ...(nextStep.tokenOn === 'leader' ? [tokOut, bchOut] : [bchOut, tokOut]),
      { valueSatoshis: 0n, lockingBytecode: opReturnLock },
    ];
  }

  const signerTotal = SIGNER_DUST * BigInt(nextStep.coSigners.length);
  const bchSats = availSats - TOKEN_DUST - signerTotal;
  assert.ok(
    bchSats >= MIN_TOKEN_DUST,
    `Insufficient BCH before MMR step ${nextStep.id}: bchOut=${bchSats} sats`,
  );
  return [
    {
      valueSatoshis: TOKEN_DUST,
      lockingBytecode: nextStep.lock,
      ...(carriedToken ? { token: carriedToken } : {}),
    },
    { valueSatoshis: bchSats, lockingBytecode: nextStep.lock },
    ...nextStep.coSigners.map((cs) => ({
      valueSatoshis: SIGNER_DUST,
      lockingBytecode: cs.lock,
    })),
    { valueSatoshis: 0n, lockingBytecode: opReturnLock },
  ];
};

const signStepInputs = (step, tx, sourceOutputs) => {
  if (step.kind === 'single') {
    tx.inputs[0].unlockingBytecode = step.signLeader({ tx, sourceOutputs });
    tx.inputs[1].unlockingBytecode = step.unlockFollower(0);
    return;
  }
  const msLeaderUnlock = step.ms.unlockLeader(
    step.coSigners.map((cs, idx) => ({ leafIdx: cs.leafIdx, sibIdx: 2 + idx })),
  );
  const pinBytecode = concat(
    pushBytes(sha256(msLeaderUnlock)),
    pushNum(0),
    step.ms.msWitnessPin,
  );
  tx.inputs[0].unlockingBytecode = msLeaderUnlock;
  tx.inputs[1].unlockingBytecode = step.ms.unlockFollower(0);
  for (let idx = 0; idx < step.coSigners.length; idx++) {
    tx.inputs[2 + idx].unlockingBytecode = step.signCoSigner({
      suite: step.coSigners[idx].suite,
      tx,
      sourceOutputs,
      inputIndex: 2 + idx,
      pinBytecode,
    });
  }
};

const runChain = async ({ steps, initialInputs, initialSourceOutputs, carriedToken, destLock, feeRate }) => {
  const vm = await libauth.createVirtualMachineBch2026();
  const records = [];

  let curInputs = initialInputs;
  let curSourceOutputs = initialSourceOutputs;

  for (let s = 0; s < steps.length; s++) {
    const step = steps[s];
    const nextStep = s + 1 < steps.length ? steps[s + 1] : null;
    const memoBytes = new TextEncoder().encode(step.memo);
    assert.ok(memoBytes.length <= 220, `OP_RETURN memo > 220B on ${step.id}`);
    const opReturnLock = concat(Uint8Array.of(0x6a), pushBytes(memoBytes));

    const totalIn = curSourceOutputs.reduce((acc, o) => acc + o.valueSatoshis, 0n);

    // Pass 1: measure exact serialized TX byte length (u64le output values are fixed 8B)
    const draftTx = {
      version: 2,
      locktime: 0,
      inputs: curInputs.map((inp) => ({ ...inp, unlockingBytecode: new Uint8Array() })),
      outputs: buildOutputs({
        nextStep,
        destLock,
        availSats: 100000n,
        carriedToken,
        opReturnLock,
      }),
    };
    signStepInputs(step, draftTx, curSourceOutputs);
    const expectedBytes = serializeTx(draftTx).length;
    const feeSats = BigInt(Math.ceil(expectedBytes * feeRate));
    const availSats = totalIn - feeSats;

    // Pass 2: real signed TX with exact fee + local BCH_2026_05 CashVM verification & hedged retry
    const tx = {
      version: 2,
      locktime: 0,
      inputs: curInputs.map((inp) => ({ ...inp, unlockingBytecode: new Uint8Array() })),
      outputs: buildOutputs({
        nextStep,
        destLock,
        availSats,
        carriedToken,
        opReturnLock,
      }),
    };

    let verified = false;
    for (let attempt = 1; attempt <= 10; attempt++) {
      signStepInputs(step, tx, curSourceOutputs);
      const res = vm.verify({ sourceOutputs: curSourceOutputs, transaction: tx });
      if (res === true) {
        verified = true;
        break;
      }
      console.warn(`[${step.id}] Attempt ${attempt} VM check failed (${res}); retrying hedged sig...`);
    }
    assert.equal(verified, true, `[${step.id}] Failed to produce a BCH_2026_05-valid TX`);

    const rawTx = serializeTx(tx);
    assert.equal(rawTx.length, expectedBytes, `[${step.id}] Serialized TX size drift`);
    const txid = hex(rev(sha256(sha256(rawTx))));

    const inputMetrics = tx.inputs.map((inp, i) => {
      const fin = vm.evaluate({ inputIndex: i, sourceOutputs: curSourceOutputs, transaction: tx });
      const L = inp.unlockingBytecode.length;
      const opCost = fin.metrics?.operationCost ?? fin.operationCost;
      const opLimit = (L + 41) * 800;
      const hashIters = fin.metrics?.hashDigestIterations ?? fin.hashDigestIterations;
      const hashLimit = Math.floor((L + 41) / 2);
      return { inputIndex: i, L, opCost, opLimit, hashIters, hashLimit };
    });

    records.push({
      index: s + 1,
      id: step.id,
      profilePath: step.profilePath,
      bindingMode: step.bindingMode,
      tokenInput: carriedToken
        ? step.tokenOn === 'leader'
          ? 'Leader (#0)'
          : 'Follower (#1)'
        : 'None (BCH-only)',
      vaultAddress: lockToCashAddr(step.lock, { tokenAware: false }),
      vaultTokenAddress: lockToCashAddr(step.lock, { tokenAware: true }),
      lockingBytecode: hex(step.lock),
      routerSha256: hex(sha256(step.router)),
      txid,
      txBytes: rawTx.length,
      feeSats: feeSats.toString(),
      satPerByte: Number((Number(feeSats) / rawTx.length).toFixed(3)),
      explorerUrl: `https://bchexplorer.cash/tx/${txid}`,
      inputMetrics,
      rawHex: hex(rawTx),
    });

    // Wire next step's inputs directly to this TX's outputs
    if (nextStep) {
      const txidBytes = unhex(txid);
      const count = nextStep.kind === 'mmr' ? 2 + nextStep.coSigners.length : 2;
      curInputs = Array.from({ length: count }, (_, vout) => ({
        outpointTransactionHash: txidBytes,
        outpointIndex: vout,
        sequenceNumber: vout === 0 ? SEQ_AGG : SEQ_FINAL,
        unlockingBytecode: new Uint8Array(),
      }));
      curSourceOutputs = tx.outputs.slice(0, count);
    }
  }

  return records;
};

const renderSummaryMarkdown = (suiteName, records) => {
  const totalBytes = records.reduce((s, r) => s + r.txBytes, 0);
  const totalFees = records.reduce((s, r) => s + BigInt(r.feeSats), 0n);
  const lines = [
    `## Mainnet Verification Matrix (${suiteName})`,
    '',
    `Total transactions: ${records.length} | Total bytes: ${totalBytes} B | Total fees: ${totalFees} sats`,
    '',
    '| Step | Profile & Path | Layer 3 Binding Mode | Token Input | Size | Fee | Mainnet TX |',
    '| --- | --- | --- | --- | --- | --- | --- |',
  ];
  for (const r of records) {
    const shortTxid = `${r.txid.slice(0, 8)}...${r.txid.slice(-5)}`;
    lines.push(
      `| ${r.id} | ${r.profilePath} | ${r.bindingMode} | ${r.tokenInput} | ${r.txBytes}B | ${r.feeSats} sats | [${shortTxid}](${r.explorerUrl}) |`,
    );
  }
  return lines.join('\n') + '\n';
};

// ============================================================================
// CLI
// ============================================================================
const args = process.argv.slice(2);
const flagVal = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};

const suiteName = flagVal('--suite', 'shrincs');
const onlyArg = flagVal('--only', '');
const feeRate = Number(flagVal('--fee-rate', '1.15'));
assert.ok(feeRate >= 1.0, `feeRate must be >= 1.0 sat/B, got ${feeRate}`);

if (args.includes('--generate-addresses')) {
  const steps = loadSteps(suiteName, onlyArg);
  const first = steps[0];
  const estTotalBytes = steps.reduce((s, x) => s + x.estBytes, 0);
  const estTotalFee = Math.ceil(estTotalBytes * feeRate);
  const recBchSats = Math.ceil((estTotalFee + 6000) / 1000) * 1000;

  const entryAddr = lockToCashAddr(first.lock, { tokenAware: false });
  const entryTokenAddr = lockToCashAddr(first.lock, { tokenAware: true });
  assert.equal(hex(cashAddrToLock(entryAddr)), hex(first.lock));
  assert.equal(hex(cashAddrToLock(entryTokenAddr)), hex(first.lock));

  console.log(`=== PUBLIC DEMO MAINNET TEST MATRIX (--suite ${suiteName}, ${steps.length} chained TXs) ===`);
  console.log('WARNING: Public hardcoded seeds — DO NOT use for real funds.\n');
  console.table(
    steps.map((s, idx) => ({
      step: idx + 1,
      id: s.id,
      profilePath: s.profilePath,
      tokenOn: s.tokenOn,
      estBytes: s.estBytes,
    })),
  );

  console.log(`\nEntry Vault Address (Step 1: ${first.id}):`);
  console.log(`  BCH Addr   : ${entryAddr}`);
  console.log(`  Token Addr : ${entryTokenAddr}`);
  console.log(`  Lock Hex   : ${hex(first.lock)}`);
  if (first.kind === 'mmr') {
    for (const cs of first.coSigners) {
      console.log(
        `  Co-signer #${cs.leafIdx}: ${lockToCashAddr(cs.lock, { tokenAware: false })} (fund 1,000 sats)`,
      );
    }
  }
  console.log(
    `\nEstimated chain total: ~${estTotalBytes} B (~${estTotalFee} sats @ ${feeRate} sat/B).`,
  );
  console.log('Recommended single-entry funding:');
  console.log(`  - Entry UTXO #0 (token): 1,000 sats + your CashToken (or omit token for BCH-only)`);
  console.log(`  - Entry UTXO #1 (BCH)  : ${recBchSats} sats (covers entire chain + dust + change back to destination)`);

  const tplPath = flagVal('--template', `matrix-${suiteName}-inputs.json`);
  const skeleton = {
    suite: suiteName,
    ...(onlyArg ? { only: onlyArg } : {}),
    destination: 'bitcoincash:REPLACE_WITH_YOUR_DESTINATION_ADDRESS',
    feeRate,
    fundingInputs: [
      {
        txid: 'REPLACE_ENTRY_UTXO_0_TXID_DISPLAY_HEX',
        vout: 0,
        valueSatoshis: '1000',
        token: {
          category: 'REPLACE_TOKEN_CATEGORY_DISPLAY_HEX',
          amount: '1',
        },
      },
      {
        txid: 'REPLACE_ENTRY_UTXO_1_TXID_DISPLAY_HEX',
        vout: 0,
        valueSatoshis: String(recBchSats),
      },
    ],
    ...(first.kind === 'mmr'
      ? {
          signerInputs: first.coSigners.map((cs) => ({
            leafIdx: cs.leafIdx,
            txid: `REPLACE_SIGNER_${cs.leafIdx}_TXID_DISPLAY_HEX`,
            vout: 0,
            valueSatoshis: '1000',
          })),
        }
      : {}),
  };

  if (!existsSync(tplPath)) {
    writeFileSync(tplPath, JSON.stringify(skeleton, null, 2) + '\n', 'utf8');
    console.log(`\nWrote input template to ${tplPath}`);
  } else {
    console.log(`\nSkipped writing ${tplPath} (already exists).`);
  }
} else if (args.includes('--dry-run') || args.includes('--build')) {
  const isDryRun = args.includes('--dry-run');
  const cfg = isDryRun
    ? null
    : JSON.parse(readFileSync(flagVal('--build', `matrix-${suiteName}-inputs.json`), 'utf8'));
  const activeSuite = cfg?.suite ?? suiteName;
  const activeOnly = onlyArg || cfg?.only || '';
  const activeFeeRate = Number(flagVal('--fee-rate', String(cfg?.feeRate ?? feeRate)));
  const steps = loadSteps(activeSuite, activeOnly);
  const first = steps[0];

  let destLock;
  let initialInputs;
  let initialSourceOutputs;
  let carriedToken;

  if (isDryRun) {
    destLock = p2sh32(Uint8Array.of(0x51));
    carriedToken = { category: sha256(Uint8Array.of(0xc1)), amount: 100n };
    const synthTxid = (n) => sha256(Uint8Array.of(0xdd, n));
    const tokOut = { valueSatoshis: TOKEN_DUST, lockingBytecode: first.lock, token: carriedToken };
    const bchOut = { valueSatoshis: 250000n, lockingBytecode: first.lock };
    const pair = first.tokenOn === 'leader' ? [tokOut, bchOut] : [bchOut, tokOut];
    initialSourceOutputs =
      first.kind === 'mmr'
        ? [
            ...pair,
            ...first.coSigners.map((cs) => ({
              valueSatoshis: SIGNER_DUST,
              lockingBytecode: cs.lock,
            })),
          ]
        : pair;
    initialInputs = initialSourceOutputs.map((_, i) => ({
      outpointTransactionHash: synthTxid(i + 1),
      outpointIndex: 0,
      sequenceNumber: i === 0 ? SEQ_AGG : SEQ_FINAL,
      unlockingBytecode: new Uint8Array(),
    }));
  } else {
    destLock = cashAddrToLock(cfg.destination);
    assert.equal(cfg.fundingInputs?.length, 2, 'Expected exactly 2 fundingInputs');
    const f0 = cfg.fundingInputs[0];
    const f1 = cfg.fundingInputs[1];
    const t0 = parseToken(f0.token);
    const t1 = parseToken(f1.token);
    assert.ok(!(t0 && t1), 'Put the CashToken on only one of the 2 fundingInputs');
    carriedToken = t0 ?? t1;

    // Automatically align token UTXO to leader (#0) or follower (#1) per Step 1
    let ordered = [
      { inp: f0, tok: t0 },
      { inp: f1, tok: t1 },
    ];
    if (carriedToken) {
      const wantTokAt0 = first.tokenOn === 'leader';
      if ((Boolean(ordered[0].tok) && !wantTokAt0) || (!ordered[0].tok && wantTokAt0)) {
        ordered = [ordered[1], ordered[0]];
      }
    }

    initialInputs = ordered.map(({ inp }, i) => ({
      outpointTransactionHash: unhex(inp.txid),
      outpointIndex: inp.vout,
      sequenceNumber: i === 0 ? SEQ_AGG : SEQ_FINAL,
      unlockingBytecode: new Uint8Array(),
    }));
    initialSourceOutputs = ordered.map(({ inp, tok }) => ({
      valueSatoshis: BigInt(inp.valueSatoshis),
      lockingBytecode: first.lock,
      ...(tok ? { token: tok } : {}),
    }));

    if (first.kind === 'mmr') {
      assert.equal(
        cfg.signerInputs?.length,
        first.coSigners.length,
        `Expected ${first.coSigners.length} signerInputs for MMR entry step`,
      );
      for (const cs of first.coSigners) {
        const si = cfg.signerInputs.find((x) => x.leafIdx === cs.leafIdx);
        assert.ok(si, `Missing signerInput for leafIdx=${cs.leafIdx}`);
        initialInputs.push({
          outpointTransactionHash: unhex(si.txid),
          outpointIndex: si.vout,
          sequenceNumber: SEQ_FINAL,
          unlockingBytecode: new Uint8Array(),
        });
        initialSourceOutputs.push({
          valueSatoshis: BigInt(si.valueSatoshis),
          lockingBytecode: cs.lock,
        });
      }
    }
  }

  const records = await runChain({
    steps,
    initialInputs,
    initialSourceOutputs,
    carriedToken,
    destLock,
    feeRate: activeFeeRate,
  });

  console.log(
    `\nVerified ALL ${records.length} chained TXs in BCH_2026_05 CashVM (${isDryRun ? 'DRY RUN' : 'MAINNET BUILD'}):`,
  );
  console.table(
    records.map((r) => {
      const m0 = r.inputMetrics[0];
      return {
        id: r.id,
        txid: `${r.txid.slice(0, 12)}...`,
        bytes: r.txBytes,
        feeSats: r.feeSats,
        in0_L: m0.L,
        in0_opPct: `${((m0.opCost / m0.opLimit) * 100).toFixed(1)}%`,
        in0_hashPct: `${((m0.hashIters / m0.hashLimit) * 100).toFixed(1)}%`,
      };
    }),
  );

  const summaryMd = renderSummaryMarkdown(activeSuite, records);
  if (!isDryRun) {
    const outDir = flagVal('--out-dir', `matrix-out-${activeSuite}`);
    mkdirSync(outDir, { recursive: true });
    for (const r of records) {
      writeFileSync(join(outDir, `${r.id}.hex`), r.rawHex + '\n', 'utf8');
    }
    writeFileSync(
      join(outDir, 'bundle.json'),
      JSON.stringify({ suite: activeSuite, feeRate: activeFeeRate, records }, null, 2) + '\n',
      'utf8',
    );
    writeFileSync(join(outDir, 'summary.md'), summaryMd, 'utf8');
    console.log(`\nWrote ${records.length} raw .hex files, bundle.json, and summary.md to ${outDir}/`);
    console.log('Broadcast .hex files strictly in numbered order (01 -> ... -> final).');
  } else {
    console.log('\n' + summaryMd);
  }
} else {
  console.log('Usage:');
  console.log('  node scripts/matrix-demo-tx.mjs --suite shrincs|slhdsa|all --dry-run [--only id1,id2]');
  console.log('  node scripts/matrix-demo-tx.mjs --suite shrincs|slhdsa|all --generate-addresses [--template file.json]');
  console.log('  node scripts/matrix-demo-tx.mjs --suite shrincs|slhdsa|all --build file.json [--out-dir dir] [--fee-rate 1.15]');
  process.exitCode = 1;
}
