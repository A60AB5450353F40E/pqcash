// Deterministically generates cross-language static interoperability vectors
// under vectors/ for PQV-SH v5.0 (SHA256-S16 + CashTokens policy), MMR multisig,
// and Profiles A/B/C vault compilation + 69B outpoint binding.
// Usage: npm run generate:vectors
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import {
  SEQ_AGG,
  SEQ_FINAL,
  concat,
  hex,
  p2sh20,
  p2sh32,
  pushBytes,
  pushNum,
  rev,
  sha256,
  unhex,
} from '../src/encoding.mjs';
import { createMultisigVault } from '../src/mmr.mjs';
import {
  PQV_SIGHASH_DOMAIN,
  computePqvSighashParts,
  s16Hash,
  validateMode2CashTokensPolicy,
} from '../src/sighash-pqv.mjs';
import {
  bindOutpoint,
  slhKeygenFromSeed48,
  tagSlhdsaPk,
} from '../src/slhdsa.mjs';
import { loadVaultTemplate } from '../src/templates.mjs';

const OUT_DIR = new URL('../vectors/', import.meta.url);
mkdirSync(OUT_DIR, { recursive: true });

const writeJson = (filename, obj) => {
  const url = new URL(filename, OUT_DIR);
  writeFileSync(url, JSON.stringify(obj, null, 2) + '\n', 'utf8');
  console.log(`Wrote ${filename}`);
};

const rawVault = loadVaultTemplate();
const baseCompiler = libauth.walletTemplateToCompilerBCH(rawVault);
const compileBase = (scriptId) => {
  const r = baseCompiler.generateBytecode({ scriptId, data: {} });
  if (!r.success) throw new Error(`${scriptId}: ${JSON.stringify(r.errors)}`);
  return r.bytecode;
};

// Parameter-free P2SH32 verifier lock for testing sighash_builder in CashVM
// without circularity: unlock = [expected_digest, filler, redeem]
const sighashBuilder = compileBase('sighash_builder');
const sbTestRedeem = concat(
  Uint8Array.of(0x75), // OP_DROP (drops filler)
  sighashBuilder,
  Uint8Array.of(0x87), // OP_EQUAL
);
const sbTestLock = p2sh32(sbTestRedeem);
const trivialRedeem = Uint8Array.of(0x51); // OP_1
const trivialLock = p2sh32(trivialRedeem);
const destLock = p2sh32(Uint8Array.of(0x52)); // OP_2

const patternBytes = (len, seed) =>
  Uint8Array.from({ length: len }, (_, i) => (seed + i * 31) & 0xff);

// Serialize internal Libauth tx/sourceOutputs into explicit *Wire byte order
// matching spec/sighash-v5.md (raw wire / VM introspection order).
const serializeOut = (out) => ({
  valueSatoshis: out.valueSatoshis.toString(),
  lockingBytecode: hex(out.lockingBytecode),
  ...(out.token
    ? {
        token: {
          categoryWire: hex(rev(out.token.category)),
          amount: out.token.amount.toString(),
          ...(out.token.nft
            ? {
                nft: {
                  capability: out.token.nft.capability,
                  commitment: hex(out.token.nft.commitment ?? new Uint8Array()),
                },
              }
            : {}),
        },
      }
    : {}),
});

const computePqvParts = ({ tx, sourceOutputs, inputIndex }) => {
  const parts = computePqvSighashParts({ tx, sourceOutputs, inputIndex });
  assert.equal(parts.preimage.length, 163);
  return {
    inHash: hex(parts.inHash),
    prevoutHash: hex(parts.prevoutHash),
    outHash: hex(parts.outHash),
    preimage: hex(parts.preimage),
    digest: hex(parts.digest),
  };
};

const makeTxVec = (name, { tx, sourceOutputs, inputIndex }) => {
  const parts = computePqvParts({ tx, sourceOutputs, inputIndex });
  return {
    name,
    inputIndex,
    tx: {
      version: tx.version,
      locktime: tx.locktime,
      inputs: tx.inputs.map((inp) => ({
        txHashWire: hex(rev(inp.outpointTransactionHash)),
        vout: inp.outpointIndex,
        sequenceNumber: inp.sequenceNumber,
      })),
      outputs: tx.outputs.map(serializeOut),
    },
    sourceOutputs: sourceOutputs.map(serializeOut),
    expected: parts,
  };
};

const mkInp = (tag, vout = 0, sequenceNumber = SEQ_FINAL) => ({
  outpointTransactionHash: sha256(Uint8Array.of(0xa0, tag & 0xff, tag >> 8)),
  outpointIndex: vout,
  sequenceNumber,
  unlockingBytecode: new Uint8Array(),
});

// ============================================================================
// 1. vectors/sighash-pqv-v5.json
// ============================================================================
{
  const s16Vectors = [
    {
      name: 'iv1-empty',
      ivNum: 1,
      chunks: [],
    },
    {
      name: 'iv1-exact-1014B-no-flush',
      ivNum: 1,
      chunks: [hex(patternBytes(982, 0x11))],
    },
    {
      name: 'iv1-exact-1015B-1B-rem-flush',
      ivNum: 1,
      chunks: [hex(patternBytes(982, 0x22)), 'ff'],
    },
    {
      name: 'iv2-25x42B-multi-record-flush',
      ivNum: 2,
      chunks: Array.from({ length: 25 }, (_, i) => hex(patternBytes(42, i))),
    },
    {
      name: 'iv3-20x114B-double-flush',
      ivNum: 3,
      chunks: Array.from({ length: 20 }, (_, i) => hex(patternBytes(114, i))),
    },
  ].map((v) => ({
    ...v,
    digest: hex(s16Hash(v.ivNum, v.chunks.map(unhex))),
  }));

  const catFt = sha256(Uint8Array.of(0xc1));
  const catImm = sha256(Uint8Array.of(0xc2));
  const catMut = sha256(Uint8Array.of(0xc3));
  const catMint = sha256(Uint8Array.of(0xc4));
  const catEdge = sha256(Uint8Array.of(0xcf));
  const catBnd = sha256(Uint8Array.of(0xce));

  const txVectors = [
    makeTxVec('plain-bch-single', {
      tx: {
        version: 2,
        locktime: 0,
        inputs: [mkInp(1, 0, SEQ_FINAL)],
        outputs: [{ valueSatoshis: 99000n, lockingBytecode: destLock }],
      },
      sourceOutputs: [{ valueSatoshis: 100000n, lockingBytecode: sbTestLock }],
      inputIndex: 0,
    }),
    makeTxVec('plain-bch-aggregated-non0-leader', {
      tx: {
        version: 2,
        locktime: 0,
        inputs: [
          mkInp(2, 1, SEQ_FINAL),
          mkInp(3, 0, SEQ_AGG),
          mkInp(4, 2, SEQ_FINAL),
        ],
        outputs: [{ valueSatoshis: 298000n, lockingBytecode: destLock }],
      },
      sourceOutputs: [
        { valueSatoshis: 100000n, lockingBytecode: trivialLock },
        { valueSatoshis: 100000n, lockingBytecode: sbTestLock },
        { valueSatoshis: 100000n, lockingBytecode: trivialLock },
      ],
      inputIndex: 1,
    }),
    makeTxVec('mixed-cashtokens-all-capabilities', {
      tx: {
        version: 2,
        locktime: 0,
        inputs: [
          mkInp(10, 0, SEQ_AGG),
          mkInp(11, 0, SEQ_FINAL),
          mkInp(12, 0, SEQ_FINAL),
          mkInp(13, 0, SEQ_FINAL),
        ],
        outputs: [
          {
            valueSatoshis: 9000n,
            lockingBytecode: destLock,
            token: { amount: 500n, category: catFt },
          },
          {
            valueSatoshis: 10000n,
            lockingBytecode: destLock,
            token: {
              amount: 0n,
              category: catImm,
              nft: { capability: 'none', commitment: unhex('deadbeef') },
            },
          },
          {
            valueSatoshis: 10000n,
            lockingBytecode: destLock,
            token: {
              amount: 0n,
              category: catMut,
              nft: { capability: 'mutable', commitment: unhex('cafe') },
            },
          },
          {
            valueSatoshis: 10000n,
            lockingBytecode: destLock,
            token: {
              amount: 100000n,
              category: catMint,
              nft: { capability: 'minting', commitment: new Uint8Array() },
            },
          },
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 10000n,
          lockingBytecode: sbTestLock,
          token: { amount: 500n, category: catFt },
        },
        {
          valueSatoshis: 10000n,
          lockingBytecode: trivialLock,
          token: {
            amount: 0n,
            category: catImm,
            nft: { capability: 'none', commitment: unhex('deadbeef') },
          },
        },
        {
          valueSatoshis: 10000n,
          lockingBytecode: trivialLock,
          token: {
            amount: 0n,
            category: catMut,
            nft: { capability: 'mutable', commitment: unhex('cafe') },
          },
        },
        {
          valueSatoshis: 10000n,
          lockingBytecode: trivialLock,
          token: {
            amount: 100000n,
            category: catMint,
            nft: { capability: 'minting', commitment: new Uint8Array() },
          },
        },
      ],
      inputIndex: 0,
    }),
    makeTxVec('sign-bit-and-max-value-boundaries', {
      tx: {
        version: 2,
        locktime: 0xffffffff,
        inputs: [mkInp(26, 0x80000000, SEQ_FINAL)],
        outputs: [
          {
            valueSatoshis: 1_999_999_999_999_000n,
            lockingBytecode: destLock,
            token: { amount: (1n << 63n) - 1n, category: catEdge },
          },
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 2_000_000_000_000_000n,
          lockingBytecode: sbTestLock,
          token: { amount: (1n << 63n) - 1n, category: catEdge },
        },
      ],
      inputIndex: 0,
    }),
    makeTxVec('stream3-exact-1014B-no-2nd-flush', {
      tx: {
        version: 2,
        locktime: 0,
        inputs: [mkInp(30, 0, SEQ_FINAL)],
        outputs: [
          ...Array.from({ length: 34 }, () => ({
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
          })),
          ...Array.from({ length: 5 }, () => ({
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: { amount: 100n, category: catBnd },
          })),
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 1_000_000n,
          lockingBytecode: sbTestLock,
          token: { amount: 10_000n, category: catBnd },
        },
      ],
      inputIndex: 0,
    }),
    makeTxVec('stream3-exact-1015B-1B-rem-2nd-flush', {
      tx: {
        version: 2,
        locktime: 0,
        inputs: [mkInp(31, 0, SEQ_FINAL)],
        outputs: [
          ...Array.from({ length: 9 }, () => ({
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
          })),
          ...Array.from({ length: 14 }, () => ({
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: { amount: 100n, category: catBnd },
          })),
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 1_000_000n,
          lockingBytecode: sbTestLock,
          token: { amount: 10_000n, category: catBnd },
        },
      ],
      inputIndex: 0,
    }),
  ];

  const catPol = sha256(Uint8Array.of(0xd1));
  const policyCases = [
    {
      name: 'allow-split-ft-and-empty-immutable-nft',
      tx: {
        inputs: [mkInp(50)],
        outputs: [
          {
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: { amount: 10n, category: catPol },
          },
          {
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: {
              amount: 0n,
              category: catPol,
              nft: { capability: 'none', commitment: new Uint8Array() },
            },
          },
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 3000n,
          lockingBytecode: sbTestLock,
          token: {
            amount: 10n,
            category: catPol,
            nft: { capability: 'none', commitment: new Uint8Array() },
          },
        },
      ],
      expectedOk: true,
    },
    {
      name: 'refuse-unsplit-ft-plus-empty-immutable-output',
      tx: {
        inputs: [mkInp(51)],
        outputs: [
          {
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: {
              amount: 10n,
              category: catPol,
              nft: { capability: 'none', commitment: new Uint8Array() },
            },
          },
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 2000n,
          lockingBytecode: sbTestLock,
          token: { amount: 10n, category: catPol },
        },
      ],
      expectedOk: false,
    },
    {
      name: 'refuse-genesis-with-ft-only-output',
      tx: {
        inputs: [{ ...mkInp(52, 0), outpointTransactionHash: catPol }],
        outputs: [
          {
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: { amount: 10n, category: catPol },
          },
        ],
      },
      sourceOutputs: [{ valueSatoshis: 2000n, lockingBytecode: sbTestLock }],
      expectedOk: false,
    },
    {
      name: 'refuse-minting-nft-input-with-ft-only-output',
      tx: {
        inputs: [mkInp(53)],
        outputs: [
          {
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: { amount: 10n, category: catPol },
          },
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 2000n,
          lockingBytecode: sbTestLock,
          token: {
            amount: 10n,
            category: catPol,
            nft: { capability: 'minting', commitment: new Uint8Array() },
          },
        },
      ],
      expectedOk: false,
    },
    {
      name: 'refuse-burned-empty-immutable-with-ft-only-output',
      tx: {
        inputs: [mkInp(54), mkInp(55)],
        outputs: [
          {
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: { amount: 10n, category: catPol },
          },
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 1000n,
          lockingBytecode: sbTestLock,
          token: { amount: 10n, category: catPol },
        },
        {
          valueSatoshis: 1000n,
          lockingBytecode: trivialLock,
          token: {
            amount: 0n,
            category: catPol,
            nft: { capability: 'none', commitment: new Uint8Array() },
          },
        },
      ],
      expectedOk: false,
    },
    {
      name: 'refuse-burned-mutable-with-ft-only-output',
      tx: {
        inputs: [mkInp(56), mkInp(57)],
        outputs: [
          {
            valueSatoshis: 1000n,
            lockingBytecode: destLock,
            token: { amount: 10n, category: catPol },
          },
        ],
      },
      sourceOutputs: [
        {
          valueSatoshis: 1000n,
          lockingBytecode: sbTestLock,
          token: { amount: 10n, category: catPol },
        },
        {
          valueSatoshis: 1000n,
          lockingBytecode: trivialLock,
          token: {
            amount: 0n,
            category: catPol,
            nft: { capability: 'mutable', commitment: unhex('aa') },
          },
        },
      ],
      expectedOk: false,
    },
  ].map((c) => {
    const res = validateMode2CashTokensPolicy({
      tx: c.tx,
      sourceOutputs: c.sourceOutputs,
    });
    assert.equal(res.ok, c.expectedOk, `Policy vector ${c.name} mismatch`);
    return {
      name: c.name,
      tx: {
        inputs: c.tx.inputs.map((inp) => ({
          txHashWire: hex(rev(inp.outpointTransactionHash)),
          vout: inp.outpointIndex,
          sequenceNumber: inp.sequenceNumber,
        })),
        outputs: c.tx.outputs.map(serializeOut),
      },
      sourceOutputs: c.sourceOutputs.map(serializeOut),
      expectedOk: c.expectedOk,
    };
  });

  writeJson('sighash-pqv-v5.json', {
    schemaVersion: 1,
    specVersion: '7.0',
    digestVersion: 'PQV-SH-5.0',
    domainHex: hex(PQV_SIGHASH_DOMAIN),
    hashByteOrder: 'wire (VM introspection order; reverse of display txid)',
    s16Vectors,
    txVectors,
    policyCases,
  });
}

// ============================================================================
// 2. vectors/mmr-multisig.json
// ============================================================================
{
  const makeSigner = (seed) => {
    const redeem = concat(pushNum(seed), unhex('7551'));
    return { lock: p2sh32(redeem), unlock: pushBytes(redeem) };
  };

  const buildMmrVec = (name, m, signers, triplets, { allowDuplicates = false } = {}) => {
    const ms = createMultisigVault(
      m,
      signers.map((s) => s.lock),
      { allowDuplicates },
    );
    return {
      name,
      m,
      allowDuplicates,
      signerLocks: signers.map((s) => hex(s.lock)),
      signerUnlocks: signers.map((s) => hex(s.unlock)),
      mmr: {
        n: ms.mmr.n,
        mountains: ms.mmr.mountains.map(({ offset, size, height, peak }) => ({
          offset,
          size,
          height,
          peak: hex(peak),
        })),
        mmrBlob: hex(ms.mmr.mmrBlob),
        mmrHash: hex(sha256(ms.mmr.mmrBlob)),
        proofs: Array.from({ length: ms.mmr.n }, (_, i) => hex(ms.mmr.prove(i))),
      },
      vault: {
        routerMs: hex(ms.router),
        routerMsHash: hex(sha256(ms.router)),
        prevoutMs: hex(ms.redeem),
        p2sh32Lock: hex(ms.lock),
        p2sh20Lock: hex(p2sh20(ms.redeem)),
      },
      spendExample: {
        triplets,
        leaderUnlock: hex(ms.unlockLeader(triplets)),
        followerUnlockIdx0: hex(ms.unlockFollower(0)),
      },
    };
  };

  const s1 = [makeSigner(1)];
  const s3 = [10, 11, 12].map(makeSigner);
  const s8 = Array.from({ length: 8 }, (_, i) => makeSigner(20 + i));
  const s11 = Array.from({ length: 11 }, (_, i) => makeSigner(40 + i));
  const wA = makeSigner(80);
  const wB = makeSigner(81);
  const sW = [wA, wA, wB, makeSigner(82), makeSigner(83)];

  writeJson('mmr-multisig.json', {
    schemaVersion: 1,
    specVersion: '7.0',
    vmTarget: 'BCH_2026_05',
    vectors: [
      buildMmrVec('1-of-1', 1, s1, [{ leafIdx: 0, sibIdx: 2 }]),
      buildMmrVec('2-of-3', 2, s3, [
        { leafIdx: 0, sibIdx: 2 },
        { leafIdx: 2, sibIdx: 3 },
      ]),
      buildMmrVec('2-of-8-single-mountain', 2, s8, [
        { leafIdx: 0, sibIdx: 2 },
        { leafIdx: 7, sibIdx: 3 },
      ]),
      buildMmrVec('3-of-11-three-mountains', 3, s11, [
        { leafIdx: 3, sibIdx: 2 },
        { leafIdx: 9, sibIdx: 3 },
        { leafIdx: 10, sibIdx: 4 },
      ]),
      buildMmrVec(
        'weighted-3-of-5',
        3,
        sW,
        [
          { leafIdx: 0, sibIdx: 2 },
          { leafIdx: 1, sibIdx: 2 },
          { leafIdx: 2, sibIdx: 3 },
        ],
        { allowDuplicates: true },
      ),
    ],
  });
}

// ============================================================================
// 3. vectors/vault-profiles.json
// ============================================================================
{
  const secpPriv = sha256(new TextEncoder().encode('pq-vault-v7-vector-secp'));
  const secpPk = libauth.secp256k1.derivePublicKeyCompressed(secpPriv);
  assert.ok(secpPk instanceof Uint8Array);

  const mainSeed48 = concat(
    sha256(new TextEncoder().encode('pq-vault-v7-vector-main-1')),
    sha256(new TextEncoder().encode('pq-vault-v7-vector-main-2')).subarray(0, 16),
  );
  const escSeed48 = concat(
    sha256(new TextEncoder().encode('pq-vault-v7-vector-esc-1')),
    sha256(new TextEncoder().encode('pq-vault-v7-vector-esc-2')).subarray(0, 16),
  );
  const pqPk = tagSlhdsaPk(slhKeygenFromSeed48(mainSeed48).publicKey);
  const escPk = tagSlhdsaPk(slhKeygenFromSeed48(escSeed48).publicKey);
  const compoundPk = concat(secpPk, pqPk);

  const comp = libauth.walletTemplateToCompilerBCH({
    ...rawVault,
    scripts: {
      ...rawVault.scripts,
      param_secp_pk: { script: `<0x${hex(secpPk)}>` },
      param_compound_pk: { script: `<0x${hex(compoundPk)}>` },
      param_pq_pk: { script: `<0x${hex(pqPk)}>` },
      param_esc_pq_pk: { script: `<0x${hex(escPk)}>` },
      _redeem_a: { script: rawVault.scripts.prevout_a.script },
      _redeem_b: { script: rawVault.scripts.prevout_b.script },
      _redeem_c: { script: rawVault.scripts.prevout_c.script },
    },
  });
  const c = (id) => {
    const r = comp.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };

  const slhdsaCds = c('slhdsa_cds');
  const hybridCds = c('hybrid_cds');
  const secpPkHash = sha256(secpPk);
  const mainBranchHash = sha256(concat(sha256(hybridCds), sha256(compoundPk)));
  const escBranchHash = sha256(concat(sha256(slhdsaCds), sha256(escPk)));
  const bRoot = sha256(concat(mainBranchHash, escBranchHash));
  const cBranchHash = sha256(concat(sha256(slhdsaCds), sha256(pqPk)));

  const profileEntry = (router, prevout) => ({
    router: hex(router),
    routerHash: hex(sha256(router)),
    prevout: hex(prevout),
    p2sh32Lock: hex(p2sh32(prevout)),
    p2sh20Lock: hex(p2sh20(prevout)),
    followerUnlockIdx0: hex(concat(pushNum(0), pushBytes(prevout))),
    followerUnlockIdx17: hex(concat(pushNum(17), pushBytes(prevout))),
  });

  const spendScriptExample = unhex('5175');
  const outpointBinding = [0, 1, 0x80000000].map((vout, i) => {
    const txHashBe = sha256(Uint8Array.of(0xf0, i));
    const msg69 = bindOutpoint(
      spendScriptExample,
      { inputs: [{ outpointTransactionHash: txHashBe, outpointIndex: vout }] },
      0,
    );
    return {
      spendScript: hex(spendScriptExample),
      spendScriptSha256: hex(sha256(spendScriptExample)),
      txHashWire: hex(rev(txHashBe)),
      vout,
      msg69: hex(msg69),
    };
  });

  writeJson('vault-profiles.json', {
    schemaVersion: 1,
    specVersion: '7.0',
    vmTarget: 'BCH_2026_05',
    warning: 'Deterministic test keys only — NEVER use for funded wallets.',
    keys: {
      secpPk: hex(secpPk),
      mainPqSeed48: hex(mainSeed48),
      pqPk: hex(pqPk),
      escPqSeed48: hex(escSeed48),
      escPk: hex(escPk),
      compoundPk: hex(compoundPk),
    },
    commitments: {
      slhdsaCdsSha256: hex(sha256(slhdsaCds)),
      hybridCdsSha256: hex(sha256(hybridCds)),
      secpPkHash: hex(secpPkHash),
      mainBranchHash: hex(mainBranchHash),
      escBranchHash: hex(escBranchHash),
      bRoot: hex(bRoot),
      cBranchHash: hex(cBranchHash),
    },
    profiles: {
      A: profileEntry(c('router_a'), c('_redeem_a')),
      B: profileEntry(c('router_b'), c('_redeem_b')),
      C: profileEntry(c('router_c'), c('_redeem_c')),
    },
    outpointBinding,
  });
}
