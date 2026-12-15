// Verifies all frozen cross-language interoperability vectors under vectors/
// against both the reference serializers and live BCH_2026_05 CashVM execution.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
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
import { makeInput, plainOut, verifyTransaction } from './helpers.mjs';

const readVec = (name) =>
  JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url), 'utf8'));

const rawVault = loadVaultTemplate();
const sighashBuilder = libauth
  .walletTemplateToCompilerBCH(rawVault)
  .generateBytecode({ scriptId: 'sighash_builder', data: {} }).bytecode;
const sbTestRedeem = concat(
  Uint8Array.of(0x75),
  sighashBuilder,
  Uint8Array.of(0x87),
);
const trivialUnlock = pushBytes(Uint8Array.of(0x51));

const deserializeOut = (o) => ({
  valueSatoshis: BigInt(o.valueSatoshis),
  lockingBytecode: unhex(o.lockingBytecode),
  ...(o.token
    ? {
        token: {
          category: rev(unhex(o.token.categoryWire)),
          amount: BigInt(o.token.amount),
          ...(o.token.nft
            ? {
                nft: {
                  capability: o.token.nft.capability,
                  commitment: unhex(o.token.nft.commitment),
                },
              }
            : {}),
        },
      }
    : {}),
});

const deserializeTx = (t) => ({
  version: t.version ?? 2,
  locktime: t.locktime ?? 0,
  inputs: t.inputs.map((inp) => ({
    outpointTransactionHash: rev(unhex(inp.txHashWire)),
    outpointIndex: inp.vout,
    sequenceNumber: inp.sequenceNumber,
    unlockingBytecode: new Uint8Array(),
  })),
  outputs: t.outputs.map(deserializeOut),
});

test('vectors/sighash-pqv-v5.json: SHA256-S16, PQV-SH v5.0 CashVM parity & CashTokens policy', () => {
  const data = readVec('sighash-pqv-v5.json');
  assert.equal(data.domainHex, hex(PQV_SIGHASH_DOMAIN));

  for (const v of data.s16Vectors) {
    assert.equal(
      hex(s16Hash(v.ivNum, v.chunks.map(unhex))),
      v.digest,
      `s16Vector ${v.name} mismatch`,
    );
  }

  for (const v of data.txVectors) {
    const tx = deserializeTx(v.tx);
    const sourceOutputs = v.sourceOutputs.map(deserializeOut);
    const parts = computePqvSighashParts({
      tx,
      sourceOutputs,
      inputIndex: v.inputIndex,
    });
    assert.equal(hex(parts.inHash), v.expected.inHash, `${v.name} inHash`);
    assert.equal(hex(parts.prevoutHash), v.expected.prevoutHash, `${v.name} prevoutHash`);
    assert.equal(hex(parts.outHash), v.expected.outHash, `${v.name} outHash`);
    assert.equal(hex(parts.preimage), v.expected.preimage, `${v.name} preimage`);
    assert.equal(hex(parts.digest), v.expected.digest, `${v.name} digest`);

    // Execute canonical 270B sighash_builder directly in CashVM against expected digest
    for (let i = 0; i < tx.inputs.length; i++) {
      tx.inputs[i].unlockingBytecode =
        i === v.inputIndex
          ? concat(
              pushBytes(unhex(v.expected.digest)),
              pushBytes(new Uint8Array(400)),
              pushBytes(sbTestRedeem),
            )
          : trivialUnlock;
    }
    verifyTransaction(tx, sourceOutputs, `PQV-SH vector ${v.name}`);
  }

  for (const c of data.policyCases) {
    const tx = deserializeTx(c.tx);
    const sourceOutputs = c.sourceOutputs.map(deserializeOut);
    const res = validateMode2CashTokensPolicy({ tx, sourceOutputs });
    assert.equal(res.ok, c.expectedOk, `policyCase ${c.name} mismatch`);
  }
});

test('vectors/mmr-multisig.json: MMR accumulators, proofs & CashVM spend parity', () => {
  const data = readVec('mmr-multisig.json');

  for (const v of data.vectors) {
    const signerLocks = v.signerLocks.map(unhex);
    const signerUnlocks = v.signerUnlocks.map(unhex);
    const ms = createMultisigVault(v.m, signerLocks, {
      allowDuplicates: v.allowDuplicates,
    });

    assert.equal(ms.mmr.n, v.mmr.n);
    assert.equal(hex(ms.mmr.mmrBlob), v.mmr.mmrBlob);
    assert.equal(hex(sha256(ms.mmr.mmrBlob)), v.mmr.mmrHash);
    assert.deepEqual(
      ms.mmr.mountains.map(({ offset, size, height, peak }) => ({
        offset,
        size,
        height,
        peak: hex(peak),
      })),
      v.mmr.mountains,
    );
    for (let i = 0; i < ms.mmr.n; i++) {
      assert.equal(hex(ms.mmr.prove(i)), v.mmr.proofs[i]);
    }
    assert.equal(hex(ms.router), v.vault.routerMs);
    assert.equal(hex(sha256(ms.router)), v.vault.routerMsHash);
    assert.equal(hex(ms.redeem), v.vault.prevoutMs);
    assert.equal(hex(ms.lock), v.vault.p2sh32Lock);
    assert.equal(hex(p2sh20(ms.redeem)), v.vault.p2sh20Lock);
    assert.equal(
      hex(ms.unlockLeader(v.spendExample.triplets)),
      v.spendExample.leaderUnlock,
    );
    assert.equal(
      hex(ms.unlockFollower(0)),
      v.spendExample.followerUnlockIdx0,
    );

    // Execute frozen leaderUnlock + followerUnlock directly in CashVM
    const sibMap = new Map();
    for (const { leafIdx, sibIdx } of v.spendExample.triplets) {
      sibMap.set(sibIdx, leafIdx);
    }
    const maxSib = Math.max(...sibMap.keys());
    const inputs = [
      makeInput(900, 0, SEQ_AGG, unhex(v.spendExample.leaderUnlock)),
      makeInput(901, 0, SEQ_FINAL, unhex(v.spendExample.followerUnlockIdx0)),
    ];
    const src = [plainOut(ms.lock), plainOut(ms.lock)];
    for (let idx = 2; idx <= maxSib; idx++) {
      const leafIdx = sibMap.get(idx);
      inputs.push(makeInput(900 + idx, 0, SEQ_FINAL, signerUnlocks[leafIdx]));
      src.push(plainOut(signerLocks[leafIdx]));
    }
    const tx = {
      version: 2,
      locktime: 0,
      inputs,
      outputs: [plainOut(signerLocks[0], 1000n)],
    };
    verifyTransaction(tx, src, `MMR vector ${v.name}`);
  }
});

test('vectors/vault-profiles.json: Profiles A/B/C compilation & 69B outpoint binding', () => {
  const data = readVec('vault-profiles.json');
  assert.equal(
    hex(tagSlhdsaPk(slhKeygenFromSeed48(unhex(data.keys.mainPqSeed48)).publicKey)),
    data.keys.pqPk,
  );
  assert.equal(
    hex(tagSlhdsaPk(slhKeygenFromSeed48(unhex(data.keys.escPqSeed48)).publicKey)),
    data.keys.escPk,
  );
  assert.equal(
    hex(concat(unhex(data.keys.secpPk), unhex(data.keys.pqPk))),
    data.keys.compoundPk,
  );

  const comp = libauth.walletTemplateToCompilerBCH({
    ...rawVault,
    scripts: {
      ...rawVault.scripts,
      param_secp_pk: { script: `<0x${data.keys.secpPk}>` },
      param_compound_pk: { script: `<0x${data.keys.compoundPk}>` },
      param_pq_pk: { script: `<0x${data.keys.pqPk}>` },
      param_esc_pq_pk: { script: `<0x${data.keys.escPk}>` },
      _redeem_a: { script: rawVault.scripts.prevout_a.script },
      _redeem_b: { script: rawVault.scripts.prevout_b.script },
      _redeem_c: { script: rawVault.scripts.prevout_c.script },
    },
  });
  const c = (id) => comp.generateBytecode({ scriptId: id, data: {} }).bytecode;

  const slhdsaCdsHash = sha256(c('slhdsa_cds'));
  const hybridCdsHash = sha256(c('hybrid_cds'));
  const secpPkHash = sha256(unhex(data.keys.secpPk));
  const mainBranchHash = sha256(concat(hybridCdsHash, sha256(unhex(data.keys.compoundPk))));
  const escBranchHash = sha256(concat(slhdsaCdsHash, sha256(unhex(data.keys.escPk))));
  const bRoot = sha256(concat(mainBranchHash, escBranchHash));
  const cBranchHash = sha256(concat(slhdsaCdsHash, sha256(unhex(data.keys.pqPk))));

  assert.equal(hex(slhdsaCdsHash), data.commitments.slhdsaCdsSha256);
  assert.equal(hex(hybridCdsHash), data.commitments.hybridCdsSha256);
  assert.equal(hex(secpPkHash), data.commitments.secpPkHash);
  assert.equal(hex(mainBranchHash), data.commitments.mainBranchHash);
  assert.equal(hex(escBranchHash), data.commitments.escBranchHash);
  assert.equal(hex(bRoot), data.commitments.bRoot);
  assert.equal(hex(cBranchHash), data.commitments.cBranchHash);

  for (const [key, rId, pId] of [
    ['A', 'router_a', '_redeem_a'],
    ['B', 'router_b', '_redeem_b'],
    ['C', 'router_c', '_redeem_c'],
  ]) {
    const exp = data.profiles[key];
    const router = c(rId);
    const prevout = c(pId);
    assert.equal(hex(router), exp.router);
    assert.equal(hex(sha256(router)), exp.routerHash);
    assert.equal(hex(prevout), exp.prevout);
    assert.equal(hex(p2sh32(prevout)), exp.p2sh32Lock);
    assert.equal(hex(p2sh20(prevout)), exp.p2sh20Lock);
    assert.equal(hex(concat(pushNum(0), pushBytes(prevout))), exp.followerUnlockIdx0);
    assert.equal(hex(concat(pushNum(17), pushBytes(prevout))), exp.followerUnlockIdx17);
  }

  for (const ob of data.outpointBinding) {
    assert.equal(hex(sha256(unhex(ob.spendScript))), ob.spendScriptSha256);
    const msg = bindOutpoint(
      unhex(ob.spendScript),
      { inputs: [{ outpointTransactionHash: rev(unhex(ob.txHashWire)), outpointIndex: ob.vout }] },
      0,
    );
    assert.equal(hex(msg), ob.msg69);
  }
});
