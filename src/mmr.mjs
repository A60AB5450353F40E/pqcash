import assert from 'node:assert/strict';
import * as libauth from '@bitauth/libauth';
import {
  concat,
  hex,
  p2sh20,
  p2sh32,
  pushBytes,
  pushNum,
  sha256,
  u32le,
} from './encoding.mjs';
import { loadMmrTemplate } from './templates.mjs';

export { loadMmrTemplate };

export const mmrLeaf = (bc) => sha256(concat(Uint8Array.of(0x00), bc));
export const mmrMerge = (l, r) => sha256(concat(Uint8Array.of(0x01), l, r));

export const buildMmr = (lockingScripts, { allowDuplicates = false } = {}) => {
  const n = lockingScripts.length;
  assert.ok(n >= 1 && n < 0x80000000, `Invalid MMR leaf count: ${n}`);
  if (!allowDuplicates) {
    const unique = new Set(lockingScripts.map(hex));
    assert.equal(
      unique.size,
      n,
      'Duplicate co-signer scriptPubKeys require { allowDuplicates: true }',
    );
  }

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
    const mt = mountains.find(
      (m) => leafIdx >= m.offset && leafIdx < m.offset + m.size,
    );
    assert.ok(mt, `leafIdx ${leafIdx} out of range [0, ${n})`);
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

export const createMultisigVault = (
  m,
  signerLocks,
  { allowDuplicates = false, lockingType = 'p2sh32', rawTemplate } = {},
) => {
  const raw = rawTemplate ?? loadMmrTemplate();
  assert.ok(m >= 1 && m <= signerLocks.length, `Invalid M=${m}`);
  const mmr = buildMmr(signerLocks, { allowDuplicates });
  const compiler = libauth.walletTemplateToCompilerBCH({
    ...raw,
    scripts: {
      ...raw.scripts,
      prevout_ms: { ...raw.scripts.prevout_ms, lockingType },
      param_threshold_m: { script: `<${m}>` },
      param_mmr_blob: { script: `<0x${hex(mmr.mmrBlob)}>` },
      _redeem_ms: { script: raw.scripts.prevout_ms.script },
    },
  });

  const compile = (scriptId) => {
    const res = compiler.generateBytecode({ scriptId, data: {} });
    if (!res.success) {
      throw new Error(`${scriptId}: ${JSON.stringify(res.errors)}`);
    }
    return res.bytecode;
  };

  const redeem = compile('_redeem_ms');
  const router = compile('router_ms');
  const msWitnessPin = compile('ms_witness_pin');
  const lock = lockingType === 'p2sh20' ? p2sh20(redeem) : p2sh32(redeem);
  assert.ok(
    signerLocks.every((s) => hex(s) !== hex(lock)),
    'Self-inclusion of prevout_ms in its own MMR is forbidden',
  );

  const unlockLeader = (triplets) => {
    const chunks = [];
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

  const unlockFollower = (leaderIdx) =>
    concat(pushNum(leaderIdx), pushBytes(redeem));

  return {
    m,
    mmr,
    redeem,
    router,
    msWitnessPin,
    lock,
    unlockLeader,
    unlockFollower,
  };
};
