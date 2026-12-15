// Independent FIPS 205 SLH-DSA-SHA2-128s conformance test running official NIST
// ACVP-Server pure-mode (ctx = "") vectors directly through the compiled 575B
// slhdsa_cds CashVM verifier (zero dependency on @noble/post-quantum).
import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import {
  SEQ_FINAL,
  concat,
  p2sh32,
  pushBytes,
  unhex,
} from '../src/encoding.mjs';
import { loadVaultTemplate } from '../src/templates.mjs';
import {
  getMetrics,
  makeInput,
  plainOut,
  verifyInputProgram,
  vm,
} from './helpers.mjs';

const FIXTURE_URL = new URL(
  '../vectors/nist-acvp-fips205-slhdsa-128s.json',
  import.meta.url,
);

const slhdsaCds = (() => {
  const raw = loadVaultTemplate();
  const res = libauth
    .walletTemplateToCompilerBCH(raw)
    .generateBytecode({ scriptId: 'slhdsa_cds', data: {} });
  if (!res.success) {
    throw new Error(`slhdsa_cds compile error: ${JSON.stringify(res.errors)}`);
  }
  return res.bytecode;
})();

const runSlhdsaCdsInVm = ({ sig, msg, pk, seed }) => {
  const sigPush = pushBytes(sig);
  const pkPush = pushBytes(pk);

  // Keep unlockingBytecode at exact 10,000B standard ceiling for full VM budget.
  // Messages <= 1,000B run via full standard P2SH32 vm.verify(); multi-KB NIST
  // messages (up to 8,192B) run via isolated vm.stateSuccess(vm.evaluate(...))
  // to avoid the 201B P2S relay cap while still enforcing all BCH_2026_05 VM limits.
  const redeem = concat(Uint8Array.of(0x75), slhdsaCds); // OP_DROP || slhdsa_cds
  const redeemPush = pushBytes(redeem);
  const msgPush = pushBytes(msg);
  const useP2sh = msg.length <= 1000;

  let lockingBytecode;
  let unlockingBytecode;
  if (useP2sh) {
    const fillerLen =
      10000 -
      (sigPush.length + msgPush.length + pkPush.length + redeemPush.length + 3);
    const fillerPush = pushBytes(new Uint8Array(fillerLen));
    assert.equal(fillerPush.length, fillerLen + 3);
    lockingBytecode = p2sh32(redeem);
    unlockingBytecode = concat(sigPush, msgPush, pkPush, fillerPush, redeemPush);
  } else {
    // [sig, pk, filler] -> OP_DROP <msg> OP_SWAP slhdsa_cds -> [valid]
    const fillerLen = 10000 - (sigPush.length + pkPush.length + 3);
    const fillerPush = pushBytes(new Uint8Array(fillerLen));
    assert.equal(fillerPush.length, fillerLen + 3);
    lockingBytecode = concat(
      Uint8Array.of(0x75),
      msgPush,
      Uint8Array.of(0x7c),
      slhdsaCds,
    );
    unlockingBytecode = concat(sigPush, pkPush, fillerPush);
  }
  assert.equal(unlockingBytecode.length, 10000);

  const tx = {
    version: 2,
    locktime: 0,
    inputs: [makeInput(seed, 0, SEQ_FINAL, unlockingBytecode)],
    outputs: [plainOut(unhex('6a'), 0n)],
  };
  const sourceOutputs = [plainOut(lockingBytecode, 1000n)];
  const program = { inputIndex: 0, sourceOutputs, transaction: tx };
  const inputResult = verifyInputProgram(tx, sourceOutputs, 0);
  const txResult = useP2sh
    ? vm.verify({ sourceOutputs, transaction: tx })
    : inputResult;
  const metrics = getMetrics(program);
  return { inputResult, txResult, metrics };
};

const assertScriptRejection = (result, label) => {
  assert.equal(typeof result, 'string', `${label} must fail with error string`);
  assert.doesNotMatch(
    result,
    /non-standard|malformed|exceeds the maximum bytecode/i,
    `${label} failed due to harness/standardness rather than slhdsa_cds: ${result}`,
  );
};

test('Official NIST ACVP FIPS 205 SLH-DSA-SHA2-128s pure (ctx = "") sample vectors in CashVM', async (t) => {
  assert.ok(
    existsSync(FIXTURE_URL),
    'Missing vectors/nist-acvp-fips205-slhdsa-128s.json — run `npm run fetch:nist` first',
  );
  const fixture = JSON.parse(readFileSync(FIXTURE_URL, 'utf8'));
  assert.equal(fixture.revision, 'FIPS205');
  assert.equal(fixture.parameterSet, 'SLH-DSA-SHA2-128s');
  assert.equal(fixture.signatureInterface, 'external');
  assert.equal(fixture.preHash, 'pure');
  assert.equal(fixture.context, '');
  assert.ok(
    fixture.vectors.some((v) => v.expected === true),
    'Fixture must include at least one valid NIST vector',
  );

  for (let i = 0; i < fixture.vectors.length; i++) {
    const vec = fixture.vectors[i];
    const sig = unhex(vec.signature);
    const msg = unhex(vec.message);
    const nativePk = unhex(vec.pk);
    const pk = concat(Uint8Array.of(0x08), nativePk); // CHIP-2026-06 33B atomic key
    const detTag =
      vec.deterministic === undefined
        ? ''
        : `, det=${vec.deterministic}`;
    const label = `${vec.mode} tg=${vec.tgId} tc=${vec.tcId} (msg=${msg.length}B, expected=${vec.expected}${detTag})`;

    await t.test(label, () => {
      const { inputResult, txResult, metrics } = runSlhdsaCdsInVm({
        sig,
        msg,
        pk,
        seed: 900 + i,
      });
      if (vec.expected) {
        assert.equal(inputResult, true, `${label} input failed: ${inputResult}`);
        assert.equal(txResult, true, `${label} tx failed: ${txResult}`);
        assert.equal(metrics.error, undefined, `${label} error: ${metrics.error}`);

        // 1-bit flip in an official valid NIST signature must fail strict NULLFAIL
        const corrupted = Uint8Array.from(sig);
        corrupted[corrupted.length - 1] ^= 0x01;
        const bad = runSlhdsaCdsInVm({ sig: corrupted, msg, pk, seed: 950 + i });
        assertScriptRejection(bad.inputResult, `${label} 1-bit flip`);

        // Wrong CHIP-2026-06 scheme tag (0x09 != 0x08) must fail slhdsa_cds
        const wrongTag = runSlhdsaCdsInVm({
          sig,
          msg,
          pk: concat(Uint8Array.of(0x09), nativePk),
          seed: 970 + i,
        });
        assertScriptRejection(wrongTag.inputResult, `${label} wrong tag 0x09`);
      } else {
        assertScriptRejection(inputResult, label);
      }
    });
  }
});
