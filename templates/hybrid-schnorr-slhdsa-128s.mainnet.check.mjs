// Verifies canonical v3 module digests and BCH_2026_05 mainnet execution/metrics
// for both the hybrid and migration-escape spend paths.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/hybrid-schnorr-slhdsa-128s.mainnet.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './hybrid-schnorr-slhdsa-128s.mainnet.json',
  import.meta.url,
);
const PREAMBLE_HEX = {
  p2sh32: '02aa20c1aa01877e7ec0c788', // [0] 12B P2SH32 self-pinning
  p2sh20: '02a914c1a901877e7ec0c788', // [0] 12B P2SH20 self-pinning (sole-owner vaults only)
};

const PINNED = {
  hybrid_prefix: {
    len: 56,
    sha256:
      '0x17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a',
  },
  escape_builder: {
    len: 118,
    sha256:
      '0x6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba',
  },
  slhdsa_init: {
    len: 294,
    sha256:
      '0x76894a2a1b554bc360ed5c1a100cd988e52538217196af13b5775f6fbe6f0ee7',
  },
  slhdsa_cds_core: {
    len: 319,
    sha256:
      '0xd4236ef48ad5dd6694202fe5dbbc0b330607b11dbc5e8915a7aef8bb46071663',
  },
  slhdsa_cds_body: {
    len: 613,
    sha256:
      '0x8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37',
  },
  verifier_body: {
    len: 670,
    sha256:
      '0x2f90d80d4f4a6c42c112c73e73c9521b40cd0aacb52d8dbf10f813c998bf1b24',
  },
};

const HELPER_LENS = {
  wots_step_suffix: 7,
  fn_merkle: 66,
  fn_wots_pk: 143,
};

const raw = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));
const compiler = libauth.walletTemplateToCompilerBCH({
  ...raw,
  scripts: {
    ...raw.scripts,
    _redeem: { script: raw.scripts.prevout_0.script },
  },
});

const compile = (scriptId) => {
  const res = compiler.generateBytecode({ scriptId, data: {} });
  if (!res.success) throw new Error(`${scriptId}: ${JSON.stringify(res.errors)}`);
  return res.bytecode;
};

const hex = libauth.binToHex;
const sha256Hex = (b) => '0x' + hex(libauth.sha256.hash(b));

const compiled = Object.fromEntries(
  [
    '_redeem',
    'param_pq_scheme_tag_1b',
    ...Object.keys(PINNED),
    ...Object.keys(HELPER_LENS),
  ].map((id) => [id, compile(id)]),
);

const modules = Object.fromEntries(
  Object.entries(PINNED).map(([id, exp]) => {
    const bytes = compiled[id];
    const sha256 = sha256Hex(bytes);
    return [
      id,
      { len: bytes.length, sha256, ok: bytes.length === exp.len && sha256 === exp.sha256 },
    ];
  }),
);

const helpers = Object.fromEntries(
  Object.entries(HELPER_LENS).map(([id, expLen]) => [
    id,
    { len: compiled[id].length, ok: compiled[id].length === expLen },
  ]),
);

const lockingType = raw.scripts.prevout_0.lockingType;
const expectedPreamble = PREAMBLE_HEX[lockingType];

const structure = {
  p2shType: Boolean(expectedPreamble),
  redeemLen317: compiled._redeem.length === 317,
  preamble:
    Boolean(expectedPreamble) &&
    hex(compiled._redeem.slice(0, 12)) === expectedPreamble,
  slhdsaSplit:
    hex(compiled.slhdsa_cds_body) ===
    hex(compiled.slhdsa_init) + hex(compiled.slhdsa_cds_core),
  verifierBody:
    hex(compiled.verifier_body) ===
    hex(compiled.param_pq_scheme_tag_1b) +
      hex(compiled.hybrid_prefix) +
      hex(compiled.slhdsa_cds_body),
};

// createVirtualMachineBch2026() defaults to standard relay rules (BCH_2026_05)
const vm = await libauth.createVirtualMachineBch2026();

const runScenario = (unlockingScriptId, scenarioId) => {
  const generated = compiler.generateScenario({
    unlockingScriptId,
    scenarioId,
    debug: true,
  });
  if (typeof generated === 'string') throw new Error(`${scenarioId}: ${generated}`);
  const { program } = generated.scenario;
  const verified = vm.verify(program);
  const final = vm.evaluate(program);
  const L =
    program.transaction.inputs[program.inputIndex].unlockingBytecode.length;
  return {
    verified,
    unlockingBytecodeLen: L,
    operationCost: final.metrics?.operationCost ?? final.operationCost,
    operationCostLimit: (L + 41) * 800,
    hashDigestIterations:
      final.metrics?.hashDigestIterations ?? final.hashDigestIterations,
    hashDigestIterationsLimit: Math.floor((L + 41) / 2),
    sigChecks: final.metrics?.sigChecks ?? final.signedMessages?.length,
    sigChecksLimit: Math.floor((L + 41) / 43),
  };
};

const scenarios = {
  hybrid: runScenario('input_0', 'debug_tx_input_0'),
  escape: runScenario('input_0_escape', 'debug_tx_input_0_escape'),
};

const ok =
  Object.values(modules).every((m) => m.ok) &&
  Object.values(helpers).every((h) => h.ok) &&
  Object.values(structure).every(Boolean) &&
  scenarios.hybrid.verified === true &&
  scenarios.escape.verified === true;

const redeemFp = fingerprintBytecode(compiled._redeem);

console.log({
  ok,
  redeemLen: compiled._redeem.length,
  p2sh32Hash256: sha256Hex(libauth.sha256.hash(compiled._redeem)),
  redeemFingerprint: '0x' + redeemFp.fingerprint,
  structure,
  helpers,
  modules,
  scenarios,
});
if (!ok) process.exitCode = 1;
