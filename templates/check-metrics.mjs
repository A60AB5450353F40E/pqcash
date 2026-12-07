// check-metrics.mjs — Internal helper for verifying this repo's v2 templates.
// Prerequisites: npm i @bitauth/libauth@next
// Usage:
//   node check-metrics.mjs ./hybrid-schnorr-slhdsa-128s.template.json
//   node check-metrics.mjs ./hybrid-schnorr-slhdsa-128s.mainnet-db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9.json
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

// Canonical [0] (12B P2SH32 self-pinning) || [1] (6B 1,024-byte zero filler check)
const CANONICAL_PREAMBLE_HEX = '02aa20c1aa01877e7ec0c788000200048088';
const CANONICAL_PREFIX_LEN = 61;
const CANONICAL_SLHDSA_LEN = 615;
const CANONICAL_BODY_LEN = CANONICAL_PREFIX_LEN + CANONICAL_SLHDSA_LEN; // 676
const CANONICAL_SLHDSA_SHA256 =
  '0xbc31404b310b63c943049575a2aad7d1f9ef6244f2c6043f11f6be3a486db9a7';
const CANONICAL_BODY_SHA256 =
  '0xf6cf22943958412df93e81d9b1b30fa3589830dd71cbbad912c6f257894ac8e0';

const file = process.argv[2];
if (!file) {
  console.error('Usage: node check-metrics.mjs <template.json>');
  process.exit(1);
}

const raw = JSON.parse(readFileSync(file, 'utf8'));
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

const sha256Hex = (bytes) => '0x' + libauth.binToHex(libauth.sha256.hash(bytes));

const redeem = compile('_redeem');
const scenario = raw.scenarios?.debug_tx_input_0;
const hasScenario = Boolean(scenario?.transaction || scenario?.sourceOutputs);

// Segment [2]: <compound_pk> (0x00 stub or 0x42 + 66B) followed by <1> (0x51)
const pkPushOp = redeem[18];
const initOpIdx = !hasScenario && pkPushOp === 0x00 ? 19 : 85;
const initOp = redeem[initOpIdx];
const body = redeem.slice(initOpIdx + 1);
const verifierBodySha256 = sha256Hex(body);
const slhdsaSlice = body.slice(CANONICAL_PREFIX_LEN);
const slhdsaBodySha256 = sha256Hex(slhdsaSlice);

const hybridPrefix = raw.scripts?.hybrid_prefix
  ? compile('hybrid_prefix')
  : null;
const slhdsaBody = raw.scripts?.slhdsa_cds_body
  ? compile('slhdsa_cds_body')
  : null;

const validPkPush = hasScenario
  ? pkPushOp === 0x42
  : pkPushOp === 0x00 || pkPushOp === 0x42;
const canonical =
  raw.scripts.prevout_0.lockingType === 'p2sh32' &&
  libauth.binToHex(redeem.slice(0, 18)) === CANONICAL_PREAMBLE_HEX &&
  validPkPush &&
  initOp === 0x51 &&
  body.length === CANONICAL_BODY_LEN &&
  verifierBodySha256 === CANONICAL_BODY_SHA256 &&
  slhdsaSlice.length === CANONICAL_SLHDSA_LEN &&
  slhdsaBodySha256 === CANONICAL_SLHDSA_SHA256 &&
  (hybridPrefix === null ||
    libauth.binToHex(hybridPrefix) ===
      libauth.binToHex(body.slice(0, CANONICAL_PREFIX_LEN))) &&
  (slhdsaBody === null ||
    (slhdsaBody.length === CANONICAL_SLHDSA_LEN &&
      sha256Hex(slhdsaBody) === CANONICAL_SLHDSA_SHA256));

const base = {
  canonical,
  prevoutLen: redeem.length,
  verifierBodyLen: body.length,
  ...(hybridPrefix ? { hybridPrefixLen: hybridPrefix.length } : {}),
  ...(slhdsaBody ? { slhdsaBodyLen: slhdsaBody.length } : {}),
  ...(raw.scripts?.fn_merkle ? { fnMerkleLen: compile('fn_merkle').length } : {}),
  ...(raw.scripts?.fn_wots_pk
    ? { fnWotsPkLen: compile('fn_wots_pk').length }
    : {}),
  slhdsaBodySha256,
  verifierBodySha256,
};

if (!hasScenario) {
  console.log({
    ...base,
    note:
      pkPushOp === 0x00
        ? 'Blank template (696B stub; 762B with 66B compound_pk)'
        : 'Populated template (no scenario)',
  });
  if (!canonical) process.exitCode = 1;
} else {
  const generated = compiler.generateScenario({
    unlockingScriptId: 'input_0',
    scenarioId: 'debug_tx_input_0',
    debug: true,
  });
  if (typeof generated === 'string') throw new Error(generated);

  // createVirtualMachineBch2026() defaults to standard relay rules (BCH_2026_05)
  const vm = await libauth.createVirtualMachineBch2026();
  const { program } = generated.scenario;
  const verified = vm.verify(program);
  const final = vm.evaluate(program);
  const L =
    program.transaction.inputs[program.inputIndex].unlockingBytecode.length;

  console.log({
    verified,
    ...base,
    unlockingBytecodeLen: L,
    operationCost: final.metrics?.operationCost ?? final.operationCost,
    operationCostLimit: (L + 41) * 800,
    hashDigestIterations:
      final.metrics?.hashDigestIterations ?? final.hashDigestIterations,
    hashDigestIterationsLimit: Math.floor((L + 41) / 2),
    sigChecks: final.metrics?.sigChecks ?? final.signedMessages?.length,
    sigChecksLimit: Math.floor((L + 41) / 43),
  });

  if (verified !== true || !canonical) process.exitCode = 1;
}
