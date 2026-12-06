// check-metrics.mjs — Internal helper for verifying this repo's templates.
// Prerequisites: npm i @bitauth/libauth@next
// Usage:
//   node check-metrics.mjs ./hybrid-schnorr-slhdsa-128s.template.json
//   node check-metrics.mjs ./hybrid-schnorr-slhdsa-128s-debug.mainnet-d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341.json
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

// Canonical [0] (12B P2SH32 self-pinning) || [1] (6B 1,024-byte zero filler check)
const CANONICAL_PREAMBLE_HEX = '02aa20c1aa01877e7ec0c788000200048088';
const CANONICAL_BODY_SHA256 =
  '0x9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a';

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

const redeem = compile('_redeem');
const scenario = raw.scenarios?.debug_tx_input_0;
const hasScenario = Boolean(scenario?.transaction || scenario?.sourceOutputs);
const pkPushOp = redeem[18];
const body = redeem.slice(!hasScenario && pkPushOp === 0x00 ? 19 : 51);
const verifierBodySha256 = '0x' + libauth.binToHex(libauth.sha256.hash(body));

const validPkPush = hasScenario
  ? pkPushOp === 0x20
  : pkPushOp === 0x00 || pkPushOp === 0x20;
const canonical =
  raw.scripts.prevout_0.lockingType === 'p2sh32' &&
  libauth.binToHex(redeem.slice(0, 18)) === CANONICAL_PREAMBLE_HEX &&
  validPkPush &&
  body.length === 639 &&
  verifierBodySha256 === CANONICAL_BODY_SHA256;

const base = {
  canonical,
  prevoutLen: redeem.length,
  verifierBodyLen: body.length,
  ...(raw.scripts?.fn_merkle ? { fnMerkleLen: compile('fn_merkle').length } : {}),
  ...(raw.scripts?.fn_wots_pk
    ? { fnWotsPkLen: compile('fn_wots_pk').length }
    : {}),
  verifierBodySha256,
};

if (!hasScenario) {
  console.log({
    ...base,
    note:
      pkPushOp === 0x00
        ? 'Blank template (658B stub; 690B with 32B pk_hash)'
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
