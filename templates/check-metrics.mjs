// check-metrics.mjs
// Prerequisites: npm i @bitauth/libauth@next
// Usage:
//   node check-metrics.mjs ./hybrid-schnorr-slhdsa-128s.template.json
//   node check-metrics.mjs ./hybrid-schnorr-slhdsa-128s-debug.mainnet-d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341.json
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

// Canonical [0] (12B P2SH32 self-pinning) || [1] (6B 1,024-byte zero filler check)
const CANONICAL_PREAMBLE_HEX = '02aa20c1aa01877e7ec0c788000200048088';
const CANONICAL_VERIFIER_BODY_LEN = 639;
const CANONICAL_VERIFIER_BODY_SHA256 =
  '0x9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a';

const vmFactory = libauth.createVirtualMachineBch2026;

if (!vmFactory) {
  console.error(
    'Installed @bitauth/libauth does not include BCH_2026_05. Available VMs:',
    Object.keys(libauth).filter((k) => k.includes('VirtualMachine')),
  );
  console.error('Install the 2026 build with: npm i @bitauth/libauth@next');
  process.exit(1);
}

const file = process.argv[2];
if (!file) {
  console.error('Usage: node check-metrics.mjs <template.json>');
  process.exit(1);
}

const raw = JSON.parse(readFileSync(file, 'utf8'));
if (!raw.scripts?.prevout_0?.script) {
  throw new Error('Template is missing scripts.prevout_0.script');
}

const augmented = {
  ...raw,
  scripts: {
    ...raw.scripts,
    _redeem_raw: { script: raw.scripts.prevout_0.script },
  },
};

const compiler = libauth.walletTemplateToCompilerBCH(augmented);

const redeemRes = compiler.generateBytecode({
  scriptId: '_redeem_raw',
  data: {},
});
if (!redeemRes.success) {
  throw new Error(
    `Failed to compile prevout_0: ${JSON.stringify(redeemRes.errors)}`,
  );
}

const scenario = raw.scenarios?.debug_tx_input_0;
const hasScenario = Boolean(scenario?.transaction || scenario?.sourceOutputs);

const preambleHex = libauth.binToHex(redeemRes.bytecode.slice(0, 18));
const hasSeparateBody = Boolean(raw.scripts?.verifier_body);
const pkPushOp = redeemRes.bytecode[18];
const isBlankPlaceholder = !hasScenario && hasSeparateBody && pkPushOp === 0x00;
const bodyOffset = isBlankPlaceholder ? 19 : 51;
const redeemBodyBytes = redeemRes.bytecode.slice(bodyOffset);

let verifierBodyBytes;
if (hasSeparateBody) {
  const bodyRes = compiler.generateBytecode({
    scriptId: 'verifier_body',
    data: {},
  });
  if (!bodyRes.success) {
    throw new Error(
      `Failed to compile verifier_body: ${JSON.stringify(bodyRes.errors)}`,
    );
  }
  verifierBodyBytes = bodyRes.bytecode;
} else {
  verifierBodyBytes = redeemBodyBytes;
}

const verifierBodyLen = verifierBodyBytes.length;
const verifierBodySha256 =
  '0x' + libauth.binToHex(libauth.sha256.hash(verifierBodyBytes));
const verifierBodyCanonical =
  verifierBodyLen === CANONICAL_VERIFIER_BODY_LEN &&
  verifierBodySha256 === CANONICAL_VERIFIER_BODY_SHA256;
const redeemBodyMatches =
  redeemBodyBytes.length === verifierBodyLen &&
  '0x' + libauth.binToHex(libauth.sha256.hash(redeemBodyBytes)) ===
    verifierBodySha256;
const prevoutCanonical =
  raw.scripts.prevout_0.lockingType === 'p2sh32' &&
  preambleHex === CANONICAL_PREAMBLE_HEX &&
  (isBlankPlaceholder || pkPushOp === 0x20) &&
  redeemBodyMatches;

const compiledLen = (scriptId) => {
  if (!raw.scripts?.[scriptId]) return undefined;
  const res = compiler.generateBytecode({ scriptId, data: {} });
  if (!res.success) {
    throw new Error(
      `Failed to compile ${scriptId}: ${JSON.stringify(res.errors)}`,
    );
  }
  return res.bytecode.length;
};
const helperLengths = {
  ...(raw.scripts?.fn_merkle ? { fnMerkleLen: compiledLen('fn_merkle') } : {}),
  ...(raw.scripts?.fn_wots_pk
    ? { fnWotsPkLen: compiledLen('fn_wots_pk') }
    : {}),
};

if (!hasScenario) {
  console.log({
    prevoutCanonical,
    prevoutLen: redeemRes.bytecode.length,
    verifierBodyLen,
    ...helperLengths,
    verifierBodySha256,
    verifierBodyCanonical,
    note: 'Stub scenario (blank template); skipped VM execution',
  });
  if (!prevoutCanonical || !verifierBodyCanonical) process.exitCode = 1;
} else {
  const generated = compiler.generateScenario({
    unlockingScriptId: 'input_0',
    scenarioId: 'debug_tx_input_0',
    debug: true,
  });
  if (typeof generated === 'string') throw new Error(generated);

  // createVirtualMachineBch2026() defaults to standard relay rules (BCH_2026_05)
  const vm = await vmFactory();
  const program = generated.scenario.program;
  const verified = vm.verify(program);
  const final =
    typeof vm.evaluate === 'function'
      ? vm.evaluate(program)
      : vm.debug(program).at(-1);
  const L =
    program.transaction.inputs[program.inputIndex].unlockingBytecode.length;

  console.log({
    verified,
    prevoutCanonical,
    prevoutLen: redeemRes.bytecode.length,
    verifierBodyLen,
    ...helperLengths,
    verifierBodySha256,
    verifierBodyCanonical,
    unlockingBytecodeLen: L,
    operationCost: final?.metrics?.operationCost ?? final?.operationCost,
    operationCostLimit: (L + 41) * 800,
    hashDigestIterations:
      final?.metrics?.hashDigestIterations ?? final?.hashDigestIterations,
    hashDigestIterationsLimit: Math.floor((L + 41) / 2),
    sigChecks: final?.signedMessages?.length,
    sigChecksLimit: Math.floor((L + 41) / 43),
  });

  if (verified !== true || !prevoutCanonical || !verifierBodyCanonical) {
    process.exitCode = 1;
  }
}
