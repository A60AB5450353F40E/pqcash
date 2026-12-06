// check-metrics.mjs
// Prerequisites: npm i @bitauth/libauth@next
// Usage:
// node check-metrics.mjs ./hybrid-schnorr-slhdsa-128s-debug.mainnet-d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341.json
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';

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
const augmented = raw.scripts?.verifier_body
  ? raw
  : {
      ...raw,
      scripts: {
        ...raw.scripts,
        _redeem_raw: { script: raw.scripts.prevout_0.script },
      },
    };

const compiler = libauth.walletTemplateToCompilerBCH(augmented);

const bodyRes = raw.scripts?.verifier_body
  ? compiler.generateBytecode({ scriptId: 'verifier_body', data: {} })
  : compiler.generateBytecode({ scriptId: '_redeem_raw', data: {} });
if (!bodyRes.success) throw new Error('Failed to compile verifier_body');

// For inlined debug templates, strip [0] (12B) + [1] (6B) + [2] (33B) = 51B
const verifierBodyBytes = raw.scripts?.verifier_body
  ? bodyRes.bytecode
  : bodyRes.bytecode.slice(51);

const generated = compiler.generateScenario({
  unlockingScriptId: 'input_0',
  scenarioId: 'debug_tx_input_0',
  debug: true,
});
if (typeof generated === 'string') throw new Error(generated);

const vm = await vmFactory();
const program = generated.scenario.program;
const verified = vm.verify(program);
const final = vm.debug(program).at(-1);
const L =
  program.transaction.inputs[program.inputIndex].unlockingBytecode.length;

console.log({
  verified,
  verifierBodyLen: verifierBodyBytes.length,
  verifierBodySha256:
    '0x' + libauth.binToHex(libauth.sha256.hash(verifierBodyBytes)),
  unlockingBytecodeLen: L,
  operationCost: final.metrics?.operationCost ?? final.operationCost,
  operationCostLimit: (L + 41) * 800,
  hashDigestIterations:
    final.metrics?.hashDigestIterations ?? final.hashDigestIterations,
  hashDigestIterationsLimit: Math.floor((L + 41) / 2),
  sigChecks: final.signedMessages?.length,
  sigChecksLimit: Math.floor((L + 41) / 43),
});
