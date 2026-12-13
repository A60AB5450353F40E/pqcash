// Verifies exact v5.0 shell bytes, router size, pattern fingerprints, and pinned ms_witness_pin digest for v5.0 MMR multisig.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v5-mmr-multisig.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './pq-vault-v5-mmr-multisig.template.json',
  import.meta.url,
);

// Exact fixed bytes of the 62B v5.0 outer shell around the 32B leader_router_hash (pins all constants)
const SHELL_PREFIX_HEX = '748c6376a820';
const SHELL_SUFFIX_HEX =
  '880089008a67c06576c76bcb01188e60975a9c666c6c8768';
// Normalized push-stripped pattern fingerprints (for node-RPC / indexer pattern recognition only)
const V5_SHELL_PATTERN_FINGERPRINT =
  '7afae434987b68c21a7f034ab3febe22fdcd0df6bc69249a24483da802035ad6';
const ROUTER_MS_PATTERN_FINGERPRINT =
  'a81519dc922c694296689aa88c5724ed4fc0ca0dda8406bae206f4f620002763';

const PINNED = {
  ms_witness_pin: {
    len: 35,
    sha256:
      '0x4dd4a108340052ae70ba9776c074d76ebc0d697def645cd5cdf42e98792039ff',
  },
};

const raw = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));
const compiler = libauth.walletTemplateToCompilerBCH({
  ...raw,
  scripts: {
    ...raw.scripts,
    _redeem_ms: { script: raw.scripts.prevout_ms.script },
  },
});

const compile = (scriptId) => {
  const res = compiler.generateBytecode({ scriptId, data: {} });
  if (!res.success) throw new Error(`${scriptId}: ${JSON.stringify(res.errors)}`);
  return res.bytecode;
};

const hex = libauth.binToHex;
const sha256Hex = (b) => '0x' + hex(libauth.sha256.hash(b));

const redeem = compile('_redeem_ms');
const router = compile('router_ms');
const shellFp = fingerprintBytecode(redeem);
const routerFp = fingerprintBytecode(router);
const actualSuffixHex = hex(redeem.slice(38));

const modules = Object.fromEntries(
  Object.entries(PINNED).map(([id, exp]) => {
    const bytes = compile(id);
    const sha256 = sha256Hex(bytes);
    return [
      id,
      {
        len: bytes.length,
        sha256,
        ok: bytes.length === exp.len && exp.sha256 !== null && sha256 === exp.sha256,
      },
    ];
  }),
);

const structure = {
  p2shType: ['p2sh32', 'p2sh20'].includes(raw.scripts.prevout_ms.lockingType),
  exactV5Shell:
    SHELL_SUFFIX_HEX !== null &&
    redeem.length === 62 &&
    hex(redeem.slice(0, 6)) === SHELL_PREFIX_HEX &&
    actualSuffixHex === SHELL_SUFFIX_HEX,
  shellPatternFingerprintOk:
    V5_SHELL_PATTERN_FINGERPRINT !== null &&
    shellFp.fingerprint === V5_SHELL_PATTERN_FINGERPRINT,
  routerLen167: router.length === 167,
  routerPatternFingerprintOk:
    ROUTER_MS_PATTERN_FINGERPRINT !== null &&
    routerFp.fingerprint === ROUTER_MS_PATTERN_FINGERPRINT,
};

const ok =
  Object.values(structure).every(Boolean) &&
  Object.values(modules).every((m) => m.ok);

console.log({
  ok,
  shellLen: redeem.length,
  shellSuffixHex: actualSuffixHex,
  shellPatternFingerprint: '0x' + shellFp.fingerprint,
  routerLen: router.length,
  routerMsPatternFingerprint: '0x' + routerFp.fingerprint,
  structure,
  modules,
});
if (!ok) process.exitCode = 1;
