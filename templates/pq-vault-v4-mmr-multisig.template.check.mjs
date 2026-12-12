// Verifies exact v4 shell bytes, router size, and bytecode pattern fingerprints for the v4.1 MMR multisig profile.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v4-mmr-multisig.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './pq-vault-v4-mmr-multisig.template.json',
  import.meta.url,
);

// Exact fixed bytes of the 57B v4 outer shell around the 32B leader_router_hash (pins all constants)
const SHELL_PREFIX_HEX = '748c6376a820';
const SHELL_SUFFIX_HEX = '885689568a6776c7c0c788ca517f75014f8768';
// Normalized push-stripped pattern fingerprints (for node-RPC / indexer pattern recognition only)
const V4_SHELL_PATTERN_FINGERPRINT =
  '226a2d234c3da3b2d0016c80d2c0e27ddbd0577da00e8735f412df7331f4f8bd';
const ROUTER_MS_PATTERN_FINGERPRINT =
  'a021590fe455dd7a27b7818b3348cc382d1089a5fe8fd6ac36f12823b33d1051';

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
const redeem = compile('_redeem_ms');
const router = compile('router_ms');
const shellFp = fingerprintBytecode(redeem);
const routerFp = fingerprintBytecode(router);

const structure = {
  p2shType: ['p2sh32', 'p2sh20'].includes(raw.scripts.prevout_ms.lockingType),
  exactV4Shell:
    redeem.length === 57 &&
    hex(redeem.slice(0, 6)) === SHELL_PREFIX_HEX &&
    hex(redeem.slice(38)) === SHELL_SUFFIX_HEX,
  shellPatternFingerprintOk:
    shellFp.fingerprint === V4_SHELL_PATTERN_FINGERPRINT,
  routerLen171: router.length === 171,
  routerPatternFingerprintOk:
    routerFp.fingerprint === ROUTER_MS_PATTERN_FINGERPRINT,
};

const ok = Object.values(structure).every(Boolean);

console.log({
  ok,
  shellLen: redeem.length,
  shellPatternFingerprint: '0x' + shellFp.fingerprint,
  routerLen: router.length,
  routerMsPatternFingerprint: '0x' + routerFp.fingerprint,
  structure,
});
if (!ok) process.exitCode = 1;
