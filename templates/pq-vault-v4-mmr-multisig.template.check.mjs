// Verifies exact v4.1 shell bytes, router size, pattern fingerprints, and pinned ms_witness_pin digest for v4.1 MMR multisig.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v4-mmr-multisig.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './pq-vault-v4-mmr-multisig.template.json',
  import.meta.url,
);

// Exact fixed bytes of the 57B v4.1 outer shell around the 32B leader_router_hash (pins all constants)
const SHELL_PREFIX_HEX = '748c6376a820';
const SHELL_SUFFIX_HEX = '885689568a6776c7c0c788ca517f75014f8768';
// Normalized push-stripped pattern fingerprints (for node-RPC / indexer pattern recognition only)
const V4_SHELL_PATTERN_FINGERPRINT =
  '226a2d234c3da3b2d0016c80d2c0e27ddbd0577da00e8735f412df7331f4f8bd';
const ROUTER_MS_PATTERN_FINGERPRINT =
  '2e47c3753f04dc6605022ddc1a4285437bd9b56a84e35459f121f382916883d2';

const PINNED = {
  ms_witness_pin: {
    len: 35,
    sha256:
      '0x537c2062fd5126fcc542a73f331509d05505f23ee56e6a8d65677bbdffa5c08b',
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

const modules = Object.fromEntries(
  Object.entries(PINNED).map(([id, exp]) => {
    const bytes = compile(id);
    const sha256 = sha256Hex(bytes);
    return [
      id,
      {
        len: bytes.length,
        sha256,
        ok: bytes.length === exp.len && sha256 === exp.sha256,
      },
    ];
  }),
);

const structure = {
  p2shType: ['p2sh32', 'p2sh20'].includes(raw.scripts.prevout_ms.lockingType),
  exactV4Shell:
    redeem.length === 57 &&
    hex(redeem.slice(0, 6)) === SHELL_PREFIX_HEX &&
    hex(redeem.slice(38)) === SHELL_SUFFIX_HEX,
  shellPatternFingerprintOk:
    shellFp.fingerprint === V4_SHELL_PATTERN_FINGERPRINT,
  routerLen169: router.length === 169,
  routerPatternFingerprintOk:
    routerFp.fingerprint === ROUTER_MS_PATTERN_FINGERPRINT,
};

const ok =
  Object.values(structure).every(Boolean) &&
  Object.values(modules).every((m) => m.ok);

console.log({
  ok,
  shellLen: redeem.length,
  shellPatternFingerprint: '0x' + shellFp.fingerprint,
  routerLen: router.length,
  routerMsPatternFingerprint: '0x' + routerFp.fingerprint,
  structure,
  modules,
});
if (!ok) process.exitCode = 1;
