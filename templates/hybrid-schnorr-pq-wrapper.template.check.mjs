// Verifies lengths, structure, and pinned SHA-256 digests for the blank universal PQ wrapper.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/hybrid-schnorr-pq-wrapper.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './hybrid-schnorr-pq-wrapper.template.json',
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

const redeem = compile('_redeem');
const redeemFp = fingerprintBytecode(redeem);
const verifierBody = compile('verifier_body');
const pqTag = compile('param_pq_scheme_tag_1b');

const modules = Object.fromEntries(
  Object.entries(PINNED).map(([id, exp]) => {
    const bytes = compile(id);
    const sha256 = sha256Hex(bytes);
    return [id, { len: bytes.length, sha256, ok: bytes.length === exp.len && sha256 === exp.sha256 }];
  }),
);

const lockingType = raw.scripts.prevout_0.lockingType;
const expectedPreamble = PREAMBLE_HEX[lockingType];

const structure = {
  p2shType: Boolean(expectedPreamble),
  redeemLen305: redeem.length === 305,
  preamble:
    Boolean(expectedPreamble) &&
    hex(redeem.slice(0, 12)) === expectedPreamble,
  emptyPlugins:
    compile('plugin_main_pq_cds_body').length === 0 &&
    compile('plugin_esc_pq_cds_body').length === 0,
  emptyFillers:
    compile('main_filler_check').length === 0 &&
    compile('esc_filler_check').length === 0,
  verifierBody:
    hex(verifierBody) === hex(pqTag) + hex(compile('hybrid_prefix')),
};

const ok =
  Object.values(modules).every((m) => m.ok) &&
  Object.values(structure).every(Boolean);

console.log({
  ok,
  redeemLen: redeem.length,
  redeemSha256: sha256Hex(redeem),
  redeemFingerprint: '0x' + redeemFp.fingerprint,
  structure,
  modules,
});
if (!ok) process.exitCode = 1;
