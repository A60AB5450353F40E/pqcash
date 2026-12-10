// Verifies lengths, structure, and pinned SHA-256 digests for the blank aggregating PQ wrapper.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/hybrid-schnorr-pq-agg-wrapper.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './hybrid-schnorr-pq-agg-wrapper.template.json',
  import.meta.url,
);
const PREAMBLE_HEX = {
  p2sh32: '02aa20c1aa01877e7ec0c788', // [0] 12B P2SH32 self-pinning
  p2sh20: '02a914c1a901877e7ec0c788', // [0] 12B P2SH20 self-pinning (sole-owner vaults only)
};

const PINNED = {
  hybrid_cds_prefix: {
    len: 41,
    sha256:
      '0x5da887c5d173d7d373eac3d8d29cc1e968495ab299066b0723626c183350a643',
  },
  s16_init: {
    len: 81,
    sha256:
      '0xe667211bf8afbb9a6e11191de57e30a7834fd2731296aaa9bc304c1fc287e078',
  },
  tx_builder_core: {
    len: 269,
    sha256:
      '0x558f29c75afd3a5951fa84fd871a69f28fe19f259e3467c686e1f13e54a73aa1',
  },
  tx_builder: {
    len: 350,
    sha256:
      '0x9a88fe692c50b3444cf6000131658636b329308f3a68d132c173524aa7da5558',
  },
};

const HELPER_LENS = {
  s16_stream: 37,
  s16_finalize: 7,
  s16_var: 16,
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
    'verifier_body',
    'param_pq_scheme_tag_1b',
    ...Object.keys(PINNED),
    ...Object.keys(HELPER_LENS),
  ].map((id) => [id, compile(id)]),
);

const redeem = compiled._redeem;
const redeemFp = fingerprintBytecode(redeem);

const modules = Object.fromEntries(
  Object.entries(PINNED).map(([id, exp]) => {
    const bytes = compiled[id];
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

const helpers = Object.fromEntries(
  Object.entries(HELPER_LENS).map(([id, expLen]) => [
    id,
    {
      len: compiled[id].length,
      sha256: sha256Hex(compiled[id]),
      ok: compiled[id].length === expLen,
    },
  ]),
);

const lockingType = raw.scripts.prevout_0.lockingType;
const expectedPreamble = PREAMBLE_HEX[lockingType];

const structure = {
  p2shType: Boolean(expectedPreamble),
  redeemLen314: redeem.length === 314,
  preamble:
    Boolean(expectedPreamble) &&
    hex(redeem.slice(0, 12)) === expectedPreamble,
  emptyPlugins:
    compile('plugin_main_pq_cds_body').length === 0 &&
    compile('plugin_esc_pq_cds_body').length === 0,
  emptyFillers:
    compile('main_filler_check').length === 0 &&
    compile('esc_filler_check').length === 0,
  txBuilderSplit:
    hex(compiled.tx_builder) ===
    hex(compiled.s16_init) + hex(compiled.tx_builder_core),
  verifierBody:
    hex(compiled.verifier_body) ===
    hex(compiled.param_pq_scheme_tag_1b) + hex(compiled.hybrid_cds_prefix),
};

const ok =
  Object.values(modules).every((m) => m.ok) &&
  Object.values(helpers).every((h) => h.ok) &&
  Object.values(structure).every(Boolean);

console.log({
  ok,
  redeemLen: redeem.length,
  redeemSha256: sha256Hex(redeem),
  redeemFingerprint: '0x' + redeemFp.fingerprint,
  structure,
  helpers,
  modules,
});
if (!ok) process.exitCode = 1;
