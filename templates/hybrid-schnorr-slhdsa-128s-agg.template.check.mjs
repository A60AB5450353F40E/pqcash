// Verifies lengths, structure, fingerprint, and pinned SHA-256 digests for the blank SLH-DSA-128s aggregating template.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/hybrid-schnorr-slhdsa-128s-agg.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './hybrid-schnorr-slhdsa-128s-agg.template.json',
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
    len: 655,
    sha256:
      '0x31be7c7935d6a6d7d3fb859499b264b20d1622f4c2a0e508036b0496064bc7d3',
  },
};

const HELPER_LENS = {
  s16_stream: 37,
  s16_finalize: 7,
  s16_var: 16,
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
    { len: compiled[id].length, ok: compiled[id].length === expLen },
  ]),
);

const lockingType = raw.scripts.prevout_0.lockingType;
const expectedPreamble = PREAMBLE_HEX[lockingType];

const structure = {
  p2shType: Boolean(expectedPreamble),
  redeemLen326: redeem.length === 326,
  preamble:
    Boolean(expectedPreamble) &&
    hex(redeem.slice(0, 12)) === expectedPreamble,
  txBuilderSplit:
    hex(compiled.tx_builder) ===
    hex(compiled.s16_init) + hex(compiled.tx_builder_core),
  slhdsaSplit:
    hex(compiled.slhdsa_cds_body) ===
    hex(compiled.slhdsa_init) + hex(compiled.slhdsa_cds_core),
  verifierBody:
    hex(compiled.verifier_body) ===
    hex(compiled.param_pq_scheme_tag_1b) +
      hex(compiled.hybrid_cds_prefix) +
      hex(compiled.slhdsa_cds_body),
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
