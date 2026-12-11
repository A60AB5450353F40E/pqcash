// Verifies lengths, structure, and pinned SHA-256 digests for the standalone aggregating PQ vault template.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/hybrid-schnorr-slhdsa-128s-agg.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './hybrid-schnorr-slhdsa-128s-agg.template.json',
  import.meta.url,
);

const PINNED = {
  hybrid_cds_prefix: {
    len: 42,
    sha256:
      '0xeaa3469ae590ac6e82f8547ce9e8157b93d4894d182b280671762c05650b41d2',
  },
  s16_flush: {
    len: 11,
    sha256:
      '0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c',
  },
  tok_in_prefix: {
    len: 32,
    sha256:
      '0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f',
  },
  tok_out_prefix: {
    len: 30,
    sha256:
      '0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e',
  },
  tx_builder: {
    len: 317,
    sha256:
      '0x9580fcfdb55bd446e63cc528390b3fdb165f6051dccd61f5bdfbdd4328e2d9c4',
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
    len: 656,
    sha256:
      '0x031db1f661fdd56d13be449fdae0375df60a11a5b937f3ba8460b6bd17453df1',
  },
};

const HELPER_LENS = {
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

const structure = {
  p2shType: lockingType === 'p2sh32' || lockingType === 'p2sh20',
  redeemLen231: compiled._redeem.length === 231,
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

const redeemFp = fingerprintBytecode(compiled._redeem);

console.log({
  ok,
  redeemLen: compiled._redeem.length,
  redeemSha256: sha256Hex(compiled._redeem),
  redeemFingerprint: '0x' + redeemFp.fingerprint,
  structure,
  helpers,
  modules,
});
if (!ok) process.exitCode = 1;
