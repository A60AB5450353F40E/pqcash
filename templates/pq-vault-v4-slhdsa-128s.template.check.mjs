// Verifies lengths, structure, and pinned SHA-256 digests for the unified v4 PQ vault template.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v4-slhdsa-128s.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './pq-vault-v4-slhdsa-128s.template.json',
  import.meta.url,
);

const PINNED = {
  cs_cds_tail: {
    len: 12,
    sha256:
      '0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097',
  },
  hybrid_cds_prefix: {
    len: 41,
    sha256:
      '0x5da887c5d173d7d373eac3d8d29cc1e968495ab299066b0723626c183350a643',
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
    len: 316,
    sha256:
      '0x4ddaf47b537017ffb72b2a8087fd128d8fee055852a113bb3b3589581c8f270f',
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
  wots_step_suffix: 7,
  fn_merkle: 66,
  fn_wots_pk: 143,
};

const raw = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));

// Populate dummy 33B secp_pk and 32B pq_pk solely to verify populated router_b (143B) and router_c (81B) sizes
const dummySecp = '02' + '11'.repeat(32);
const dummyPq = '22'.repeat(32);
const compiler = libauth.walletTemplateToCompilerBCH({
  ...raw,
  scripts: {
    ...raw.scripts,
    param_secp_pk: { script: `<0x${dummySecp}>` },
    param_pq_pk: { script: `<0x${dummyPq}>` },
    _redeem_a: { script: raw.scripts.prevout_a.script },
    _redeem_b: { script: raw.scripts.prevout_b.script },
    _redeem_c: { script: raw.scripts.prevout_c.script },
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
    '_redeem_a',
    '_redeem_b',
    '_redeem_c',
    'router_a',
    'router_b',
    'router_c',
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

const fpA = fingerprintBytecode(compiled._redeem_a);
const fpB = fingerprintBytecode(compiled._redeem_b);
const fpC = fingerprintBytecode(compiled._redeem_c);

const structure = {
  p2shTypes: ['prevout_a', 'prevout_b', 'prevout_c'].every((id) =>
    ['p2sh32', 'p2sh20'].includes(raw.scripts[id].lockingType),
  ),
  shellsLen57:
    compiled._redeem_a.length === 57 &&
    compiled._redeem_b.length === 57 &&
    compiled._redeem_c.length === 57,
  identicalShellPattern:
    fpA.fingerprint === fpB.fingerprint && fpB.fingerprint === fpC.fingerprint,
  routerLens:
    compiled.router_a.length === 161 &&
    compiled.router_b.length === 143 &&
    compiled.router_c.length === 81,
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
  shellLen: compiled._redeem_a.length,
  shellFingerprint: '0x' + fpA.fingerprint,
  routerLens: {
    router_a: compiled.router_a.length,
    router_b: compiled.router_b.length,
    router_c: compiled.router_c.length,
  },
  structure,
  helpers,
  modules,
});
if (!ok) process.exitCode = 1;
