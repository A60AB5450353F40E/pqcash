// Verifies lengths, exact v5.0 shell bytes, router pattern fingerprints, and pinned SHA-256 of bytecode digests for the unified v5.0 PQ vault template.
// Prerequisites: npm i @bitauth/libauth@next
// Usage: node templates/pq-vault-v5-slhdsa-128s.template.check.mjs
import { readFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from './lib/bytecode-fingerprint.mjs';

const TEMPLATE_URL = new URL(
  './pq-vault-v5-slhdsa-128s.template.json',
  import.meta.url,
);

// Exact fixed bytes of the 62B v5.0 outer shell around the 32B leader_router_hash (pins all constants)
const SHELL_PREFIX_HEX = '748c6376a820';
const SHELL_SUFFIX_HEX =
  '880089008a67c06576c76bcb01188e60975a9c666c6c8768';
// Normalized push-stripped pattern fingerprints (for node-RPC / indexer pattern recognition only)
const V5_SHELL_PATTERN_FINGERPRINT =
  '7afae434987b68c21a7f034ab3febe22fdcd0df6bc69249a24483da802035ad6';
const ROUTER_PATTERN_FINGERPRINTS = {
  router_a: '59a292a300b7d4415e7a6fd20e33d5f3a9a5d2a25a4bb2f54f134f7b2cd77a69',
  router_b: 'a70c16abd6af63d166c341d4a7908ec34b79e60089edbed5428852dc8e73f5a8',
  router_c: '52b69c83293cc784e0a7b237d7be82448a62cce1339a9d3fd208ef23d98e8283',
};

const PINNED = {
  cs_cds_sighash: {
    len: 12,
    sha256:
      '0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097',
  },
  hybrid_cds_prefix: {
    len: 36,
    sha256:
      '0xfdf19b761ebb5a29a1edff6e1d40a9c5024cfb21232dd0c3c317ed8a23c8bbb2',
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
  sighash_builder: {
    len: 270,
    sha256:
      '0x248f0deb8fec9fbf8c8fac8fe5027d62eaf523ea844e74b832124c5fb653ac67',
  },
  slhdsa_init: {
    len: 253,
    sha256:
      '0xef8bbab580a66adcab9895077ae96d2d56347ec4681f2d07e607307b47d959b8',
  },
  slhdsa_cds_core: {
    len: 317,
    sha256:
      '0x09403295963bc086e4a873e239773bca8f43ec4158d9772c11a01f5fd3e2bf0c',
  },
  slhdsa_cds: {
    len: 570,
    sha256:
      '0xe184f0a42cfd1f1068a1af900fda0119bd558be5f5ee48b750adee0a218e4518',
  },
  hybrid_cds: {
    len: 607,
    sha256:
      '0x0aabbbe6bd23699d02c7654f0be9f73134e01612bc413b3271f82695a7da55ed',
  },
};

const HELPER_LENS = {
  wots_step_suffix: 7,
  fn_merkle: 48,
  fn_wots_pk: 121,
};

const raw = JSON.parse(readFileSync(TEMPLATE_URL, 'utf8'));
const compiler = libauth.walletTemplateToCompilerBCH({
  ...raw,
  scripts: {
    ...raw.scripts,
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

const actualSuffixHex = hex(compiled._redeem_a.slice(38));
const isExactV5Shell = (b) =>
  b.length === 62 &&
  hex(b.slice(0, 6)) === SHELL_PREFIX_HEX &&
  hex(b.slice(38)) === SHELL_SUFFIX_HEX;

const modules = Object.fromEntries(
  Object.entries(PINNED).map(([id, exp]) => {
    const bytes = compiled[id];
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

const helpers = Object.fromEntries(
  Object.entries(HELPER_LENS).map(([id, expLen]) => [
    id,
    { len: compiled[id].length, ok: compiled[id].length === expLen },
  ]),
);

const fpA = fingerprintBytecode(compiled._redeem_a);
const fpB = fingerprintBytecode(compiled._redeem_b);
const fpC = fingerprintBytecode(compiled._redeem_c);
const fpRA = fingerprintBytecode(compiled.router_a);
const fpRB = fingerprintBytecode(compiled.router_b);
const fpRC = fingerprintBytecode(compiled.router_c);

const structure = {
  p2shTypes: ['prevout_a', 'prevout_b', 'prevout_c'].every((id) =>
    ['p2sh32', 'p2sh20'].includes(raw.scripts[id].lockingType),
  ),
  exactV5Shells:
    isExactV5Shell(compiled._redeem_a) &&
    isExactV5Shell(compiled._redeem_b) &&
    isExactV5Shell(compiled._redeem_c),
  identicalShellSuffixes:
    hex(compiled._redeem_b.slice(38)) === actualSuffixHex &&
    hex(compiled._redeem_c.slice(38)) === actualSuffixHex,
  shellPatternFingerprintOk:
    fpA.fingerprint === V5_SHELL_PATTERN_FINGERPRINT &&
    fpB.fingerprint === V5_SHELL_PATTERN_FINGERPRINT &&
    fpC.fingerprint === V5_SHELL_PATTERN_FINGERPRINT,
  routerLens:
    compiled.router_a.length === 105 &&
    compiled.router_b.length === 69 &&
    compiled.router_c.length === 62,
  routerPatternFingerprintsOk:
    fpRA.fingerprint === ROUTER_PATTERN_FINGERPRINTS.router_a &&
    fpRB.fingerprint === ROUTER_PATTERN_FINGERPRINTS.router_b &&
    fpRC.fingerprint === ROUTER_PATTERN_FINGERPRINTS.router_c,
  slhdsaSplit:
    hex(compiled.slhdsa_cds) ===
    hex(compiled.slhdsa_init) + hex(compiled.slhdsa_cds_core),
  hybridCdsSplit:
    hex(compiled.hybrid_cds) ===
    hex(compiled.param_pq_scheme_tag_1b) +
      hex(compiled.hybrid_cds_prefix) +
      hex(compiled.slhdsa_cds),
};

const ok =
  Object.values(modules).every((m) => m.ok) &&
  Object.values(helpers).every((h) => h.ok) &&
  Object.values(structure).every(Boolean);

console.log({
  ok,
  shellLen: compiled._redeem_a.length,
  shellSuffixHex: actualSuffixHex,
  shellPatternFingerprint: '0x' + fpA.fingerprint,
  routerLens: {
    router_a: compiled.router_a.length,
    router_b: compiled.router_b.length,
    router_c: compiled.router_c.length,
  },
  routerPatternFingerprints: {
    router_a: '0x' + fpRA.fingerprint,
    router_b: '0x' + fpRB.fingerprint,
    router_c: '0x' + fpRC.fingerprint,
  },
  structure,
  helpers,
  modules,
});
if (!ok) process.exitCode = 1;
