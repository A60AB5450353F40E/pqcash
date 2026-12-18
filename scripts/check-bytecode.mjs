import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from '../src/bytecode-fingerprint.mjs';
import { hex, sha256 } from '../src/encoding.mjs';

const TEMPLATES_DIR = new URL('../templates/', import.meta.url);

const readJson = (relName) =>
  JSON.parse(readFileSync(new URL(relName, TEMPLATES_DIR), 'utf8'));

export const verifyAllBytecode = () => {
  const manifest = readJson('v7-bytecode-manifest.json');
  const slhRaw = readJson('pq-vault-v7-slhdsa-128s.template.json');
  const mmrRaw = readJson('pq-vault-v7-mmr-multisig.template.json');

  const compilers = {
    'pq-vault-v7-slhdsa-128s.template.json':
      libauth.walletTemplateToCompilerBCH({
        ...slhRaw,
        scripts: {
          ...slhRaw.scripts,
          _redeem_a: { script: slhRaw.scripts.prevout_a.script },
          _redeem_b: { script: slhRaw.scripts.prevout_b.script },
          _redeem_c: { script: slhRaw.scripts.prevout_c.script },
        },
      }),
    'pq-vault-v7-mmr-multisig.template.json':
      libauth.walletTemplateToCompilerBCH({
        ...mmrRaw,
        scripts: {
          ...mmrRaw.scripts,
          _redeem_ms: { script: mmrRaw.scripts.prevout_ms.script },
        },
      }),
  };

  const compile = (tplName, scriptId) => {
    const res = compilers[tplName].generateBytecode({ scriptId, data: {} });
    if (!res.success) {
      throw new Error(`${tplName}#${scriptId}: ${JSON.stringify(res.errors)}`);
    }
    return res.bytecode;
  };

  const shellDefs = [
    ['pq-vault-v7-slhdsa-128s.template.json', 'prevout_a', '_redeem_a', slhRaw],
    ['pq-vault-v7-slhdsa-128s.template.json', 'prevout_b', '_redeem_b', slhRaw],
    ['pq-vault-v7-slhdsa-128s.template.json', 'prevout_c', '_redeem_c', slhRaw],
    [
      'pq-vault-v7-mmr-multisig.template.json',
      'prevout_ms',
      '_redeem_ms',
      mmrRaw,
    ],
  ];

  const shells = Object.fromEntries(
    shellDefs.map(([tpl, lockId, redeemId, raw]) => {
      const b = compile(tpl, redeemId);
      const fp = '0x' + fingerprintBytecode(b).fingerprint;
      const lockingType = raw.scripts[lockId].lockingType;
      const ok =
        manifest.shell.allowedLockingTypes.includes(lockingType) &&
        b.length === manifest.shell.len &&
        hex(b.slice(0, 6)) === manifest.shell.prefixHex &&
        hex(b.slice(38)) === manifest.shell.suffixHex &&
        fp === manifest.shell.patternFingerprint;
      return [lockId, { len: b.length, lockingType, fingerprint: fp, ok }];
    }),
  );

  const routers = Object.fromEntries(
    Object.entries(manifest.routers).map(([id, exp]) => {
      const b = compile(exp.template, id);
      const fp = '0x' + fingerprintBytecode(b).fingerprint;
      return [
        id,
        {
          len: b.length,
          fingerprint: fp,
          ok: b.length === exp.len && fp === exp.patternFingerprint,
        },
      ];
    }),
  );

  const helpers = Object.fromEntries(
    Object.entries(manifest.helpers).map(([id, exp]) => {
      const b = compile(exp.template, id);
      return [id, { len: b.length, ok: b.length === exp.len }];
    }),
  );

  const modules = Object.fromEntries(
    Object.entries(manifest.modules).map(([id, exp]) => {
      const b = compile(exp.template, id);
      const digest = '0x' + hex(sha256(b));
      return [
        id,
        {
          len: b.length,
          sha256: digest,
          ok: b.length === exp.len && digest === exp.sha256,
        },
      ];
    }),
  );

  const slhCds = compile('pq-vault-v7-slhdsa-128s.template.json', 'slhdsa_cds');
  const slhInit = compile(
    'pq-vault-v7-slhdsa-128s.template.json',
    'slhdsa_init',
  );
  const slhCore = compile(
    'pq-vault-v7-slhdsa-128s.template.json',
    'slhdsa_cds_core',
  );
  const hybCds = compile('pq-vault-v7-slhdsa-128s.template.json', 'hybrid_cds');
  const hybPrefix = compile(
    'pq-vault-v7-slhdsa-128s.template.json',
    'hybrid_cds_prefix',
  );

  const compositions = {
    slhdsaSplit: hex(slhCds) === hex(slhInit) + hex(slhCore),
    hybridCdsSplit: hex(hybCds) === hex(hybPrefix) + hex(slhCds),
  };

  const shrManifest = readJson('v7.1-shrincs-manifest.json');
  const shrRaw = readJson(shrManifest.template);
  const zero32 = `<0x${'00'.repeat(32)}>`;
  const shrComp = libauth.walletTemplateToCompilerBCH({
    ...shrRaw,
    scripts: {
      ...shrRaw.scripts,
      param_secp_pk_hash: { script: zero32 },
      param_esc_branch_hash: { script: zero32 },
      param_b_hybrid_root: { script: zero32 },
      param_b_plain_root: { script: zero32 },
      param_c_branch_hash: { script: zero32 },
      param_router_a_hash: { script: zero32 },
      param_router_b_hybrid_hash: { script: zero32 },
      param_router_b_plain_hash: { script: zero32 },
      param_router_c_hash: { script: zero32 },
      _redeem_a: { script: shrRaw.scripts.prevout_a.script },
      _redeem_b_hybrid: { script: shrRaw.scripts.prevout_b_hybrid.script },
      _redeem_b_plain: { script: shrRaw.scripts.prevout_b_plain.script },
      _redeem_c: { script: shrRaw.scripts.prevout_c.script },
    },
  });
  const compileShr = (id) => {
    const r = shrComp.generateBytecode({ scriptId: id, data: {} });
    if (!r.success) throw new Error(`${shrManifest.template}#${id}: ${JSON.stringify(r.errors)}`);
    return r.bytecode;
  };

  const shrReusedModules = Object.fromEntries(
    shrManifest.reusedV7Modules.map((id) => {
      const b = compileShr(id);
      const digest = '0x' + hex(sha256(b));
      const exp = manifest.modules[id];
      return [id, { len: b.length, ok: b.length === exp.len && digest === exp.sha256 }];
    }),
  );
  const shrReusedShells = Object.fromEntries(
    shrManifest.reusedV7Shells.map((id) => {
      const b = compileShr('_redeem_' + id.slice('prevout_'.length));
      const fp = '0x' + fingerprintBytecode(b).fingerprint;
      const ok =
        b.length === manifest.shell.len &&
        hex(b.slice(0, 6)) === manifest.shell.prefixHex &&
        hex(b.slice(38)) === manifest.shell.suffixHex &&
        fp === manifest.shell.patternFingerprint;
      return [id, { len: b.length, ok }];
    }),
  );
  const shrReusedRouters = Object.fromEntries(
    Object.entries(shrManifest.reusedV7Routers).map(([id, v7Id]) => {
      const b = compileShr(id);
      const fp = '0x' + fingerprintBytecode(b).fingerprint;
      const exp = manifest.routers[v7Id];
      return [id, { len: b.length, ok: b.length === exp.len && fp === exp.patternFingerprint }];
    }),
  );
  const shrHelpers = Object.fromEntries(
    Object.entries(shrManifest.helpers).map(([id, exp]) => {
      const b = compileShr(id);
      const digest = '0x' + hex(sha256(b));
      return [
        id,
        {
          len: b.length,
          ...(exp.sha256 ? { sha256: digest } : {}),
          ok: b.length === exp.len && (!exp.sha256 || digest === exp.sha256),
        },
      ];
    }),
  );
  const shrModules = Object.fromEntries(
    Object.entries(shrManifest.modules).map(([id, exp]) => {
      const b = compileShr(id);
      const digest = '0x' + hex(sha256(b));
      return [id, { len: b.length, sha256: digest, ok: b.length === exp.len && digest === exp.sha256 }];
    }),
  );
  const shrCompositions = {
    statefulSplit:
      hex(compileShr('stateful_cds')) ===
      hex(compileShr('stateful_init')) + hex(compileShr('stateful_cds_core')),
    hybridStatefulSplit:
      hex(compileShr('hybrid_stateful_cds')) ===
      hex(compileShr('hybrid_cds_prefix')) + hex(compileShr('stateful_cds')),
    statelessSplit:
      hex(compileShr('stateless_cds')) ===
      hex(compileShr('stateless_init')) + hex(compileShr('stateless_cds_core')),
  };
  const shrincsOk =
    Object.values(shrReusedModules).every((x) => x.ok) &&
    Object.values(shrReusedShells).every((x) => x.ok) &&
    Object.values(shrReusedRouters).every((x) => x.ok) &&
    Object.values(shrHelpers).every((x) => x.ok) &&
    Object.values(shrModules).every((x) => x.ok) &&
    Object.values(shrCompositions).every(Boolean);

  const ok =
    Object.values(shells).every((s) => s.ok) &&
    Object.values(routers).every((r) => r.ok) &&
    Object.values(helpers).every((h) => h.ok) &&
    Object.values(modules).every((m) => m.ok) &&
    Object.values(compositions).every(Boolean) &&
    shrincsOk;

  return {
    ok,
    shells,
    routers,
    helpers,
    modules,
    compositions,
    shrincs: {
      ok: shrincsOk,
      reusedModules: shrReusedModules,
      reusedShells: shrReusedShells,
      reusedRouters: shrReusedRouters,
      helpers: shrHelpers,
      modules: shrModules,
      compositions: shrCompositions,
    },
  };
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const report = verifyAllBytecode();
  console.log(report);
  if (!report.ok) process.exitCode = 1;
}
