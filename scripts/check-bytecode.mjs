import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import * as libauth from '@bitauth/libauth';
import { fingerprintBytecode } from '../src/bytecode-fingerprint.mjs';
import { hex, sha256 } from '../src/encoding.mjs';

const TEMPLATES_DIR = new URL('../templates/', import.meta.url);

const readJson = (relName) =>
  JSON.parse(readFileSync(new URL(relName, TEMPLATES_DIR), 'utf8'));

export const verifyAllBytecode = () => {
  const manifest = readJson('v6-bytecode-manifest.json');
  const slhRaw = readJson('pq-vault-v6-slhdsa-128s.template.json');
  const mmrRaw = readJson('pq-vault-v6-mmr-multisig.template.json');

  const compilers = {
    'pq-vault-v6-slhdsa-128s.template.json':
      libauth.walletTemplateToCompilerBCH({
        ...slhRaw,
        scripts: {
          ...slhRaw.scripts,
          _redeem_a: { script: slhRaw.scripts.prevout_a.script },
          _redeem_b: { script: slhRaw.scripts.prevout_b.script },
          _redeem_c: { script: slhRaw.scripts.prevout_c.script },
        },
      }),
    'pq-vault-v6-mmr-multisig.template.json':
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
    ['pq-vault-v6-slhdsa-128s.template.json', 'prevout_a', '_redeem_a', slhRaw],
    ['pq-vault-v6-slhdsa-128s.template.json', 'prevout_b', '_redeem_b', slhRaw],
    ['pq-vault-v6-slhdsa-128s.template.json', 'prevout_c', '_redeem_c', slhRaw],
    [
      'pq-vault-v6-mmr-multisig.template.json',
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

  const slhCds = compile('pq-vault-v6-slhdsa-128s.template.json', 'slhdsa_cds');
  const slhInit = compile(
    'pq-vault-v6-slhdsa-128s.template.json',
    'slhdsa_init',
  );
  const slhCore = compile(
    'pq-vault-v6-slhdsa-128s.template.json',
    'slhdsa_cds_core',
  );
  const hybCds = compile('pq-vault-v6-slhdsa-128s.template.json', 'hybrid_cds');
  const pqTag = compile(
    'pq-vault-v6-slhdsa-128s.template.json',
    'param_pq_scheme_tag_1b',
  );
  const hybPrefix = compile(
    'pq-vault-v6-slhdsa-128s.template.json',
    'hybrid_cds_prefix',
  );

  const compositions = {
    slhdsaSplit: hex(slhCds) === hex(slhInit) + hex(slhCore),
    hybridCdsSplit:
      hex(hybCds) === hex(pqTag) + hex(hybPrefix) + hex(slhCds),
  };

  const ok =
    Object.values(shells).every((s) => s.ok) &&
    Object.values(routers).every((r) => r.ok) &&
    Object.values(helpers).every((h) => h.ok) &&
    Object.values(modules).every((m) => m.ok) &&
    Object.values(compositions).every(Boolean);

  return { ok, shells, routers, helpers, modules, compositions };
};

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const report = verifyAllBytecode();
  console.log(report);
  if (!report.ok) process.exitCode = 1;
}
