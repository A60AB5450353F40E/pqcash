// Fetches official NIST ACVP-Server FIPS 205 SLH-DSA-SHA2-128s pure-mode (ctx = "")
// vectors from a pinned upstream commit and writes a compact frozen fixture to
// vectors/nist-acvp-fips205-slhdsa-128s.json.
// Usage: npm run fetch:nist
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';

const REPO = 'usnistgov/ACVP-Server';
const COMMIT = 'c719d09ba78c58c8a2083f0967c23fafb2e088bc';
const RAW_BASE = `https://raw.githubusercontent.com/${REPO}/${COMMIT}/gen-val/json-files`;
const OUT_DIR = new URL('../vectors/', import.meta.url);
const OUT_FILE = new URL('nist-acvp-fips205-slhdsa-128s.json', OUT_DIR);

const fetchJson = async (relPath) => {
  const url = `${RAW_BASE}/${relPath}`;
  console.log(`Fetching ${url} ...`);
  const res = await fetch(url);
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return res.json();
};

const indexResults = (expectedJson) => {
  const map = new Map();
  for (const g of expectedJson.testGroups) {
    for (const tc of g.tests) {
      map.set(`${g.tgId}:${tc.tcId}`, tc);
    }
  }
  return map;
};

const isMatchingGroup = (g) =>
  g.parameterSet === 'SLH-DSA-SHA2-128s' &&
  g.signatureInterface === 'external' &&
  g.preHash === 'pure';

const extractVectors = async () => {
  const [sigGenPrompt, sigGenExpected, sigVerPrompt, sigVerExpected] =
    await Promise.all([
      fetchJson('SLH-DSA-sigGen-FIPS205/prompt.json'),
      fetchJson('SLH-DSA-sigGen-FIPS205/expectedResults.json'),
      fetchJson('SLH-DSA-sigVer-FIPS205/prompt.json'),
      fetchJson('SLH-DSA-sigVer-FIPS205/expectedResults.json'),
    ]);

  const vectors = [];

  // 1. Official FIPS 205 sigGen vectors (valid deterministic & hedged signatures, ctx = "")
  const genMap = indexResults(sigGenExpected);
  for (const g of sigGenPrompt.testGroups) {
    if (!isMatchingGroup(g)) continue;
    for (const tc of g.tests) {
      if ((tc.context ?? '') !== '') continue;
      const exp = genMap.get(`${g.tgId}:${tc.tcId}`);
      assert.ok(exp?.signature, `Missing sigGen result for ${g.tgId}:${tc.tcId}`);
      assert.equal(tc.sk.length, 128, 'Expected 64B SLH-DSA-128s secret key');
      // FIPS 205 Algorithm 18: SK = SK.seed(16) || SK.prf(16) || PK.seed(16) || PK.root(16)
      const pk = tc.sk.slice(64).toLowerCase();
      vectors.push({
        mode: 'sigGen',
        tgId: g.tgId,
        tcId: tc.tcId,
        deterministic: Boolean(g.deterministic),
        expected: true,
        pk,
        message: tc.message.toLowerCase(),
        signature: exp.signature.toLowerCase(),
      });
    }
  }

  // 2. Official FIPS 205 sigVer vectors (valid and NIST-mutated negative cases, ctx = "")
  const verMap = indexResults(sigVerExpected);
  for (const g of sigVerPrompt.testGroups) {
    if (!isMatchingGroup(g)) continue;
    for (const tc of g.tests) {
      if ((tc.context ?? '') !== '') continue;
      const exp = verMap.get(`${g.tgId}:${tc.tcId}`);
      assert.equal(
        typeof exp?.testPassed,
        'boolean',
        `Missing sigVer result for ${g.tgId}:${tc.tcId}`,
      );
      vectors.push({
        mode: 'sigVer',
        tgId: g.tgId,
        tcId: tc.tcId,
        expected: exp.testPassed,
        pk: tc.pk.toLowerCase(),
        message: tc.message.toLowerCase(),
        signature: tc.signature.toLowerCase(),
      });
    }
  }

  assert.ok(
    vectors.some((v) => v.expected === true),
    'Expected at least one valid NIST FIPS 205 vector',
  );

  const fixture = {
    source: `https://github.com/${REPO}`,
    commit: COMMIT,
    revision: 'FIPS205',
    parameterSet: 'SLH-DSA-SHA2-128s',
    signatureInterface: 'external',
    preHash: 'pure',
    context: '',
    vectors,
  };

  mkdirSync(OUT_DIR, { recursive: true });
  writeFileSync(OUT_FILE, JSON.stringify(fixture, null, 2) + '\n', 'utf8');
  console.table(
    vectors.map(({ mode, tgId, tcId, deterministic, expected, message, signature }) => ({
      mode,
      tgId,
      tcId,
      deterministic: deterministic ?? '-',
      expected,
      msgBytes: message.length / 2,
      sigBytes: signature.length / 2,
    })),
  );
  console.log(`Wrote ${vectors.length} official NIST vectors to ${OUT_FILE.pathname}`);
};

await extractVectors();
