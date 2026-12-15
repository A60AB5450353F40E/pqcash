import test from 'node:test';
import assert from 'node:assert/strict';
import { verifyAllBytecode } from '../scripts/check-bytecode.mjs';

test('v6.0 bytecode manifest, fixed shell bytes, router fingerprints & splits', () => {
  const report = verifyAllBytecode();
  assert.equal(report.ok, true, JSON.stringify(report, null, 2));
});
