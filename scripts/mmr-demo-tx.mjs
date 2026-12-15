// PUBLIC DEMO TOOL ONLY — hardcoded public seeds (101, 102, 103).
// NEVER use generated addresses for real custody.
//
// Setup:
//   node scripts/mmr-demo-tx.mjs --generate-addresses [--template mmr-demo-inputs.json]
//
// Build & verify locally in BCH_2026_05 CashVM, then write raw tx hex:
//   node scripts/mmr-demo-tx.mjs --build mmr-demo-inputs.json [--out tx.hex] [--mode 1|2] [--fee-rate 1.15]
import assert from 'node:assert/strict';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import * as libauth from '@bitauth/libauth';
import {
  SEQ_AGG,
  SEQ_FINAL,
  compactSize,
  concat,
  hex,
  pushBytes,
  pushNum,
  rev,
  sha256,
  u32le,
  unhex,
} from '../src/encoding.mjs';
import { createMultisigVault } from '../src/mmr.mjs';
import { encodeTxOut } from '../src/sighash-bch.mjs';
import { createVaultSuite } from '../src/vault.mjs';

// Hardcoded public demo seeds for 3 independent Profile C (Pure-PQ SLH-DSA-128s) signers
const DEMO_SIGNER_SEEDS = [101, 102, 103];
const THRESHOLD_M = 2;

// ============================================================================
// Self-contained CashAddr (regular + token-aware, P2PKH / P2SH20 / P2SH32)
// ============================================================================
const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const CHARSET_MAP = new Map([...CHARSET].map((c, i) => [c, i]));

const cashAddrPolymod = (values) => {
  let c = 1n;
  for (const d of values) {
    const c0 = c >> 35n;
    c = ((c & 0x07ffffffffn) << 5n) ^ BigInt(d);
    if (c0 & 1n) c ^= 0x98f2bc8e61n;
    if (c0 & 2n) c ^= 0x79b76d99e2n;
    if (c0 & 4n) c ^= 0xf33e5fb3c4n;
    if (c0 & 8n) c ^= 0xae2eabe2a8n;
    if (c0 & 16n) c ^= 0x1e4f43e470n;
  }
  return c ^ 1n;
};

const convertBits = (data, fromBits, toBits, pad) => {
  let acc = 0;
  let bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (const value of data) {
    if (value < 0 || value >> fromBits !== 0) {
      throw new Error(`Invalid bit group: ${value}`);
    }
    acc = (acc << fromBits) | value;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) !== 0) {
    throw new Error('Invalid CashAddr padding');
  }
  return out;
};

const lockToCashAddr = (bc, { prefix = 'bitcoincash', tokenAware = false } = {}) => {
  let type;
  let sizeBits;
  let hash;
  if (
    bc.length === 25 &&
    bc[0] === 0x76 &&
    bc[1] === 0xa9 &&
    bc[2] === 0x14 &&
    bc[23] === 0x88 &&
    bc[24] === 0xac
  ) {
    type = tokenAware ? 2 : 0;
    sizeBits = 0;
    hash = bc.subarray(3, 23);
  } else if (
    bc.length === 23 &&
    bc[0] === 0xa9 &&
    bc[1] === 0x14 &&
    bc[22] === 0x87
  ) {
    type = tokenAware ? 3 : 1;
    sizeBits = 0;
    hash = bc.subarray(2, 22);
  } else if (
    bc.length === 35 &&
    bc[0] === 0xaa &&
    bc[1] === 0x20 &&
    bc[34] === 0x87
  ) {
    type = tokenAware ? 3 : 1;
    sizeBits = 3;
    hash = bc.subarray(2, 34);
  } else {
    throw new Error(`Unsupported lockingBytecode for CashAddr: ${hex(bc)}`);
  }
  const payload = concat(Uint8Array.of((type << 3) | sizeBits), hash);
  const data5 = convertBits(payload, 8, 5, true);
  const prefixData = [...prefix].map((ch) => ch.charCodeAt(0) & 0x1f);
  const chk = cashAddrPolymod([...prefixData, 0, ...data5, 0, 0, 0, 0, 0, 0, 0, 0]);
  const chk5 = Array.from({ length: 8 }, (_, i) =>
    Number((chk >> BigInt(5 * (7 - i))) & 31n),
  );
  return `${prefix}:${[...data5, ...chk5].map((v) => CHARSET[v]).join('')}`;
};

const cashAddrToLock = (address) => {
  const lower = address.trim().toLowerCase();
  const colon = lower.indexOf(':');
  const prefix = colon >= 0 ? lower.slice(0, colon) : 'bitcoincash';
  const body = colon >= 0 ? lower.slice(colon + 1) : lower;
  const values = [...body].map((ch) => {
    const v = CHARSET_MAP.get(ch);
    if (v === undefined) throw new Error(`Invalid CashAddr char '${ch}' in ${address}`);
    return v;
  });
  const prefixData = [...prefix].map((ch) => ch.charCodeAt(0) & 0x1f);
  if (cashAddrPolymod([...prefixData, 0, ...values]) !== 0n) {
    throw new Error(`Invalid CashAddr checksum: ${address}`);
  }
  const raw = Uint8Array.from(convertBits(values.slice(0, -8), 5, 8, false));
  const version = raw[0];
  const type = version >> 3;
  const sizeBits = version & 0x07;
  const hash = raw.subarray(1);
  if (sizeBits === 0 && hash.length === 20) {
    if (type === 0 || type === 2) return concat(unhex('76a914'), hash, unhex('88ac'));
    if (type === 1 || type === 3) return concat(unhex('a914'), hash, unhex('87'));
  }
  if (sizeBits === 3 && hash.length === 32 && (type === 1 || type === 3)) {
    return concat(unhex('aa20'), hash, unhex('87'));
  }
  throw new Error(`Unsupported CashAddr type=${type} sizeBits=${sizeBits}: ${address}`);
};

const serializeTx = (tx) =>
  concat(
    u32le(tx.version),
    compactSize(tx.inputs.length),
    ...tx.inputs.map((inp) =>
      concat(
        rev(inp.outpointTransactionHash),
        u32le(inp.outpointIndex),
        compactSize(inp.unlockingBytecode.length),
        inp.unlockingBytecode,
        u32le(inp.sequenceNumber),
      ),
    ),
    compactSize(tx.outputs.length),
    ...tx.outputs.map(encodeTxOut),
    u32le(tx.locktime),
  );

const parseToken = (tok) => {
  if (!tok) return undefined;
  return {
    category: unhex(tok.category),
    amount: BigInt(tok.amount),
    ...(tok.nft
      ? {
          nft: {
            capability: tok.nft.capability,
            commitment: unhex(tok.nft.commitment ?? ''),
          },
        }
      : {}),
  };
};

const buildSetup = ({ useRealSlh }) => {
  const signers = DEMO_SIGNER_SEEDS.map((seed) =>
    createVaultSuite(seed, { useRealSlh, lockingType: 'p2sh32' }),
  );
  const ms = createMultisigVault(
    THRESHOLD_M,
    signers.map((s) => s.lockC),
    { lockingType: 'p2sh32' },
  );
  return { signers, ms };
};

// ============================================================================
// CLI
// ============================================================================
const args = process.argv.slice(2);
const flagVal = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};

if (args.includes('--generate-addresses')) {
  const { signers, ms } = buildSetup({ useRealSlh: true });
  const vaultAddr = lockToCashAddr(ms.lock, { tokenAware: false });
  const vaultTokenAddr = lockToCashAddr(ms.lock, { tokenAware: true });
  assert.equal(hex(cashAddrToLock(vaultAddr)), hex(ms.lock));
  assert.equal(hex(cashAddrToLock(vaultTokenAddr)), hex(ms.lock));

  console.log('=== PUBLIC DEMO MMR 2-of-3 MULTISIG (Profile C Pure-PQ Signers, P2SH32) ===');
  console.log('WARNING: Public hardcoded seeds [101, 102, 103] — DO NOT use for real funds.\n');
  console.log(`Multisig Vault (BCH)   : ${vaultAddr}`);
  console.log(`Multisig Vault (Tokens): ${vaultTokenAddr}`);
  console.log(`  lockingBytecode      : ${hex(ms.lock)}`);
  console.log(`  router_ms (${ms.router.length}B)     : sha256=${hex(sha256(ms.router))}`);
  console.log(`  mmr_blob  (${ms.mmr.mmrBlob.length}B)      : sha256=${hex(sha256(ms.mmr.mmrBlob))}\n`);

  signers.forEach((s, idx) => {
    const addr = lockToCashAddr(s.lockC, { tokenAware: false });
    assert.equal(hex(cashAddrToLock(addr)), hex(s.lockC));
    console.log(`Signer #${idx} (Profile C, seed=${DEMO_SIGNER_SEEDS[idx]}): ${addr}`);
    console.log(`  lockingBytecode      : ${hex(s.lockC)}`);
  });

  console.log('\nRecommended funding (2-signer SLH-DSA TX is ~20.2 KB => ~23,300 sats fee @ 1.15 sat/B):');
  console.log('  - Multisig Vault UTXO #0 (token): 1,000 sats + your CashToken');
  console.log('  - Multisig Vault UTXO #1 (BCH)  : 30,000 sats (covers ~23.3k fee + change)');
  console.log('  - Signer #0                     : 1,000 sats (replenished back in TX)');
  console.log('  - Signer #2                     : 1,000 sats (replenished back in TX; exercises both MMR mountains)');

  const tplPath = flagVal('--template', 'mmr-demo-inputs.json');
  const skeleton = {
    destination: 'bitcoincash:REPLACE_WITH_YOUR_DESTINATION_ADDRESS',
    feeRate: 1.15,
    mode: 1,
    memo: 'pqcash rev7.0 | MMR Multisig 2-of-3 | router_ms + ms_witness_pin | Profile C Mode 1 | 2-in agg BCH+Token',
    vaultInputs: [
      {
        txid: 'REPLACE_VAULT_UTXO_0_TXID_DISPLAY_HEX',
        vout: 0,
        valueSatoshis: '1000',
        token: {
          category: 'REPLACE_TOKEN_CATEGORY_DISPLAY_HEX',
          amount: '1',
        },
      },
      {
        txid: 'REPLACE_VAULT_UTXO_1_TXID_DISPLAY_HEX',
        vout: 0,
        valueSatoshis: '30000',
      },
    ],
    signerInputs: [
      {
        signerIndex: 0,
        txid: 'REPLACE_SIGNER_0_UTXO_TXID_DISPLAY_HEX',
        vout: 0,
        valueSatoshis: '1000',
      },
      {
        signerIndex: 2,
        txid: 'REPLACE_SIGNER_2_UTXO_TXID_DISPLAY_HEX',
        vout: 0,
        valueSatoshis: '1000',
      },
    ],
  };

  if (!existsSync(tplPath)) {
    writeFileSync(tplPath, JSON.stringify(skeleton, null, 2) + '\n', 'utf8');
    console.log(`\nWrote funding input template to ${tplPath}`);
  } else {
    console.log(`\nSkipped writing ${tplPath} (already exists).`);
  }
} else if (args.includes('--build')) {
  const inputPath = flagVal('--build', 'mmr-demo-inputs.json');
  const outPath = flagVal('--out', 'tx.hex');
  const cfg = JSON.parse(readFileSync(inputPath, 'utf8'));

  const mode = Number(flagVal('--mode', String(cfg.mode ?? 1)));
  assert.ok(mode === 1 || mode === 2, `Unsupported --mode ${mode} (expected 1 or 2)`);
  const feeRate = Number(flagVal('--fee-rate', String(cfg.feeRate ?? 1.15)));
  assert.ok(feeRate >= 1.0, `feeRate must be >= 1.0 sat/B, got ${feeRate}`);

  assert.equal(cfg.vaultInputs?.length, 2, 'Expected exactly 2 vaultInputs');
  assert.equal(cfg.signerInputs?.length, 2, 'Expected exactly 2 signerInputs');

  // Sort chosen co-signers in strictly ascending MMR leaf index order
  const chosenSigners = [...cfg.signerInputs].sort(
    (a, b) => a.signerIndex - b.signerIndex,
  );
  assert.ok(
    chosenSigners[0].signerIndex >= 0 &&
      chosenSigners[0].signerIndex < chosenSigners[1].signerIndex &&
      chosenSigners[1].signerIndex < DEMO_SIGNER_SEEDS.length,
    'signerInputs must specify 2 distinct signerIndex values in {0, 1, 2}',
  );

  const { signers, ms } = buildSetup({ useRealSlh: true });
  const destLock = cashAddrToLock(cfg.destination);

  const v0Tok = parseToken(cfg.vaultInputs[0].token);
  const v1Tok = parseToken(cfg.vaultInputs[1].token);
  assert.ok(!(v0Tok && v1Tok), 'Put the CashToken on only one of the 2 vaultInputs');
  const carriedToken = v0Tok ?? v1Tok;

  const defaultMemo =
    mode === 1
      ? 'pqcash rev7.0 | MMR Multisig 2-of-3 | router_ms + ms_witness_pin | Profile C Mode 1 | 2-in agg BCH+Token'
      : 'pqcash rev7.0 | MMR Multisig 2-of-3 | router_ms + ms_witness_pin | Profile C Mode 2 0-CS | 2-in agg BCH+Token';
  const memoBytes = new TextEncoder().encode(cfg.memo ?? defaultMemo);
  assert.ok(memoBytes.length <= 220, `OP_RETURN memo > 220B: ${memoBytes.length}`);
  const opReturnLock = concat(Uint8Array.of(0x6a), pushBytes(memoBytes));

  const msLeaderUnlock = ms.unlockLeader([
    { leafIdx: chosenSigners[0].signerIndex, sibIdx: 2 },
    { leafIdx: chosenSigners[1].signerIndex, sibIdx: 3 },
  ]);
  const msFollowerUnlock = ms.unlockFollower(0);
  const pinBytecode = concat(
    pushBytes(sha256(msLeaderUnlock)),
    pushNum(0),
    ms.msWitnessPin,
  );

  const v0Sats = BigInt(cfg.vaultInputs[0].valueSatoshis);
  const v1Sats = BigInt(cfg.vaultInputs[1].valueSatoshis);
  const s0Sats = BigInt(chosenSigners[0].valueSatoshis);
  const s1Sats = BigInt(chosenSigners[1].valueSatoshis);
  const vaultTotalSats = v0Sats + v1Sats;

  const s0Suite = signers[chosenSigners[0].signerIndex];
  const s1Suite = signers[chosenSigners[1].signerIndex];
  const fillerF = mode === 1 ? 960 : 1050; // Mode 2 hits exact L = 10,000B w/ 37B pin

  const sourceOutputs = [
    { valueSatoshis: v0Sats, lockingBytecode: ms.lock, ...(v0Tok ? { token: v0Tok } : {}) },
    { valueSatoshis: v1Sats, lockingBytecode: ms.lock, ...(v1Tok ? { token: v1Tok } : {}) },
    { valueSatoshis: s0Sats, lockingBytecode: s0Suite.lockC },
    { valueSatoshis: s1Sats, lockingBytecode: s1Suite.lockC },
  ];

  const makeTx = (destSats) => ({
    version: 2,
    locktime: 0,
    inputs: [
      {
        outpointTransactionHash: unhex(cfg.vaultInputs[0].txid),
        outpointIndex: cfg.vaultInputs[0].vout,
        sequenceNumber: SEQ_AGG,
        unlockingBytecode: msLeaderUnlock,
      },
      {
        outpointTransactionHash: unhex(cfg.vaultInputs[1].txid),
        outpointIndex: cfg.vaultInputs[1].vout,
        sequenceNumber: SEQ_FINAL,
        unlockingBytecode: msFollowerUnlock,
      },
      {
        outpointTransactionHash: unhex(chosenSigners[0].txid),
        outpointIndex: chosenSigners[0].vout,
        sequenceNumber: SEQ_FINAL,
        unlockingBytecode: new Uint8Array(),
      },
      {
        outpointTransactionHash: unhex(chosenSigners[1].txid),
        outpointIndex: chosenSigners[1].vout,
        sequenceNumber: SEQ_FINAL,
        unlockingBytecode: new Uint8Array(),
      },
    ],
    outputs: [
      {
        valueSatoshis: destSats,
        lockingBytecode: destLock,
        ...(carriedToken ? { token: carriedToken } : {}),
      },
      { valueSatoshis: s0Sats, lockingBytecode: s0Suite.lockC },
      { valueSatoshis: s1Sats, lockingBytecode: s1Suite.lockC },
      { valueSatoshis: 0n, lockingBytecode: opReturnLock },
    ],
  });

  // Exact byte-length calculation (SLH-DSA sig is always 7,856B, Schnorr always 64B)
  const { signers: mockSigners } = buildSetup({ useRealSlh: false });
  const sizeProbeTx = makeTx(1000n);
  const probeSign = (suite, inputIndex) =>
    (mode === 1 ? suite.signCPurePqCsCds : suite.signCPurePqSighash)({
      tx: sizeProbeTx,
      sourceOutputs,
      inputIndex,
      F: fillerF,
      extraSpendBytecode: pinBytecode,
    }).unlockingBytecode;
  // Adjust for real slhdsa_cds (575B) vs mock PQ CDS body push length
  const realCdsPushDelta =
    pushBytes(s0Suite.pqCdsBody).length -
    pushBytes(mockSigners[chosenSigners[0].signerIndex].pqCdsBody).length;
  sizeProbeTx.inputs[2].unlockingBytecode = new Uint8Array(
    probeSign(mockSigners[chosenSigners[0].signerIndex], 2).length + realCdsPushDelta,
  );
  sizeProbeTx.inputs[3].unlockingBytecode = new Uint8Array(
    probeSign(mockSigners[chosenSigners[1].signerIndex], 3).length + realCdsPushDelta,
  );
  const expectedTxBytes = serializeTx(sizeProbeTx).length;
  const feeSats = BigInt(Math.ceil(expectedTxBytes * feeRate));
  const minDest = carriedToken ? 800n : 546n;
  const destSats = vaultTotalSats - feeSats;
  assert.ok(
    destSats >= minDest,
    `Insufficient vault BCH: vaultTotal=${vaultTotalSats} sats, need fee=${feeSats} sats (${expectedTxBytes}B @ ${feeRate} sat/B) + >=${minDest} sats dest`,
  );

  // Real FIPS 205 SLH-DSA-128s signing + local BCH_2026_05 VM verification (with hedged retry)
  const vm = await libauth.createVirtualMachineBch2026();
  const tx = makeTx(destSats);
  const signSigner = (suite, inputIndex) =>
    (mode === 1 ? suite.signCPurePqCsCds : suite.signCPurePqSighash)({
      tx,
      sourceOutputs,
      inputIndex,
      F: fillerF,
      extraSpendBytecode: pinBytecode,
    }).unlockingBytecode;

  let verified = false;
  for (let attempt = 1; attempt <= 10; attempt++) {
    tx.inputs[2].unlockingBytecode = signSigner(s0Suite, 2);
    tx.inputs[3].unlockingBytecode = signSigner(s1Suite, 3);
    const res = vm.verify({ sourceOutputs, transaction: tx });
    if (res === true) {
      verified = true;
      break;
    }
    console.warn(`Attempt ${attempt} VM check failed (${res}); retrying hedged SLH-DSA...`);
  }
  assert.equal(verified, true, 'Failed to produce a BCH_2026_05-valid transaction');

  const rawTx = serializeTx(tx);
  assert.equal(rawTx.length, expectedTxBytes, 'Serialized TX size mismatch');
  const txid = hex(rev(sha256(sha256(rawTx))));

  writeFileSync(outPath, hex(rawTx) + '\n', 'utf8');

  console.log(`Verified in BCH_2026_05 CashVM and wrote ${outPath}`);
  console.log(`  TXID     : ${txid}`);
  console.log(`  Size     : ${rawTx.length} B`);
  console.log(`  Fee      : ${feeSats} sats (${(Number(feeSats) / rawTx.length).toFixed(3)} sat/B)`);
  console.log(`  Dest out : ${destSats} sats -> ${cfg.destination}`);
  for (let i = 0; i < tx.inputs.length; i++) {
    const fin = vm.evaluate({ inputIndex: i, sourceOutputs, transaction: tx });
    const L = tx.inputs[i].unlockingBytecode.length;
    const op = fin.metrics?.operationCost ?? fin.operationCost;
    const h = fin.metrics?.hashDigestIterations ?? fin.hashDigestIterations;
    console.log(
      `  Input #${i} : L=${L}B | opCost=${op}/${(L + 41) * 800} | hash=${h}/${Math.floor((L + 41) / 2)}`,
    );
  }
} else {
  console.log('Usage:');
  console.log('  node scripts/mmr-demo-tx.mjs --generate-addresses [--template mmr-demo-inputs.json]');
  console.log('  node scripts/mmr-demo-tx.mjs --build mmr-demo-inputs.json [--out tx.hex] [--mode 1|2] [--fee-rate 1.15]');
  process.exitCode = 1;
}
