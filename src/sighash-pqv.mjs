import assert from 'node:assert/strict';
import { concat, hex, num2bin, rev, sha256, unhex } from './encoding.mjs';

export const PQV_SIGHASH_DOMAIN = unhex('5051562d53480500'); // 'PQV-SH\x05\x00'

export const s16Hash = (ivNum, chunks) => {
  let state = num2bin(BigInt(ivNum), 32);
  let len = 0n;
  for (const data of chunks) {
    len += BigInt(data.length);
    let off = 0;
    while (data.length - off > 1014 - state.length) {
      const space = 1014 - state.length;
      state = sha256(
        concat(state, data.subarray(off, off + space), Uint8Array.of(0x00)),
      );
      off += space;
    }
    state = concat(state, data.subarray(off));
  }
  return sha256(concat(state, num2bin(len, 8), Uint8Array.of(0x01)));
};

export const encodePqVaultTxOut = (out) => {
  if (!out.token) {
    return concat(
      num2bin(out.valueSatoshis, 8),
      Uint8Array.of(0x00),
      sha256(out.lockingBytecode),
    );
  }
  const capByte =
    out.token.nft?.capability === 'mutable'
      ? 0x01
      : out.token.nft?.capability === 'minting'
        ? 0x02
        : 0x00;
  const pad33Cat = concat(rev(out.token.category), Uint8Array.of(capByte));
  const comm = out.token.nft?.commitment ?? new Uint8Array();
  return concat(
    num2bin(out.valueSatoshis, 8),
    Uint8Array.of(0x01),
    num2bin(out.token.amount, 8),
    pad33Cat,
    sha256(comm),
    sha256(out.lockingBytecode),
  );
};

export const computePqvSighashParts = ({
  tx,
  sourceOutputs,
  inputIndex,
}) => {
  const inRecs = [];
  const prevRecs = [];
  for (let i = tx.inputs.length - 1; i >= 0; i--) {
    const inp = tx.inputs[i];
    inRecs.push(
      concat(
        rev(inp.outpointTransactionHash),
        num2bin(BigInt(inp.outpointIndex >>> 0), 5),
        num2bin(BigInt(inp.sequenceNumber >>> 0), 5),
      ),
    );
    prevRecs.push(encodePqVaultTxOut(sourceOutputs[i]));
  }
  const outRecs = [];
  for (let j = tx.outputs.length - 1; j >= 0; j--) {
    outRecs.push(encodePqVaultTxOut(tx.outputs[j]));
  }
  const inHash = s16Hash(1, inRecs);
  const prevoutHash = s16Hash(2, prevRecs);
  const outHash = s16Hash(3, outRecs);
  const curr = tx.inputs[inputIndex];
  const preimage = concat(
    PQV_SIGHASH_DOMAIN,
    num2bin(BigInt(tx.version | 0), 5),
    num2bin(BigInt(tx.locktime >>> 0), 5),
    num2bin(BigInt(inputIndex), 4),
    num2bin(BigInt(tx.inputs.length), 4),
    num2bin(BigInt(tx.outputs.length), 4),
    rev(curr.outpointTransactionHash),
    num2bin(BigInt(curr.outpointIndex >>> 0), 5),
    inHash,
    prevoutHash,
    outHash,
  );
  assert.equal(preimage.length, 163);
  return { inHash, prevoutHash, outHash, preimage, digest: sha256(preimage) };
};

export const computeSighashBuilderDigest = (params) =>
  computePqvSighashParts(params).digest;

/**
 * Enforces the Mode 2 CashTokens signer refusal rules before signing a
 * transaction with sighash_builder.
 */
export const validateMode2CashTokensPolicy = (
  { tx, sourceOutputs },
  { conservativeMutable = false } = {},
) => {
  const ftOnlyCategories = new Set();

  for (let j = 0; j < tx.outputs.length; j++) {
    const tok = tx.outputs[j].token;
    if (!tok) continue;
    const commLen = tok.nft?.commitment?.length ?? 0;
    if (tok.amount > 0n && tok.nft?.capability === 'none' && commLen === 0) {
      return {
        ok: false,
        reason: `Output ${j} combines FT > 0 with an empty-commitment immutable NFT; split across two outputs`,
      };
    }
    if (tok.amount > 0n && !tok.nft) {
      ftOnlyCategories.add(hex(tok.category));
    }
  }

  for (const catHex of ftOnlyCategories) {
    for (let i = 0; i < tx.inputs.length; i++) {
      const inp = tx.inputs[i];
      if (
        inp.outpointIndex === 0 &&
        hex(inp.outpointTransactionHash) === catHex
      ) {
        return {
          ok: false,
          reason: `Category ${catHex} has an FT-only output and genesis occurs at input ${i}`,
        };
      }
    }

    let mintingIn = 0;
    let mutableIn = 0;
    let mutableOut = 0;
    const immIn = new Map();
    const immOut = new Map();

    for (const src of sourceOutputs) {
      if (!src.token || hex(src.token.category) !== catHex || !src.token.nft) {
        continue;
      }
      const cap = src.token.nft.capability;
      if (cap === 'minting') mintingIn += 1;
      else if (cap === 'mutable') mutableIn += 1;
      else if (cap === 'none') {
        const k = hex(src.token.nft.commitment ?? new Uint8Array());
        immIn.set(k, (immIn.get(k) ?? 0) + 1);
      }
    }

    if (mintingIn > 0) {
      return {
        ok: false,
        reason: `Category ${catHex} has an FT-only output and an input supplies a minting NFT`,
      };
    }

    for (const out of tx.outputs) {
      if (!out.token || hex(out.token.category) !== catHex || !out.token.nft) {
        continue;
      }
      const cap = out.token.nft.capability;
      if (cap === 'mutable') mutableOut += 1;
      else if (cap === 'none') {
        const k = hex(out.token.nft.commitment ?? new Uint8Array());
        immOut.set(k, (immOut.get(k) ?? 0) + 1);
      }
    }

    if ((immIn.get('') ?? 0) > (immOut.get('') ?? 0)) {
      return {
        ok: false,
        reason: `Category ${catHex} has an FT-only output and I_in('') > I_out('')`,
      };
    }

    if (conservativeMutable && mutableIn > mutableOut) {
      return {
        ok: false,
        reason: `Category ${catHex} violates conservative M_in <= M_out check`,
      };
    }

    const allComms = new Set([...immIn.keys(), ...immOut.keys()]);
    let newlyMintedImmutables = 0;
    for (const k of allComms) {
      newlyMintedImmutables += Math.max(
        0,
        (immOut.get(k) ?? 0) - (immIn.get(k) ?? 0),
      );
    }
    if (mutableIn - mutableOut > newlyMintedImmutables) {
      return {
        ok: false,
        reason: `Category ${catHex} has spare mutable-NFT capacity across inputs`,
      };
    }
  }

  return { ok: true };
};
