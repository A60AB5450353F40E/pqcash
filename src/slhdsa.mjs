import assert from 'node:assert/strict';
import { slh_dsa_sha2_128s } from '@noble/post-quantum/slh-dsa.js';
import { concat, num2bin, rev, sha256 } from './encoding.mjs';

export const SLHDSA_128S_SCHEME_TAG = 0x08;
export const SLHDSA_128S_NATIVE_PK_LEN = 32;
export const SLHDSA_128S_PK_LEN = 33; // CHIP-2026-06: 0x08 || PK.seed(16) || PK.root(16)
export const SLHDSA_128S_SIG_LEN = 7856;
export const SLHDSA_128S_MEAN_HASH_ITERS = 4316;

export const tagSlhdsaPk = (nativePk) => {
  assert.equal(nativePk.length, SLHDSA_128S_NATIVE_PK_LEN);
  return concat(Uint8Array.of(SLHDSA_128S_SCHEME_TAG), nativePk);
};

let slhMsgFirst = null;

export const slhKeygenFromSeed48 = (seed48) => {
  assert.equal(seed48.length, 48, 'SLH-DSA-128s keygen requires a 48B seed');
  return slh_dsa_sha2_128s.keygen(seed48);
};

export const slhDeterministicKeygen = (seedTag) =>
  slhKeygenFromSeed48(
    concat(
      sha256(Uint8Array.of(0x51, seedTag & 0xff, (seedTag >> 8) & 0xff)),
      sha256(
        Uint8Array.of(0x52, seedTag & 0xff, (seedTag >> 8) & 0xff),
      ).subarray(0, 16),
    ),
  );

export const slhSign = (secretKey, msg) => {
  if (slhMsgFirst === null) {
    try {
      const sig = slh_dsa_sha2_128s.sign(msg, secretKey);
      if (sig instanceof Uint8Array && sig.length === SLHDSA_128S_SIG_LEN) {
        slhMsgFirst = true;
        return sig;
      }
    } catch {
      // Fallback to pre-v0.5 (secretKey, msg) argument order
    }
    slhMsgFirst = false;
  }
  return slhMsgFirst
    ? slh_dsa_sha2_128s.sign(msg, secretKey)
    : slh_dsa_sha2_128s.sign(secretKey, msg);
};

export const bindOutpoint = (spendScript, tx, inputIndex) => {
  const curr = tx.inputs[inputIndex];
  const msg = concat(
    sha256(spendScript),
    rev(curr.outpointTransactionHash),
    num2bin(BigInt(curr.outpointIndex >>> 0), 5),
  );
  assert.equal(msg.length, 69);
  return msg;
};

export const MOCK_PQ_CDS_SCRIPT = `
  OP_ROT OP_SIZE OP_DUP OP_IF
    <32> OP_GREATERTHANOREQUAL OP_VERIFY
    <32> OP_SPLIT OP_DROP
    OP_SWAP OP_SIZE <33> OP_NUMEQUALVERIFY
    OP_DUP <1> OP_SPLIT OP_DROP <0x08> OP_EQUALVERIFY
    OP_ROT OP_CAT OP_SHA256 OP_EQUALVERIFY <1>
  OP_ELSE
    OP_2DROP OP_2DROP <0>
  OP_ENDIF
`;

export const mockPqSign = (pqPk, msg, totalLen = SLHDSA_128S_SIG_LEN) =>
  concat(sha256(concat(pqPk, msg)), new Uint8Array(totalLen - 32));
