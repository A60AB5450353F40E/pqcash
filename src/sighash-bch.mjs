import {
  compactSize,
  compactSizeBig,
  concat,
  hash256,
  rev,
  sha256,
  u32le,
  u64le,
} from './encoding.mjs';

const CAPABILITY_BITS = { none: 0, mutable: 1, minting: 2 };

export const encodeTokenPrefix = (token) => {
  if (!token) return new Uint8Array();
  const cap = token.nft ? CAPABILITY_BITS[token.nft.capability] : 0;
  if (cap === undefined) {
    throw new Error(`Unknown NFT capability: ${token.nft?.capability}`);
  }
  const hasAmt = token.amount > 0n;
  const hasNft = token.nft !== undefined;
  const comm = token.nft?.commitment ?? new Uint8Array();
  const hasComm = hasNft && comm.length > 0;
  const bitfield =
    (hasComm ? 0x40 : 0) |
    (hasNft ? 0x20 : 0) |
    (hasAmt ? 0x10 : 0) |
    cap;
  return concat(
    Uint8Array.of(0xef),
    rev(token.category),
    Uint8Array.of(bitfield),
    ...(hasComm ? [compactSize(comm.length), comm] : []),
    ...(hasAmt ? [compactSizeBig(token.amount)] : []),
  );
};

export const encodeTxOut = (out) => {
  const scriptWithPrefix = concat(
    encodeTokenPrefix(out.token),
    out.lockingBytecode,
  );
  return concat(
    u64le(out.valueSatoshis),
    compactSize(scriptWithPrefix.length),
    scriptWithPrefix,
  );
};

export const buildBchSighashPreimage = ({
  tx,
  sourceOutputs,
  inputIndex,
  scriptCode,
  ht,
}) => {
  const base = ht & 0x1f;
  const anyoneCanPay = (ht & 0x80) !== 0;
  const utxos = (ht & 0x20) !== 0;
  const zero32 = new Uint8Array(32);

  const hashPrevouts = anyoneCanPay
    ? zero32
    : hash256(
        concat(
          ...tx.inputs.map((inp) =>
            concat(rev(inp.outpointTransactionHash), u32le(inp.outpointIndex)),
          ),
        ),
      );

  const hashUtxos = utxos
    ? hash256(concat(...sourceOutputs.map(encodeTxOut)))
    : new Uint8Array();

  const hashSequence =
    anyoneCanPay || base === 2 || base === 3
      ? zero32
      : hash256(concat(...tx.inputs.map((inp) => u32le(inp.sequenceNumber))));

  let hashOutputs = zero32;
  if (base !== 2 && base !== 3) {
    hashOutputs = hash256(concat(...tx.outputs.map(encodeTxOut)));
  } else if (base === 3 && inputIndex < tx.outputs.length) {
    hashOutputs = hash256(encodeTxOut(tx.outputs[inputIndex]));
  }

  const curr = tx.inputs[inputIndex];
  return concat(
    u32le(tx.version),
    hashPrevouts,
    hashUtxos,
    hashSequence,
    rev(curr.outpointTransactionHash),
    u32le(curr.outpointIndex),
    encodeTokenPrefix(sourceOutputs[inputIndex].token),
    compactSize(scriptCode.length),
    scriptCode,
    u64le(sourceOutputs[inputIndex].valueSatoshis),
    u32le(curr.sequenceNumber),
    hashOutputs,
    u32le(tx.locktime),
    u32le(ht),
  );
};

export const computeBchSighashMid = (params) =>
  sha256(buildBchSighashPreimage(params));
