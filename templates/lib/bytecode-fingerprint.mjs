// Derives a Smart Contract Bytecode Pattern & SHA-256 Fingerprint per:
// "Smart Contract Fingerprinting: A Method for Pattern Recognition and Analysis in Bitcoin Cash"
// (bitcoincashautist, 2024-12-01).
import { binToHex, sha256 } from '@bitauth/libauth';

const encodePushCount = (count) => {
  if (count >= 1 && count <= 16) return [0x50 + count];
  const bytes = [];
  let n = count;
  while (n > 0) {
    bytes.push(n & 0xff);
    n = Math.floor(n / 256);
  }
  if (bytes[bytes.length - 1] & 0x80) bytes.push(0x00);
  return [bytes.length, ...bytes];
};

/**
 * Normalizes BCH Script bytecode by replacing each run of consecutive data push
 * operations (OP_0, 0x01..0x4e, OP_1NEGATE, OP_1..OP_16) with a single
 * minimal-encoded push of the run length, while preserving extracted push data.
 */
export const extractBytecodePattern = (bytecode) => {
  const pattern = [];
  const data = [];
  let pushCount = 0;

  const flushPushes = () => {
    if (pushCount > 0) {
      pattern.push(...encodePushCount(pushCount));
      pushCount = 0;
    }
  };

  for (let i = 0; i < bytecode.length; ) {
    const op = bytecode[i];

    if (op === 0x00) {
      data.push(new Uint8Array(0));
      pushCount += 1;
      i += 1;
    } else if (op >= 0x01 && op <= 0x4b) {
      if (i + 1 + op > bytecode.length) {
        throw new Error(
          `Truncated data push (0x${op.toString(16)}) at offset ${i}`,
        );
      }
      data.push(bytecode.slice(i + 1, i + 1 + op));
      pushCount += 1;
      i += 1 + op;
    } else if (op === 0x4c) {
      if (i + 2 > bytecode.length) {
        throw new Error(`Truncated OP_PUSHDATA1 length at offset ${i}`);
      }
      const len = bytecode[i + 1];
      if (i + 2 + len > bytecode.length) {
        throw new Error(`Truncated OP_PUSHDATA1 payload at offset ${i}`);
      }
      data.push(bytecode.slice(i + 2, i + 2 + len));
      pushCount += 1;
      i += 2 + len;
    } else if (op === 0x4d) {
      if (i + 3 > bytecode.length) {
        throw new Error(`Truncated OP_PUSHDATA2 length at offset ${i}`);
      }
      const len = bytecode[i + 1] | (bytecode[i + 2] << 8);
      if (i + 3 + len > bytecode.length) {
        throw new Error(`Truncated OP_PUSHDATA2 payload at offset ${i}`);
      }
      data.push(bytecode.slice(i + 3, i + 3 + len));
      pushCount += 1;
      i += 3 + len;
    } else if (op === 0x4e) {
      if (i + 5 > bytecode.length) {
        throw new Error(`Truncated OP_PUSHDATA4 length at offset ${i}`);
      }
      const len =
        (bytecode[i + 1] |
          (bytecode[i + 2] << 8) |
          (bytecode[i + 3] << 16) |
          (bytecode[i + 4] << 24)) >>>
        0;
      if (i + 5 + len > bytecode.length) {
        throw new Error(`Truncated OP_PUSHDATA4 payload at offset ${i}`);
      }
      data.push(bytecode.slice(i + 5, i + 5 + len));
      pushCount += 1;
      i += 5 + len;
    } else if (op === 0x4f) {
      data.push(Uint8Array.of(0x81));
      pushCount += 1;
      i += 1;
    } else if (op >= 0x51 && op <= 0x60) {
      data.push(Uint8Array.of(op - 0x50));
      pushCount += 1;
      i += 1;
    } else {
      flushPushes();
      pattern.push(op);
      i += 1;
    }
  }

  flushPushes();
  return { pattern: Uint8Array.from(pattern), data };
};

/**
 * Computes the normalized bytecode pattern and 32-byte SHA-256 fingerprint.
 */
export const fingerprintBytecode = (bytecode) => {
  const { pattern, data } = extractBytecodePattern(bytecode);
  const hash = sha256.hash(pattern);
  return {
    fingerprint: binToHex(hash),
    pattern: binToHex(pattern),
    data: data.map((item) => binToHex(item)),
  };
};
