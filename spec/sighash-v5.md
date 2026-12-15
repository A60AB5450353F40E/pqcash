# PQV-SH v5.0 — Zero-OP_CHECKSIG Transaction Digest Specification

Status: Specification Freeze (PQV-SH v5.0 / Vault v7.0, pending external verification)
Domain Tag: 'PQV-SH\x05\x00' (0x5051562d53480500)
Script Module: sighash_builder (270B, SHA256 = 0x248f0deb8fec9fbf8c8fac8fe5027d62eaf523ea844e74b832124c5fb653ac67)
Reference Implementation: ../src/sighash-pqv.mjs

## 1. Overview

`PQV-SH v5.0` defines a deterministic, full-transaction commitment digest computed purely via Bitcoin Cash native introspection opcodes (`CHIP-2021-02`) and `OP_SHA256`, executing zero `OP_CHECKSIG` or `OP_CHECKDATASIG` operations. It commits to transaction version, locktime, input/output counts, executing input index and outpoint, all input outpoints and sequence numbers, all spent UTXO values/locking scripts/CashTokens, and all output values/locking scripts/CashTokens. The digest domain (`'PQV-SH\x05\x00'`) is versioned independently of outer vault revisions (so v6.0 and v7.0 retain v5.0 byte-for-byte digest compatibility).

## 2. Primitive Encodings and Byte Order

### 2.1. Sign-Magnitude Little-Endian (`OP_NUM2BIN`)

All integer fields use Bitcoin Cash `OP_NUM2BIN(x, k)` encoding (little-endian magnitude with sign bit `0x80` in the most significant bit of byte `k - 1`):

- `LE4(x)` (`k = 4`): Exact unsigned little-endian for `0 <= x <= 2^31 - 1` (used for `inIdx`, `inCnt`, `outCnt`).
- `LE5(x)` (`k = 5`): Exact 5-byte unsigned little-endian (`u32le(x) || 0x00`) for all unsigned 32-bit wire fields `0 <= x <= 2^32 - 1` (`vout`, `sequenceNumber`, `locktime`, and positive `version`), and `u32le(|version|) || 0x80` if `tx.version` is negative signed `int32`.
- `LE8(x)` (`k = 8`): Exact 8-byte unsigned little-endian for `0 <= x <= 2^63 - 1` (satoshi values, fungible token amounts, and stream payload byte lengths).
- `LE32(x)` (`k = 32`): `<x> <32> OP_NUM2BIN` (32-byte stream initialization vector).

### 2.2. Hash and Category Byte Order

All 32-byte hashes (`txhash`, `category`) use **VM introspection byte order** (identical to raw serialized transaction wire order, i.e., reversed relative to big-endian block-explorer hex strings).

## 3. Domain-Separated `SHA256-S16` Streaming Accumulator

To minimize `BCH_2026_05` SHA-256 block iterations while keeping intermediate stack elements bounded (`<= 1,128` bytes), records are accumulated in chunks flushed at 16-block (`1,024B`) SHA-256 boundaries.

### 3.1. State Machine

Given stream identifier `ivNum in {1, 2, 3}` and an ordered sequence of byte records `R_0, R_1, ..., R_{m-1}` (where every `len(R_r) <= 982`):

1. **Initialize:**
    - `state = LE32(ivNum)` (32 bytes)
    - `payload_len = 0` (64-bit integer; excludes the 32-byte IV)
2. **Append record `R_r`:**
    - `state = state || R_r`
    - `payload_len = payload_len + len(R_r)`
    - If `len(state) > 1014`:
        - `prefix = state[0 .. 1014]` (first 1,014 bytes)
        - `rem = state[1014 .. len(state)]` (remaining `>= 1` bytes)
        - `state = SHA256(prefix || 0x00) || rem`
        *(Note: `1014 + 1 = 1015` bytes, which with 9-byte SHA-256 Merkle-Damgard padding equals `1024 = 16 * 64` bytes exact.)*
3. **Finalize:**
    - Return `SHA256(state || LE8(payload_len) || 0x01)`.
    *(Note: at finalization `len(state) <= 1014`, so `len(state) + 8 + 1 <= 1023` bytes; finalization never collides with the `0x00`-tagged internal flush domain.)*

Distinct 32-byte IVs (`1`, `2`, `3`), disjoint `0x00` (internal node) vs. `0x01` (finalization) domain suffixes, fixed/tagged record widths, and explicit `LE8(payload_len)` provide unambiguous stream framing and domain separation across streams. Computational binding relies on the collision and second-preimage resistance of SHA-256.

## 4. Stream Record Layouts

All three streams iterate in **reverse index order** (`inCnt - 1` down to `0`, and `outCnt - 1` down to `0`) matching the CashVM countdown loop.

### 4.1. Stream 1 — Input Wire Stream (`in_hash`, `ivNum = 1`)

For `i = inCnt - 1` down to `0`, append fixed **42-byte** record:

```text
in_rec(i) = outpoint_txhash(i) (32B) || LE5(outpoint_vout(i)) (5B) || LE5(nSequence(i)) (5B)
```

Total `payload_len = 42 * inCnt`.

### 4.2. Stream 2 — Spent Prevout Stream (`prevout_hash`, `ivNum = 2`)

For `i = inCnt - 1` down to `0`, inspect `cat = OP_UTXOTOKENCATEGORY(i)`:

- **BCH-only UTXO (`len(cat) == 0`), 41 bytes:**
    ```text
    prev_rec(i) = LE8(utxo_value(i)) (8B) || 0x00 (1B) || SHA256(utxo_bytecode(i)) (32B)
    ```
    *(Computed in Script as `OP_UTXOVALUE <9> OP_NUM2BIN || SHA256(bc)`, exact because `0 <= utxo_value < 2^63`.)*

- **Token-bearing UTXO (`len(cat) in {32, 33}`), 114 bytes:**
    ```text
    prev_rec(i) = LE8(utxo_value(i)) (8B)
               || 0x01 (1B)
               || LE8(utxo_token_amount(i)) (8B)
               || pad33(cat) (33B)
               || SHA256(utxo_token_commitment(i)) (32B)
               || SHA256(utxo_bytecode(i)) (32B)
    ```
    where `pad33(cat) = (cat || 0x00)[0..33]`:
    - Fungible-only or immutable NFT (`OP_UTXOTOKENCATEGORY` returns 32B `category_id`): `category_id (32B) || 0x00`.
    - Mutable NFT (`OP_UTXOTOKENCATEGORY` returns 33B `category_id || 0x01`): `category_id (32B) || 0x01`.
    - Minting NFT (`OP_UTXOTOKENCATEGORY` returns 33B `category_id || 0x02`): `category_id (32B) || 0x02`.

### 4.3. Stream 3 — Output Stream (`out_hash`, `ivNum = 3`)

For `j = outCnt - 1` down to `0`, append the identical **41-byte** (BCH-only) or **114-byte** (token-bearing) record constructed from `OP_OUTPUTTOKENCATEGORY(j)`, `OP_OUTPUTVALUE(j)`, `OP_OUTPUTTOKENAMOUNT(j)`, `OP_OUTPUTTOKENCOMMITMENT(j)`, and `OP_OUTPUTBYTECODE(j)`.

## 5. Final 163-Byte Preimage and Digest

Let `curr = OP_INPUTINDEX`. The final 32-byte commitment digest is:

```text
sighash_digest = SHA256(
    0x5051562d53480500                // 8B:  ASCII 'PQV-SH\x05\x00'
 || LE5(tx.version)                   // 5B:  OP_TXVERSION <5> OP_NUM2BIN
 || LE5(tx.locktime)                  // 5B:  OP_TXLOCKTIME <5> OP_NUM2BIN
 || LE4(curr)                         // 4B:  OP_INPUTINDEX <4> OP_NUM2BIN
 || LE4(inCnt)                        // 4B:  OP_TXINPUTCOUNT <4> OP_NUM2BIN
 || LE4(outCnt)                       // 4B:  OP_TXOUTPUTCOUNT <4> OP_NUM2BIN
 || outpoint_txhash(curr)             // 32B: OP_INPUTINDEX OP_OUTPOINTTXHASH
 || LE5(outpoint_vout(curr))          // 5B:  OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN
 || in_hash                           // 32B: Stream 1 digest
 || prevout_hash                      // 32B: Stream 2 digest
 || out_hash                          // 32B: Stream 3 digest
)                                     // Total preimage = 163 bytes (3 SHA-256 blocks)
```

### 5.1. Script Helper Registration

`sighash_builder` (270B, `(0 -> 1)`) registers three internal functions—`s16_flush` at `Fn <3>` (11B), `tok_in_prefix` at `Fn <4>` (32B), and `tok_out_prefix` at `Fn <5>` (30B)—and restores the altstack before returning `[sighash_digest]`.

## 6. Mandatory CashTokens Introspection Refusal Policy

### 6.1. Introspection Ambiguity Under `CHIP-2022-02`

Bitcoin Cash token introspection opcodes return identical values `(cat = category_id (32B), comm = "", tamt = A > 0)` for two distinct wire token prefixes:
1. A fungible-only token output/UTXO (`amount = A`, no NFT).
2. A combined output/UTXO holding `amount = A` PLUS an immutable NFT with an empty (`0`-byte) commitment.

`sighash_builder` evaluates identically on both wire representations. Preventing unauthorized attachment or burning of an empty-commitment immutable NFT on an FT-only output is therefore a **mandatory signer-side eligibility rule** (`validateMode2CashTokensPolicy` in `src/sighash-pqv.mjs`), distinct from Script digest computation.

### 6.2. Normative Signer Refusal Checklist

Before signing any transaction with `sighash_builder`:

0. **Output splitting rule:** Signers MUST refuse any transaction containing an output with `token.amount > 0` AND an empty-commitment immutable NFT (`capability == "none"`, `len(commitment) == 0`). Wallets MUST split the fungible tokens and the immutable NFT into two separate outputs.

For every token category `C` that appears in at least one FT-only output (`token.amount > 0` and no NFT):

1. **No genesis of `C`:** Refuse if any input `i` has `outpoint_vout(i) == 0` and `outpoint_txhash(i) == C`.
2. **No minting NFT of `C`:** Refuse if any spent UTXO carries a minting NFT (`capability == "minting"`) of category `C`.
3. **No unpreserved empty-commitment immutable NFTs of `C`:** Let `I_in(X)` and `I_out(X)` count immutable NFTs of category `C` with commitment `X` in spent UTXOs and outputs respectively (counting any unsplit incoming `FT > 0` + empty-commitment immutable UTXO in `I_in("")`). Refuse if `I_in("") > I_out("")`.
4. **No spare mutable-NFT capacity in `C`:** Let `M_in` and `M_out` count mutable NFTs of category `C` in spent UTXOs and outputs. Refuse if:
    ```text
    M_in - M_out > sum_X max(0, I_out(X) - I_in(X))
    ```
    (or conservatively refuse whenever `M_in > M_out`). This blocks burning a mutable NFT or downgrading a mutable NFT into `I_out(X)` while diverting a burned immutable `I_in(X)` (or `I_in("")`) onto an FT-only output.

*(Mode 1 `cs_cds_sighash` with `SIGHASH_UTXOS` (`0x61`) commits to raw serialized `0xef` token prefixes and is unaffected by this introspection ambiguity.)*
