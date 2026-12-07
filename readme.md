**Hybrid Post-Quantum Signatures in Bitcoin Cash Script (Schnorr-secp256k1 + SLH-DSA-SHA2-128s)**

    Author: bitcoincashautist, mainnet_pat
    Last Edit Date: 2026-12-07 (revision 2.0)

**Abstract.** Post-quantum (PQ) signature proposals for Bitcoin-derived networks generally assume that native opcode support via consensus hard fork is a prerequisite, because stateless hash-based schemes require thousands of hash evaluations per spend. While consensus proposals such as CHIP-2026-06 offer the cleanest long-term path for native verification and Double-Spend Proof (DSP) coverage, Bitcoin Cash's May 2025 and May 2026 virtual machine upgrades make a complete FIPS 205 Pure SLH-DSA-SHA2-128s verifier executable in pure BCH Script today, with no consensus change.

Building on `mainnet_pat`'s first mainnet SPHINCS+ contract—which verified atomic SLH-DSA signatures over an introspection-constructed sighash—we present a modular, DSProof-ready, non-malleable hybrid `Schnorr-secp256k1 + SLH-DSA-SHA2-128s` verifier with byte-for-byte wire parity with CHIP-2026-06 v0.2. Four design choices bring the verifier comfortably inside consensus limits while making it composable across arbitrary contracts: runtime meta-programming of the WOTS+ hash-chain dispatch table via `OP_DEFINE` paired with non-malleable VM-budget padding, AND-composed hybrid authentication, sighash *verification* rather than *construction* via `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` over a strictly 64-byte BCH Schnorr signature, and a standardized 4-part `P2SH32` template separating a 12-byte self-pinning preamble, a 6-byte filler check, per-UTXO key and initialization push, and a static, `'SLH'`-namespaced (`0x534c4800..0x534c4811`) 676-byte `verifier_body` factored into a 61-byte `hybrid_prefix` and a reusable 615-byte `slhdsa_cds_body`. Both modules expose a clean `OP_CHECKDATASIG`-style `(4 -> 1)` API with strict `NULLFAIL` semantics, a one-time `init` flag, and a single universal `SHA256` across all UTXOs and contracts—supporting all BCH sighash flags, external sighash gating via `OP_OVER`, MAST-style lazy loading via `OP_DEFINE`, standalone pure-SLH-DSA contracts, and 128-bit post-quantum binding soundness in the Quantum Random Oracle Model for SHA-256.

**Keywords:** Blockchain · Post-Quantum Cryptography · SLH-DSA · SPHINCS+ · Hybrid Signatures · Schnorr · DSProofs · Bitcoin Cash Script.

## Introduction

Bitcoin Cash secures funds with elliptic-curve signatures over secp256k1, whose discrete-logarithm assumption falls to Shor's algorithm on a sufficiently large fault-tolerant quantum computer[\[1\]](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf). Consensus proposals such as CHIP-2026-06[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) address this by overloading `OP_CHECKSIG` with a scheme registry and vendored C verifiers. Until such an upgrade activates—or for covenant protocols that want quantum-resistant authorization without waiting on consensus changes—users and contract authors need a construction that executes on mainnet today.

Pure-Script emulation of post-quantum signatures was long regarded as infeasible under Bitcoin Script limits. Leading lattice schemes (ML-DSA, FN-DSA) hash with SHAKE-256 (SHA-3), which Script lacks, while stateless hash-based schemes (FIPS 205 SLH-DSA / SPHINCS+[\[3\]](https://csrc.nist.gov/pubs/fips/205/final)) require roughly 2,100 SHA-256 invocations per spend. Two consecutive BCH VM upgrades removed those barriers: targeted VM limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) and 10,000-byte integers[\[5\]](https://github.com/bitjson/bch-bigint/) in May 2025 lifted the 520-byte element cap to 10,000 bytes and scaled hash-iteration and operation-cost budgets with unlocking length; bounded loops[\[6\]](https://github.com/bitjson/bch-loops), functions[\[7\]](https://github.com/bitjson/bch-functions), bitwise operations[\[8\]](https://github.com/bitjson/bch-bitwise), and P2S standardness[\[9\]](https://github.com/bitjson/bch-p2s) in May 2026 supplied compact iteration, subroutines, and standard relay up to the 10,000-byte unlocking ceiling.

This construction evolved in six stages:

1. **First mainnet SPHINCS+ verifier (`mainnet_pat`).** Demonstrated that FIPS 205 SLH-DSA-SHA2-128s verifies inside `BCH_2026_05` consensus limits as an atomic (non-hybrid) contract, using native introspection opcodes[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) to rebuild the transaction sighash preimage on-chain for a fixed sighash flag (`0x61`).
2. **Meta-programmed WOTS+ function table and non-malleable budget padding.** Replaced runtime inner loops and static chain unrolling with a compact startup loop that dynamically synthesizes WOTS+ chain functions via `OP_DEFINE`, and generated multi-byte zero literals via `OP_NUM2BIN`. Because shrinking the verifier reduced total unlocking length below the `hashDigestIterations` threshold, a 1,024-byte zero filler is pushed in `input_0` and strictly verified via `<0> <1024> OP_NUM2BIN OP_EQUALVERIFY`—buying the required VM hash budget without exposing malleability or bloating `redeemScript` (saving 48 `hashDigestIterations` across `P2SH32`, `[0]`, and `OP_CHECKSIGVERIFY`).
3. **Hybridization (`secp256k1 + SLH-DSA`).** Adopted CHIP-2026-06's AND-composed compound key and compound signature layout so that breaking either secp256k1 (via a quantum computer) or SLH-DSA (via a young wallet signer bug or cryptanalytic advance) alone cannot steal funds.
4. **CS + CDS sighash verification and 1-bit malleability removal.** Replaced on-chain sighash *construction* with sighash *verification* by checking the exact same 64-byte BCH Schnorr signature under both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` against a 32-byte mid-hash `mid = SHA256(preimage)`. Strictly enforcing the 64-byte Schnorr prefix (`<0x40>`) closed ECDSA's 1-bit `R_y` sign-flip gap, eliminated introspection from the cryptographic core, and restored native support for every valid BCH sighash flag.
5. **DSProof self-pinning and modular `verifier_body` (`v1`).** Refactored the standalone script into a 4-part `P2SH32` standard template featuring a 12-byte `OP_ACTIVEBYTECODE` self-pinning preamble for unambiguous Double-Spend Proof induction and a single constant `SHA256(verifier_body)` across all UTXOs.
6. **Two-layer `OP_CHECKDATASIG`-style API, strict `NULLFAIL`, `init` flag, and hot-loop optimization (`v2`).** Decoupled key authentication from the verifier (putting raw 66-byte `compound_pk` directly in standalone `prevout_0` segment `[2]`), split `verifier_body` cleanly into `hybrid_prefix` (61B) + standalone-reusable `slhdsa_cds_body` (615B) under the `'SLH'` (`0x534c48`) namespace, added strict `NULLFAIL` empty-signature soft-fail (`"" -> 0`, non-empty invalid -> abort) plus an explicit `init` boolean for future multi-invocation reuse, and hoisted constant ADRS padding, WOTS+ prefix consumption, and backward `OP_RSHIFTBIN` WOTS+ checksumming to save ~233k `opCost` per spend.

## Comparison With Native Opcode Overloading (CHIP-2026-06)

This script and CHIP-2026-06 v0.2[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) are complementary rather than competing: both verify the exact same `secp256k1 + FIPS 205 Pure SLH-DSA-SHA2-128s` compound wire format (`0x08` dispatch byte, `0x40`-framed 64-byte Schnorr leg, 7,856-byte SLH-DSA leg, single trailing sighash byte). Neither locks users into a single commitment width: CHIP-2026-06 supports `P2PKH20`, `P2PKH32`, `P2SH20`, and `P2SH32`, while this script defaults to `P2SH32` (128-bit PQ pre-spend security) and can also be wrapped in `P2SH20` (~80-bit Grover preimage resistance) if compact legacy addresses are preferred (replacing segment `[0]` with `<0xa914> OP_ACTIVEBYTECODE OP_HASH160 <0x87> OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY` or omitting `[0]` if no DSProof support is needed).

| Property | This Script (v2, BCH_2026_05) | CHIP-2026-06 v0.2 (Native Overload) |
| --- | --- | --- |
| Consensus change required | None (deployable today) | Hard fork (Upgrade 13, tentative 2028) |
| Output / commitment options | P2SH32 (default, 128-bit PQ) or P2SH20 (~80-bit PQ) | P2PKH20, P2PKH32, P2SH20, or P2SH32 |
| Wire format parity | Exact (0x08 tag, 66B pk, 7,922B sig) | Exact (0x08 tag, 66B pk, 7,922B sig) |
| Single-input unlock size | 9,750 bytes | ~7,992 bytes (P2PKH) |
| Supported sighash flags | All BCH flags | All BCH flags |
| Double-Spend Proof (DSP) | Ready via 12B P2SH32 self-pinning (needs node policy) | Native P2PKH20 via existing opaque-blob wire |
| Validation cost model | ~4,363 SHA-256 iters, ~6.99M opCost (standard CashVM) | Native C verifier (sigcheck cost = 33) |
| Tail VM-limit retry risk | <0.1% (reroll via opt_rand) | None (worst-case sigcheck calibrated) |
| Custom contract composability | Drop-in (~1,283B room) or MAST via OP_DEFINE; strict NULLFAIL | Native OP_CHECKSIG / OP_CHECKDATASIG |

For long-horizon cold storage and quantum-resistant covenants today, the Script verifier removes consensus wait time at a ~1.76 KB per-spend overhead. Once CHIP-2026-06 activates, wallets holding the exact same hybrid keypairs migrate directly to native `OP_CHECKSIG` spends.

## Dependencies

Required by the verifier on `BCH_2026_05`:

| Capability | Since | Role |
| --- | --- | --- |
| OP_CHECKDATASIGVERIFY[\[11\]](https://documentation.cash/protocol/forks/op_checkdatasig.html) | 2018 | Binds Schnorr signature to SHA256(mid) = M (hybrid_prefix only) |
| BCH Schnorr signatures[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) | 2019 | Unique nonce point R' via Jacobi symbol on R'.y (hybrid_prefix only) |
| Native introspection[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) | 2022 | P2SH32 self-pinning preamble [0] only (OP_ACTIVEBYTECODE, OP_INPUTINDEX, OP_UTXOBYTECODE); absent from verifier_body |
| P2SH32[\[13\]](https://cashtokens.org/docs/spec/chip) | 2023 | 128-bit PQ script-hash lock (P2SH20 optional for ~80-bit PQ) |
| Targeted VM limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) | 2025 | 10,000-byte element limit; length-scaled hash/opCost budgets |
| 10,000-byte integers[\[5\]](https://github.com/bitjson/bch-bigint/) | 2025 | 168-bit md and 144-bit WOTS+ nibble packing |
| Bounded loops[\[6\]](https://github.com/bitjson/bch-loops) | 2026 | WOTS+ table synthesis, FORS (14), XMSS (7), Merkle walks |
| Functions (OP_DEFINE/OP_INVOKE)[\[7\]](https://github.com/bitjson/bch-functions) | 2026 | Dynamic WOTS+ dispatch (0x534c4800..0f), fn_merkle (0x534c4810), fn_wots_pk (0x534c4811) |
| Bitwise operations[\[8\]](https://github.com/bitjson/bch-bitwise) | 2026 | OP_AND bitmasking, OP_RSHIFTBIN, and OP_LSHIFTNUM / OP_RSHIFTNUM |
| P2S standardness[\[9\]](https://github.com/bitjson/bch-p2s) | 2026 | Lifts 1,650-byte unlocking standardness cap to 10,000 bytes |

Note the clean layering: `slhdsa_cds_body` uses **zero** secp256k1, `OP_CHECKSIG`, or introspection opcodes; `hybrid_prefix` adds only `OP_CHECKSIGVERIFY` + `OP_CHECKDATASIGVERIFY` (zero introspection); and introspection appears exclusively in the 12-byte `[0]` self-pinning preamble of the standalone `P2SH32` template.

## The Standardized 4-Part P2SH32 Template and Verifier Primitives

The reference Libauth / Bitauth IDE `v2` templates live in `templates/` (and can be opened directly in Bitauth IDE via the convenience links below):

- **Blank template:** [templates/hybrid-schnorr-slhdsa-128s.template.json](templates/hybrid-schnorr-slhdsa-128s.template.json) ([Open in Bitauth IDE](https://ide.bitauth.com/import-gist/1969b89821db41e95e9b5fa30c01c9e9))
- **Mainnet spend vector ([TX `db797e72...4da9`](https://bchexplorer.cash/tx/db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9)):** [templates/hybrid-schnorr-slhdsa-128s.mainnet-db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9.json](templates/hybrid-schnorr-slhdsa-128s.mainnet-db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9.json) ([Open in Bitauth IDE](https://ide.bitauth.com/import-gist/cc30cc17cb8a840df38c71387b6c6445); `BCH_2026_05` measured: `L = 9,750B`, `opCost = 7,220,749 / 7,832,800`, `hashDigestIterations = 4,643 / 4,895`, `sigChecks = 2 / 227`)
- **Verification & metrics script:** [templates/check-metrics.mjs](templates/check-metrics.mjs) (verifies `BCH_2026_05` execution, both canonical `SHA256` digests, and VM budget metrics via `@bitauth/libauth`)
- **Canonical `SHA256(slhdsa_cds_body)` (615B):** `0xbc31404b310b63c943049575a2aad7d1f9ef6244f2c6043f11f6be3a486db9a7`
- **Canonical `SHA256(verifier_body)` (676B = 61B `hybrid_prefix` || 615B `slhdsa_cds_body`):** `0xf6cf22943958412df93e81d9b1b30fa3589830dd71cbbad912c6f257894ac8e0`

### Standardized 4-Part `prevout_0` Structure

To make the standalone `P2SH32` output trivially recognizable by wallets, indexers, and future DSProof relays without re-parsing the cryptographic body, `prevout_0` is partitioned into four fixed segments totaling 762 bytes:

```text
// [0] P2SH32 self-pinning preamble (12B): bind signed redeemScript to exact UTXO locking bytecode
<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT
OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY

// [1] Non-malleable VM budget padding check (6B): verifies 1,024 zero-byte filler from input_0
<0> <1024> OP_NUM2BIN OP_EQUALVERIFY

// [2] Per-UTXO compound public key (67B push) and table init flag (1B)
</* compound pubkey (66B) */>
<1>

// [3] Static, auditable verifier body (676B = 61B hybrid_prefix || 615B slhdsa_cds_body)
//     SHA256 = 0xf6cf22943958412df93e81d9b1b30fa3589830dd71cbbad912c6f257894ac8e0
verifier_body
```

| Segment | Serialized Size | Variability | Purpose |
| --- | --- | --- | --- |
| [0] Self-pinning preamble | 12 bytes | Constant | Cryptographically binds signed scriptCode to exact UTXO P2SH32 locking bytecode |
| [1] VM budget padding check | 6 bytes | Constant (tunable F) | Enforces non-malleable 1,024-byte zero filler pushed by input_0 without bloating redeemScript |
| [2] Key & init push | 68 bytes | Per-UTXO (66B key) | Pushes 66-byte compound_pk (0x42 + 66B) and <1> init flag (0x51) onto stack |
| [3] verifier_body | 676 bytes | Constant | Pure (4 -> 1) strict-NULLFAIL hybrid verifier (SHA256 0xf6cf2294...c8e0) |

Embedding the raw 66-byte `compound_pk` directly in `[2]` preserves full 128-bit post-quantum pre-spend key hiding (via `P2SH32`'s `HASH256(redeemScript)`), mirrors `OP_CHECKSIG`'s API by decoupling key authentication from `verifier_body`, eliminates `OP_HASH256(compound_pk)` on spend, and lets DSProof validators read `compound_pk` straight out of `redeemScript`.

### Why Segment `[0]` Hardens P2SH32 for Double-Spend Proofs

In Bitcoin Cash's sighash algorithm, `OP_CHECKSIG` commits to `scriptCode` (the executed redeemScript) rather than the UTXO's `scriptPubKey` unless `SIGHASH_UTXOS` (`0x20`) is set. While a full node validating a DSProof looks up `txOut` from its UTXO/mempool view and can check `txOut.scriptPubKey` directly as a matter of relay policy, nothing in consensus prevents an arbitrary `redeemScript` from being reused inside a `P2SH20` downgrade, a bare script, or a larger multi-branch script truncated by `OP_CODESEPARATOR`—nor can a verifier inspecting `(tx1_sig, tx2_sig, redeemScript)` deduce the locking template from the signed `scriptCode` alone.

Placing `[0]` as the **very first instruction** of `prevout_0` adds consensus-level `scriptCode`-to-`scriptPubKey` pinning on top of node policy checks:

1. **Exact `scriptCode` identity:** Because no `OP_CODESEPARATOR` precedes `[0]` and none appears before `OP_CHECKSIGVERIFY` in `[3]`, `OP_ACTIVEBYTECODE` returns the exact full `redeemScript` that `OP_CHECKSIGVERIFY` signs as `scriptCode`.
2. **Consensus-enforced `P2SH32` binding:** Constructing `0xaa20 || HASH256(redeemScript) || 0x87` and asserting equality with `OP_INPUTINDEX OP_UTXOBYTECODE` guarantees at consensus time that any valid signature over `prevout_0` can only spend that exact standalone `P2SH32` lock—even without `SIGHASH_UTXOS`—ruling out bare-script execution, `P2SH20` downgrades, or `OP_CODESEPARATOR`-prefix embedding. (Because `OP_UTXOBYTECODE` excludes any CashTokens prefix, `[0]` works identically on token-bearing UTXOs.)
3. **Simple node policy matching:** Because segments `[0]`, `[1]`, `<1>`, and `[3]` are fixed byte sequences (matchable by prefix and constant `SHA256(verifier_body)`), a full node extending DSProof policy to this canonical template can match `txOut.scriptPubKey == P2SH32(HASH256(redeemScript))`, read `compound_pk` directly from `[2]`, confirm single-signer canonical structure without running general VM script execution, and validate conflicting signatures directly.

This supports a two-phase DSProof relay upgrade path:

- **Pre-quantum (compact Schnorr-only DSP):** Following BCHN's existing mempool-assisted DSP model—which looks up the spent `txOut` from the UTXO set / mempool and recovers the spender's public key from one conflicting `spendingTx` in `mempool.mapNextTx`—a node already has `redeemScript` (pinned to `txOut.scriptPubKey` by `P2SH32` and `[0]`) and `compound_pk` (embedded directly in `[2]`), so the DSP message only needs to carry the 65-byte `secp_sig || ht` per spender, matching P2PKH compactness. Alternatively, because `[0]`, `[1]`, `<1>`, and `[3]` are fixed constants, a wire format carrying the 66-byte `compound_pk` once per proof can reconstruct the exact 762-byte `redeemScript` and validate directly against `txOut` without requiring `spendingTx` in the mempool.
- **Post-quantum (full hybrid DSP):** Once a quantum adversary can derive `secp_sk` within mempool propagation time, a Schnorr-only DSP validator could be griefed with false-positive proofs over arbitrary consensus-invalid conflicting spends (carrying forged Schnorr signatures without a valid `slhdsa_sig`). At that point, DSP messages must additionally carry the 7,856-byte `slhdsa_sig` leg per spender (`mid` is omitted because the validator computes the sighash digest from the transaction preimage fields), verify both legs, and require differing sighash digests (`M_1 ≠ M_2`).

*(Note: current mainnet node relay policy covers P2PKH spends only—already supporting token-bearing UTXOs via local `txOut.tokenDataPtr` lookup—while rejecting `SIGHASH_UTXOS` because the 2020-09-20 `dsproof-beta` wire format lacks `hashUtxos`. Recognizing this canonical `P2SH32` template in node policy lets a validator verify `HASH256(redeemScript)` against `txOut.scriptPubKey`, read `compound_pk` directly from `[2]`, and check both spenders' signatures via `DSPSignatureChecker`—and adding `hashUtxos` on the wire extends coverage to `SIGHASH_UTXOS` spends.)*

### Unlocking Stack and Wire Format

On entry to `prevout_0`, the unlocking script (`input_0`) pushes three items onto the main stack, bottom to top: `[compound_sig, mid, filler]`. Segment `[0]` leaves the stack unchanged, segment `[1]` verifies and pops `filler`, and segment `[2]` pushes `compound_pk` and `<1>` (`init`)—handing `verifier_body` the exact `OP_CHECKDATASIG`-style 4-item stack `[compound_sig, mid, compound_pk, init]`.

| Element | Length (Bytes) | Layout | Role |
| --- | --- | --- | --- |
| compound_sig | 7,922 (or 0) | 0x40 \|\| secp_sig (64B) \|\| slhdsa_sig (7,856B) \|\| ht (1B) | Hybrid signature and sighash flag (or "" for NULLFAIL false) |
| mid | 32 | SHA256(sighash_preimage) | First SHA-256 pass of BCH double-SHA256 sighash |
| filler | 1,024 | 0x00 * 1,024 (verified & popped by [1]) | Non-malleable VM hashDigestIterations padding |
| compound_pk (pushed by [2]) | 66 | secp_pk (33B) \|\| 0x08 \|\| slhdsa_pk (32B) | Compressed secp256k1 key, 0x08 tag, SLH-DSA key |
| init (pushed by [2]) | 1 (OP_1 / OP_0) | Boolean (<1> first call, <0> subsequent calls) | Controls one-time registration of 'SLH' || 0x00..0x11 |

Both `compound_sig` and `compound_pk` match CHIP-2026-06 v0.2 byte for byte (`0x08` = `SLH-DSA-SHA2-128s`, bare fixed-length keys in canonical ascending order `secp256k1 < SLH-DSA-SHA2-128s`, framed variable-length secp leg `0x40 || 64B Schnorr`, bare 7,856-byte SLH-DSA leg, single trailing `ht`). The SLH-DSA leg follows FIPS 205 Pure SLH-DSA-SHA2-128s[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) (Algorithm 24, `ctx = ""`, `n=16, h=63, d=7, h'=9, a=12, k=14, w=16, m=30`):

- `slhdsa_pk` (32 bytes): `PK.seed (16B) || PK.root (16B)`.
- `slhdsa_sig` (7,856 bytes): `R (16B) || SIG_FORS (2,912B) || SIG_HT (4,928B)`.
    - `SIG_FORS`: 14 trees × (16-byte secret leaf + 192-byte height-12 auth path) = 2,912 bytes.
    - `SIG_HT`: 7 layers × (560-byte WOTS+ signature + 144-byte height-9 XMSS auth path) = 4,928 bytes.
- `ht` (1 byte): Any valid BCH sighash flag (`SIGHASH_FORKID` mandatory by consensus; `ALL`/`NONE`/`SINGLE`, `ANYONECANPAY`, and `SIGHASH_UTXOS` all work natively).

### Two-Layer Execution Pipeline (`hybrid_prefix || slhdsa_cds_body`)

`verifier_body` is the direct concatenation of two independently auditable modules:

1. **`hybrid_prefix` (`61B`, `(4 -> 4)` adapter: `[compound_sig, mid, compound_pk, init] -> [slhdsa_sig, M, slhdsa_pk, init]`).** Stashes `init` on the altstack and checks `OP_ROT OP_SIZE OP_IF` (avoiding copying the 7.9 KB signature). If `compound_sig` is non-empty, it enforces length prefix `0x40` (64-byte Schnorr), exact `7,857`-byte remainder (`7,856B` SLH-DSA + `1B` `ht`), exact `66`-byte `compound_pk` with dispatch byte `0x08`, and exact `32`-byte `mid`; executes `OP_CHECKSIGVERIFY` on `(secp_sig || ht, secp_pk)` and `OP_CHECKDATASIGVERIFY` on `(secp_sig, mid, secp_pk)`; computes `M = SHA256(mid)`; and restores `[slhdsa_sig, M, slhdsa_pk, init]`. If `compound_sig` is empty (`""`), it skips directly to `slhdsa_cds_body` with `['', mid, compound_pk, init]`.
2. **Optional One-Time Table & Helper Registration (`slhdsa_cds_body` Section 1).** Pops `init` into `OP_IF ... OP_ENDIF`. When truthy (`<1>`), registers `0x534c480f` (`d=15`) as `<0x77>` (`OP_NIP`), builds step `14` (`0x534c480e`) with `<0x7c5e>` (`OP_SWAP OP_14 || wots_step_suffix`) so the final step consumes `prefix`, loops downward from `k = 13` to `1` prepending `OP_OVER || OP_k || wots_step_suffix` to define `0x534c480d..0x534c4801`, prepends `<0x780100>` (`OP_OVER <0x00>`) for `0x534c4800`, and defines `fn_merkle` (`0x534c4810`, 66B) and `fn_wots_pk` (`0x534c4811`, 143B). When falsy (`<0>`), skips registration in ~3.2k `opCost` and reuses the existing table.
3. **Strict `NULLFAIL` Check, Key/Signature Splitting, and `H_msg` (`slhdsa_cds_body` Section 2).** Checks `OP_ROT OP_SIZE OP_DUP OP_IF`. On empty `slhdsa_sig` (`len == 0`), drops the 3 remaining arguments (plus the `0` length) and pushes `<0>` (`false`) with 0 hashes and 0 `sigChecks`. On any non-empty signature (`len >= 1`), enforces `len(slhdsa_sig) == 7856` and `len(slhdsa_pk) == 32`, splits `PK.seed`, `PK.root`, `R`, `SIG_FORS`, and `SIG_HT`; computes the 30-byte Pure SLH-DSA digest (`ctx = ""`, domain `0x0000`, MGF1 counter `0x00000000`) over arbitrary `msg` (up to 9,950B); pads `PK.seed` to 64 bytes (`<0> <48> OP_NUM2BIN`); and extracts `md` (168-bit BigInt), `idx_tree` (54-bit), and `idx_leaf` (9-bit).
4. **FORS Verification (`slhdsa_cds_body` Section 3).** Pre-appends the constant `0x000000` tree-height padding to the `FORS_TREE` (type `3`) ADRS prefix once outside the loop, iterates over all 14 FORS trees extracting 12-bit indices from `md`, hashes each secret leaf, walks 12 Merkle levels via `0x534c4810`, and compresses the 14 roots under `FORS_ROOTS` (type `4`) into the 16-byte `fors_pk`.
5. **XMSS Hypertree Verification (`slhdsa_cds_body` Section 4).** Loops over all 7 layers, invoking `0x534c4811` (`wots_pkFromSig`, with `0x000000` hoisted out of its 35-chain loop and prefix consumed by step 14) and `0x534c4810` (height-9 XMSS Merkle walk with `<2> <8> OP_NUM2BIN` producing `type = 2 || kp = 0 || 0x000000` in one op), shifting `idx_tree` right by 9 bits per layer.
6. **Cleanup and Strict Root Verification (`slhdsa_cds_body` Section 5).** Drops all intermediates, restores the altstack to its exact pre-call state, and asserts `OP_EQUALVERIFY <1>` against `PK.root`—enforcing strict `NULLFAIL` (any non-empty invalid signature aborts rather than returning `0`).

### Strict `NULLFAIL` and `init` Semantics

Both `verifier_body` and `slhdsa_cds_body` mirror Bitcoin Cash `OP_CHECKSIG` / `OP_CHECKDATASIG` semantics under `SCRIPT_VERIFY_NULLFAIL`:

- **Empty signature (`""`):** Returns `<0>` (`false`) with 0 hashes and 0 `sigChecks`. Because the check tests `OP_SIZE` rather than stack truthiness, even falsy non-empty byte strings (e.g., `0x00`, `0x80`) enter verification and **abort**.
- **Valid non-empty signature:** Returns `<1>` (`true`).
- **Invalid non-empty signature (failed Schnorr, CDS, length, dispatch byte, OR SLH-DSA root mismatch):** Immediately aborts script execution via `*VERIFY`.
- **Independent `init` (no multisig footgun):** Because `slhdsa_cds_body` runs `init` *before* its empty-signature check, a multi-slot caller can unconditionally pass `<1>` on slot 1 and `<0>` on slots `2..N`—even if slot 1 carries an empty `""` placeholder, the table is still initialized for slot 2. Conversely, on a non-empty `compound_sig`, `hybrid_prefix` runs Schnorr + CDS *before* `slhdsa_cds_body`'s `init` block, preserving fail-fast rejection of invalid spends.
- **`init` malleability note (no `MINIMALIF` on BCH):** Because Bitcoin Cash does not enforce `MINIMALIF`, `init` must always be pushed as a constant in the locking/redeem script (`<1>` or `<0>`, as in segment `[2]`) or produced by an internal boolean opcode—never pushed unchecked from `input_0`.

## Function Registry (`'SLH'` / `0x534c48` Namespace)

Under CHIP-2025-05[\[7\]](https://github.com/bitjson/bch-functions), function identifiers are byte strings of length `0` to `7` inclusive. All 18 internal `OP_DEFINE` / `OP_INVOKE` slots reside in the 4-byte `'SLH' || byte(k)` (`0x534c4800..0x534c4811`) namespace—preventing collisions with host contracts and compilers (`0..N`) while leaving both the 3-byte `'SLH'` (`0x534c48`) and 7-byte `'SLH-DSA'` (`0x534c482d445341`) identifiers free for outer MAST contracts to define `verifier_body` or `slhdsa_cds_body`.

| Function ID | Name | Registration | Stack Input (Bottom to Top) | Stack Output | Behavior |
| --- | --- | --- | --- | --- | --- |
| 0x534c48 ('SLH') | verifier_body (convention) | Outer contract (optional) | [compound_sig, mid, compound_pk, init] | [valid (bool)] | Optional MAST convention for lazy-loading verifier_body |
| 0x534c482d445341 ('SLH-DSA') | slhdsa_cds_body (convention) | Outer contract (optional) | [slhdsa_sig, msg, slhdsa_pk, init] | [valid (bool)] | Optional MAST convention for lazy-loading slhdsa_cds_body |
| 0x534c4800 | wots_chain_0 | Dynamic (init=1) | [prefix, x] | [x_15] | Runs steps 0..14 (15 hashes); step 0 uses 0x780100, step 14 consumes prefix |
| 0x534c4801..0x534c480d | wots_chain_d | Dynamic (init=1) | [prefix, x] | [x_15] | Runs steps d..14 (15 - d hashes); steps d..13 use OP_OVER OP_k |
| 0x534c480e | wots_chain_14 | Dynamic (init=1) | [prefix, x] | [x_15] | Runs step 14 (1 hash) using OP_SWAP OP_14 (0x7c5e) to consume prefix |
| 0x534c480f | wots_chain_15 | Dynamic (init=1) | [prefix, x] | [x] | Body <0x77> (OP_NIP); 0 hashes, consumes prefix for digit d = 15 |
| 0x534c4810 | fn_merkle | Static (init=1) | [adrs_prefix, auth_path, leaf_idx, leaf_node, tree_height] | [root_node] | Walks tree_height Merkle levels (adrs_prefix ends in 0x000000) |
| 0x534c4811 | fn_wots_pk | Static (init=1) | [layer_tree_prefix, kp_be4, wots_sig, msg_16B] | [wots_pk_16B] | Computes WOTS+ checksum, invokes 'SLH'\|\|byte(d) on 35 chains, hashes under WOTS_PK |

Two encoding details keep dispatch canonical across all 16 digits:

- Step `0` is prepended outside the `OP_BEGIN ... OP_UNTIL` loop using `<0x780100>` (`OP_OVER <0x00>`) because `OP_0` (`0x00`) pushes an empty byte string rather than the 1-byte zero required by compressed ADRS encoding, whereas steps `1..13` map directly to `OP_1..OP_13` (`0x51..0x5D`) and step `14` uses `<0x7c5e>` (`OP_SWAP OP_14`) to consume `prefix` without a trailing `OP_NIP`.
- Inside `fn_wots_pk`, the dynamic target ID is built with `<0x534c48> OP_SWAP <1> OP_NUM2BIN OP_CAT`, ensuring digit `0` (empty VM integer) serializes as `0x00` (`0x534c4800`) and digits `1..15` serialize as `0x01..0x0f` (`0x534c4801..0x534c480f`).

Crucially, neither `verifier_body` nor `slhdsa_cds_body` ever reads stack items deeper than its 4 arguments, and both pop every element they push onto the altstack. Both are clean `(4 -> 1)` modules with internal call depth 2 (`0x534c4811 -> 0x534c480d`), satisfying `CLEANSTACK` directly in tail position.

## Operational Boundaries and VM Resource Budgets

Under `BCH_2026_05` consensus and standard relay rules, every spending input is bounded by a 10,000-byte unlocking bytecode cap, a 10,000-byte stack element cap, and length-scaled budgets driven by `L = len(unlockingBytecode)`.

### Unlocking Bytecode Breakdown (Standard 4-Part `P2SH32` Template)

| Component | Serialized Size (Bytes) | Encoding |
| --- | --- | --- |
| compound_sig push | 7,925 | OP_PUSHDATA2 (3B) + 7,922B |
| mid push | 33 | Direct push 0x20 (1B) + 32B |
| filler push | 1,027 | OP_PUSHDATA2 (3B) + 1,024 zero bytes |
| redeemScript push header | 3 | OP_PUSHDATA2 (3B) |
| [0] Self-pinning preamble | 12 | OP_ACTIVEBYTECODE + OP_UTXOBYTECODE check |
| [1] VM budget padding check | 6 | <0> <1024> OP_NUM2BIN OP_EQUALVERIFY |
| [2] Key & init push | 68 | Direct push 0x42 (1B) + 66B compound_pk + OP_1 (1B) |
| [3] verifier_body | 676 | hybrid_prefix (61B) + slhdsa_cds_body (615B; fn_merkle 66B, fn_wots_pk 143B) |
| Total unlockingBytecode | 9,750 | 250B spare headroom under 10,000B limit |

### VM Budget Profile

| Resource | Standard Limit Formula | Budget at L = 9,750 | Typical Verifier Usage | Status |
| --- | --- | --- | --- | --- |
| unlockingBytecode | 10,000 bytes | 10,000 | 9,750 | 250B spare |
| Max stack element | 10,000 bytes | 10,000 | 7,922 (compound_sig) | Safe |
| sigChecks | floor((L + 41) / 43) | 227 | 2 (CS + CDS) | Abundant |
| opCost | (L + 41) * 800 | 7,832,800 | ~6,994,000 avg (~89.3%; ~7.43M at hash ceiling) | Comfortable (~408k left at ceiling) |
| hashDigestIterations | floor((L + 41) / 2) | 4,895 | ~4,363 avg (~159 std dev) | Sole binding constraint |

*(Under CHIP-2021-05, `floor((L + 41) / 2)` and `192` `opCost` per hash iteration are the **standard relay** limits; block consensus relaxes these to `floor((L + 41) * 7 / 2)` = `34,268` hash iterations and `64` `opCost` per hash iteration, while keeping the `(L + 41) * 800` `opCost` ceiling.)*

### Hash-Iteration Accounting and the 1,024-Byte Filler

Under CHIP-2021-05[\[4\]](https://github.com/bitjson/bch-vm-limits/), a single-round SHA-256 call over `b` bytes consumes $1 + \lfloor (b + 8) / 64 \rfloor$ compression iterations; double-hash operations (`OP_HASH256` and `OP_CHECKSIGVERIFY`) add `+1` for the final 32-byte pass. Every SLH-DSA-SHA2-128s tweakable hash prefixes the 64-byte padded `PK.seed` and a 22-byte compressed `ADRS`, placing WOTS+ steps and FORS leaves at 102 bytes and Merkle internal nodes at 118 bytes—each costing **2 iterations per hash** (and **1,623** standard `opCost` for WOTS+ steps `0..13`, **1,538** for step `14`, or 1,367 / 1,282 under consensus rules):

- **`P2SH32` lock + segment `[0]` self-pinning**: Two `OP_HASH256` evaluations over the 762B `redeemScript` (once in the `P2SH32` locking script, once via `OP_ACTIVEBYTECODE OP_HASH256`) = **28 iterations** (moving the 1,024B zero blob out of `redeemScript` into `input_0` cuts this from 60 to 28, and saves a further 16 iterations in `OP_CHECKSIGVERIFY`'s `scriptCode` preimage—48 iterations saved overall).
- **Segment `[1]` filler check**: `<0> <1024> OP_NUM2BIN OP_EQUALVERIFY` = **0 iterations** (`1,427` `opCost`; `2,551` including `input_0`'s push).
- **`hybrid_prefix` & `H_msg`**: `OP_CHECKSIGVERIFY` over the 953B `SIGHASH_UTXOS` (or 921B non-`SIGHASH_UTXOS`) top-level BIP143/BCH signing serialization (**17** with `SIGHASH_UTXOS`, `18` on token-bearing UTXOs with a ≥ 63B CashTokens prefix; **16** without `SIGHASH_UTXOS`, `17` on token-bearing UTXOs) + `OP_CHECKDATASIGVERIFY` single-round SHA-256 on 32B `mid` (1) + `OP_SHA256` on 32B `mid` (1) + two 2-block hashes in `H_msg` (4) = **23 iterations** (`22` without `SIGHASH_UTXOS`).
- **FORS verification (`k=14, a=12`)**: 14 × 2 = 28 leaf + 14 × 12 × 2 = 336 Merkle + 5 (`FORS_ROOTS`, 310B) = **369 iterations**.
- **XMSS fixed work (`d=7, h'=9`)**: 7 × 9 × 2 = 126 Merkle + 7 × 11 = 77 (`WOTS_PK`, 646B) = **203 iterations**.
- **WOTS+ hash chains (variable)**: Across 7 layers × 35 chains (245 chains), each nibble `d_i` ∈ {0, …, 15} runs `15 - d_i` steps. Each layer averages 240 message steps plus ~27 checksum steps, totaling ≈ 1,870 steps, or **≈ 3,740 iterations** (σ ≈ 159 iterations across 7 layers, with mild right-skew from checksum carry transitions).

Fixed work totals exactly **623 iterations** with `SIGHASH_UTXOS` (`622` without), giving `total = 623 + 2W` (for example, the mainnet vector's measured `4,643` iterations corresponds to exactly `W = 2,010` WOTS+ steps). Expected consumption is **≈ 4,363 iterations** and **≈ 6.99M standard `opCost`** against standard relay budgets of **4,895 iterations** (~532 iterations margin, ≈ 3.35σ, >99.9% first-try pass rate) and **7,832,800 `opCost`** (~839k average margin; ~408k remaining even at the 4,895-iteration hash ceiling, `W = 2,136`). Thanks to `v2`'s ~233k `opCost` savings (hoisting `0x000000` out of `fn_merkle` and `fn_wots_pk`, consuming `prefix` in step 14, and backward `OP_RSHIFTBIN` WOTS+ checksumming), `opCost` is no longer co-binding. Without the 1,024-byte filler, `L = 8,717` bytes yields only 4,379 iterations and 7,006,400 `opCost`—causing roughly half of valid signatures to fail. In the rare upper tail (<0.1%), the signer simply re-signs with FIPS 205 hedged signing (fresh `opt_rand` rerolls `R` and all downstream digests without modifying the transaction) or increments `nLockTime`.

## Extending and Composing `verifier_body` and `slhdsa_cds_body` Without Editing Them

Because both `verifier_body` (676B) and `slhdsa_cds_body` (615B) are pure `(4 -> 1)` strict-`NULLFAIL` modules with universal constant `SHA256` hashes and a collision-safe `'SLH'` (`0x534c4800..0x534c4811`) namespace, contract authors **audit each module once and never modify its internals**.

### The Filler-Replacement Rule

Inside custom contracts that embed `verifier_body` inline, custom opcodes and extra unlocking arguments replace `[1]`'s zero-byte filler 1-for-1 without reducing the hash budget. Let `B_code` be the byte length of added opcodes, `B_args` be the serialized byte length of any extra unlocking pushes, and `H_extra` be extra SHA-256 iterations incurred by the custom logic—including any additional hashing from inline `redeemScript` growth in the `P2SH32` lock, segment `[0]` (if kept), and `OP_CHECKSIGVERIFY`'s `scriptCode` preimage (up to 3 iterations per 64 bytes of `B_code`). Set the reduced filler length `F` (in bytes) in `<0> <F> OP_NUM2BIN OP_EQUALVERIFY` to:

$$
F = \max\!\big(0,\; 1024 - B_{\text{code}} - B_{\text{args}} + 2 H_{\text{extra}}\big)
$$

subject to the 10,000-byte unlocking ceiling:

$$
B_{\text{code}} + B_{\text{args}} + F \le 1{,}274 \text{ bytes}
$$

*(Note: custom contracts must also respect `opCost`, which averages ~89.3% of standard budget in the standalone template and nets `798` `opCost` per byte of `F` after the `1` `opCost`/byte charged each by `input_0`'s push and `OP_NUM2BIN`; if added logic incurs heavy `C_extra` `opCost`—including `192 * H_extra` for extra standard-relay hash iterations plus `100` per extra unlocking push and `B_args` for extra pushed bytes—ensure $F \ge \max(0,\; 1024 - B_{\text{code}} - B_{\text{args}} + \lceil \max(0,\; C_{\text{extra}} - 400{,}000) / 798 \rceil)$ as well, since `v2` starts with ~408k spare `opCost` at the hash ceiling and absorbs the first ~400k of `C_extra` before `opCost` becomes binding (omit the `400,000` credit to preserve the full baseline margin). The `1,274`-byte ceiling assumes `F >= 256` (3-byte push header and 3-byte `<F>`); shrinking `F` below push-encoding boundaries (`256`, `128`, `76`, `17`) recovers 1–4 extra bytes of headroom while trimming 0–2 iterations from the hash budget. When `F = 0`, omitting `[1]`'s 6-byte check and the 3-byte filler push header recovers 9 bytes to `1,283` bytes; omitting `[0]`'s 12-byte self-pinning preamble in custom non-template contracts recovers a further 12 bytes and 14 `hashDigestIterations`, raising total inline headroom to `1,295` bytes. If custom logic pushes `F` against the ceiling, signers can recover 200–300 iterations and ~162k–243k standard `opCost` by grinding `opt_rand` across a few dozen candidate signatures.)*

### Pattern 1: Prepending Constraints and Sighash Gating via `OP_OVER`

Place timelocks, CashTokens introspection checks, or sighash-flag policies between `[1]` (reduced filler check) and `[2]` (`compound_pk` + `<1>`). Invalid spends fail fast before SLH-DSA runs, and `[2] + [3]` remain untouched.

Enforcing a specific sighash flag (such as `SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS`, `0x61`) requires **zero edits to `verifier_body`**. After `[1]` verifies and pops `filler` (and before `[2]` pushes `compound_pk` and `<1>`), the stack is `[compound_sig, mid]`, so `compound_sig` sits right beneath the top item and an 8-byte prefix pins its trailing `ht` byte cleanly:

```text
// [0] Optional P2SH32 self-pinning preamble (assumed kept below)
// [1] Non-malleable filler check (20B guards below keep redeemScript at 782B < 824B -> H_extra = 0;
//     F = 1004 preserves exact hash margin while leaving ~390k opCost headroom at hash ceiling)
// Unlocking stack on entry: [compound_sig, mid, filler(F zero bytes)]
<0> <1004> OP_NUM2BIN OP_EQUALVERIFY

// Enforce SIGHASH_ALL|FORKID|UTXOS (0x61) WITHOUT editing verifier_body (8 bytes):
// Stack: [compound_sig, mid]
OP_OVER                           // Copy compound_sig to top
OP_SIZE OP_1SUB OP_SPLIT OP_NIP   // Extract final byte (ht); fails if empty
<0x61> OP_EQUALVERIFY             // Or `<0x20> OP_AND <0x20> OP_EQUALVERIFY` for bit check

// Optional covenant / timelock guards (stack remains [compound_sig, mid])
<144> OP_CHECKSEQUENCEVERIFY OP_DROP
<0> OP_OUTPUTVALUE <10000> OP_GREATERTHANOREQUAL OP_VERIFY

// [2] Per-UTXO compound_pk & init flag + [3] Unmodified verifier_body
</* compound pubkey (66B) */>
<1>
verifier_body
```

Because `hybrid_prefix` subsequently enforces exact lengths (`1 + 64 + 7856 + 1 = 7922`), the final byte extracted by `OP_SIZE OP_1SUB OP_SPLIT OP_NIP` is guaranteed to be the exact `ht` byte passed to `OP_CHECKSIGVERIFY` (and empty `compound_sig` fails immediately on `OP_1SUB OP_SPLIT`). Overhead is 8 bytes, `16,552` `opCost` (~0.21% of budget), and 0 `hashDigestIterations` (staying below the 824B `redeemScript`, 1,016B `SIGHASH_UTXOS` sighash-preimage, and 952B non-`SIGHASH_UTXOS` sighash-preimage SHA-256 block boundaries).

### Pattern 2: Strict `NULLFAIL` Branching, Key Hashing, and Post-Verifier Logic

Because `verifier_body` decouples key authentication and enforces strict `NULLFAIL` (`"" -> 0`, valid -> `1`, non-empty invalid -> abort), it composes like native `OP_CHECKSIG`:

- **Appending post-verifier logic:** Follow `verifier_body` (or `<'SLH'> OP_INVOKE`) with `OP_VERIFY` to require a valid signature and continue executing with all deeper stack items and the altstack intact.
- **Branching on optional PQ signatures (`OP_IF ... OP_ELSE ...`):** Push `compound_sig = ""` to take the `OP_ELSE` path cleanly without TXID malleability (an attacker cannot substitute a broken non-empty signature to get `0`). Because `init` runs before the empty-sig check, multi-call contracts can hardcode `<1>` on slot 1 and `<0>` on subsequent slots safely. Note that the empty-signature path consumes and drops `mid` unchecked (matching native `OP_CHECKDATASIG`, so M-of-N contracts can share one `mid` across active and inactive slots); in a single-slot `OP_IF ... OP_ELSE ...` contract where `mid` is pushed from `input_0` solely for `verifier_body`, either branch on a selector before pushing `mid` (also avoiding skipped-branch and table-init `opCost`) or stash `mid` via `OP_DUP OP_TOALTSTACK` *before* pushing `compound_pk` and `init` (when the stack is `[compound_sig, mid]`), consuming it with `OP_FROMALTSTACK OP_DROP` in `OP_IF` and `OP_FROMALTSTACK <> OP_EQUALVERIFY` in `OP_ELSE` to prevent third-party `mid` malleation. (In multi-branch contracts, place `[1]`'s filler check inside the PQ branch—after `verifier_body` inside `OP_IF` with `filler` pushed beneath `compound_sig`, or before it in a selector-branched contract as in Pattern 3—so `OP_ELSE` spends do not carry an unused 1,024-byte filler.)
- **Custom key authentication:** Covenants storing a 32-byte `HASH256` or 20-byte `HASH160` key commitment (e.g., inside a 40-byte CashTokens NFT commitment) authenticate `compound_pk` right before `verifier_body` via `OP_DUP OP_HASH256 <pk_hash> OP_EQUALVERIFY <1>`.

### Pattern 3: MAST-Style Lazy Loading via `OP_DEFINE`

In multi-branch contracts—such as a fast classical cooperative `OP_IF` branch paired with an `OP_ELSE` post-quantum recovery or fallback branch—embedding the 676-byte `verifier_body` directly in the redeem script penalizes *every* non-PQ spend with ~676 bytes of dead code.

Because both `verifier_body` and `slhdsa_cds_body` have **universal constant `SHA256` hashes** across every UTXO and contract on Bitcoin Cash, the outer contract commits only to a 32-byte digest and loads the module from `input_0` on demand when the PQ branch executes:

```text
// Option 3A — Lazy-load full verifier_body (676B) at <'SLH'>:
// Unlocking stack for PQ branch: [..., compound_sig, mid, filler, verifier_body]
OP_DUP OP_SHA256
<0xf6cf22943958412df93e81d9b1b30fa3589830dd71cbbad912c6f257894ac8e0>
OP_EQUALVERIFY
<'SLH'> OP_DEFINE
<0> <F> OP_NUM2BIN OP_EQUALVERIFY // Optional non-malleable filler check (omit if F = 0)
</* 66-byte compound_pk */>
<1>
<'SLH'> OP_INVOKE                 // Leaves [..., bool]; peak control-stack depth = 7 (1 OP_ELSE + 3 calls + 1 OP_IF + 2 OP_BEGIN; limit 100)
```

```text
// Option 3B — Inline hybrid_prefix (61B) + lazy-load slhdsa_cds_body (615B) at <'SLH-DSA'>:
// Advantage: OP_CHECKSIGVERIFY executes in the outer script, signing the FULL outer redeemScript!
// Unlocking stack for PQ branch: [..., compound_sig, mid, filler, slhdsa_cds_body]
OP_DUP OP_SHA256
<0xbc31404b310b63c943049575a2aad7d1f9ef6244f2c6043f11f6be3a486db9a7>
OP_EQUALVERIFY
<'SLH-DSA'> OP_DEFINE
<0> <F> OP_NUM2BIN OP_EQUALVERIFY // Optional non-malleable filler check (omit if F = 0)
</* 66-byte compound_pk */>
<1>
hybrid_prefix                     // Leaves [..., slhdsa_sig, M, slhdsa_pk, 1] (or ['', mid, pk, 1])
<'SLH-DSA'> OP_INVOKE             // Leaves [..., bool]; peak control-stack depth = 7 (limit 100)
```

Key properties of MAST-style lazy loading:

- **Minimal footprint on non-PQ branches:** Inactive branches carry only the ~120-byte stub (or ~89 bytes if authenticating `compound_pk` via a 32-byte `pk_hash` from `input_0`) in Option 3A (~189B / ~158B in Option 3B) instead of embedding `verifier_body`.
- **Zero function-ID collisions & multi-call future-proofing:** Defining `verifier_body` at `'SLH'` (`0x534c48`) or `slhdsa_cds_body` at `'SLH-DSA'` (`0x534c482d445341`) never collides with the 4-byte internal `0x534c4800..0x534c4811` namespace or with the outer contract's `0..N` functions. Because `OP_DEFINE` mutates the input's shared function table and redefining an ID errors, `0x534c4800..0x534c4811` remain defined after the first `init = <1>` call (counting 18 slots toward `MAX_MEMORY_SLOTS = 1,000`), and any subsequent call in the same input passes `init = <0>` to reuse the table directly. (Under `BCH_2026_05` limits a single 10,000-byte input can only carry one 7,922-byte hybrid signature anyway, so PQ multisig composes across sibling inputs, each resetting the table; the `init` flag future-proofs the module if a later upgrade raises input and VM limits.)
- **`scriptCode` scoping choice (3A vs. 3B):** Under CHIP-2025-05, `OP_INVOKE` sets active bytecode to the invoked function body. In Option 3A, `OP_CHECKSIGVERIFY` signs `scriptCode = verifier_body` (676B)—hashing `verifier_body` via `OP_SHA256` adds 11 `hashDigestIterations`, roughly offset by saving ~11 iterations in the `P2SH32` lock plus $\lfloor B_{\text{outer}} / 64 \rfloor$ iterations in `OP_CHECKSIGVERIFY` (enforcing `SIGHASH_UTXOS` via Pattern 1's bit check still binds the outer `scriptPubKey` across contracts, while distinct branches of the same UTXO sharing one `pk` should be separated by transaction-level constraints or distinct keys). In Option 3B, inlining `hybrid_prefix` (61B) keeps `OP_CHECKSIGVERIFY` inside the outer `redeemScript` so `scriptCode` covers the full outer contract automatically, while lazy-loading `slhdsa_cds_body` (10 `OP_SHA256` iterations).

### Pattern 4: Standalone Pure SLH-DSA (`slhdsa_cds_body`)

`slhdsa_cds_body` (615B, `SHA256 = 0xbc31404b...b9a7`) contains zero `secp256k1`, `OP_CHECKSIG`, or introspection opcodes. It acts as a drop-in post-quantum `OP_CHECKDATASIG` primitive (`[slhdsa_sig, msg, slhdsa_pk, init] -> [valid]`) over any stack message up to 9,950 bytes (for script-constructed messages; an `input_0`-pushed message is further bounded by the remaining 10,000-byte unlocking budget after `slhdsa_sig`, `redeemScript`, and any filler `F`)—useful for post-quantum oracle attestations, pure-PQ covenants paired with introspection-constructed sighashes, and post-deprecation CHIP-2026-12 targets.

## Role in Post-Quantum Migration (CHIP-2026-12)

Draft CHIP-2026-12 (*Quantum-Resistant Bitcoin Cash: A Challenge-Based Transition Protocol*[\[14\]](https://gitlab.com/0353F40E/pqcm)) unifies all pre-commitment migration destinations onto a standard 32-byte `P2SH32` script hash (`target_p2sh32_hash`), allowing users to anchor aged pre-commitments today without waiting for CHIP-2026-06. Because CHIP-2026-12 is still an early draft and the exact network migration plan is not yet settled, the considerations below reflect its current draft design:

- **Pre-deprecation proactive vaults (today):** Moving legacy funds into this standardized 4-part `P2SH32` contract provides immediate mainnet hybrid security (classical Schnorr + FIPS 205 SLH-DSA), DSProof readiness, and full sighash flexibility with zero consensus dependencies.
- **Post-deprecation interaction under draft CHIP-2026-12:** Under the current draft, deprecating standalone `secp256k1` `OP_CHECKSIG` calls across P2S/P2SH scripts (and forbidding standalone deprecated keys inside Path B Transaction Appendix entries) would affect `hybrid_prefix`, which invokes `OP_CHECKSIGVERIFY` on a standalone 33-byte `secp_pk` rather than a CHIP-2026-06 compound key. Three paths address this as migration plans mature:
    - **Proactive sweep:** Holders using this `P2SH32` template today can sweep into native CHIP-2026-06 compound keys (exempt from standalone `secp256k1` deprecation) prior to any deprecation activation.
    - **Potential consensus carve-out:** If this canonical `verifier_body` (identifiable by its single constant `SHA256`) sees significant mainnet adoption, a future deprecation upgrade could cleanly carve out a narrow consensus exception permitting its `OP_CHECKSIGVERIFY` call when executed inside this hybrid verifier.
    - **Post-deprecation `target_p2sh32_hash` commitments:** Absent such a carve-out, users locking long-term post-deprecation targets—especially Path B Transaction Appendix entries, which currently forbid both `OP_INPUTINDEX` and standalone deprecated `OP_CHECKSIG` calls—can target either native CHIP-2026-06 compound keys (once activated) or an introspection-based atomic SLH-DSA script wrapping the exact same audited `slhdsa_cds_body` module (which uses neither `OP_CHECKSIG` nor `OP_INPUTINDEX`, e.g., pinning input index `<0>` or taking an explicit index, assuming other introspection opcodes remain permitted).

## Security Analysis

The formal cryptographic proof of CS + CDS binding appears in Appendix A.

| Vector | Bound |
| --- | --- |
| Classical break of SLH-DSA (or signer bug) | OP_CHECKSIGVERIFY enforces secp256k1 Schnorr EUF-CMA |
| Quantum break of secp256k1 (Shor's algorithm) | FIPS 205 Pure SLH-DSA-SHA2-128s + Theorem 1 (128-bit PQ binding) |
| Quantum ECDSA sign-flip forgery (R_1 = -R_2) | Strict <0x40> prefix forces 64B BCH Schnorr (unique R'.y via Jacobi) |
| Bind SLH-DSA sig on M to different tx sighash m_1 | Requires SHA256(r \|\| P \|\| m_1) == SHA256(r \|\| P \|\| M) mod n (2^128 QROM) |
| Substitute mid with second preimage mid' | Both CDS and SLH-DSA verify the identical M = SHA256(mid) |
| Non-empty invalid sig returning false (NULLFAIL) | Strict OP_EQUALVERIFY <1>; only 0-byte "" returns <0> |
| Swap compound_pk, init, redeemScript, filler, or lazy body | 32B P2SH32 / OP_SHA256 commitment + exact 66B / 0x08 check + byte-exact filler OP_EQUALVERIFY |
| scriptCode vs. scriptPubKey ambiguity (DSProofs) | 12B self-pinning preamble [0] binds OP_ACTIVEBYTECODE to OP_UTXOBYTECODE |
| Sighash flag tampering (ht) | ht is committed inside BIP143/BCH sighash m_1; FORKID mandatory |
| Third-party unlocking malleability | Every byte of sig (7,922B), mid (32B), filler (1,024B), and redeemScript (762B) is pinned and verified |
| Quantum / key-holder TXID malleability | Holder of secp_sk can re-sign same M; transaction effects remain invariant |

### Malleability Boundaries

For any classical third party without `secp_sk`, the unlocking script is non-malleable: BCH Schnorr is non-malleable, `compound_pk`, `init`, and `redeemScript` (including `[0]`, `[1]`, `[2]`, and `[3]` or lazy modules) are 256-bit hash-committed, `filler` is verified byte-for-byte via `<0> <1024> OP_NUM2BIN OP_EQUALVERIFY` under `MINIMALDATA`, `mid` is canonical 32 bytes, `ht` is committed inside `m_1`, strict `NULLFAIL` rejects any non-empty invalid signature, and every byte of the 7,856-byte `slhdsa_sig` is consumed and verified.

A party possessing `secp_sk`—including a quantum adversary that derives `d` from a revealed `secp_pk` while a spend sits in the mempool—can substitute another valid 64-byte Schnorr signature on the *exact same* digest `M`. This changes the transaction's TXID without altering any input, output, amount, CashToken, or sighash effect—mirroring the identical post-quantum hybrid malleability property noted in CHIP-2026-06 v0.2. Note that under the existing 2020-09-20 `dsproof-beta` specification—which does not track TXID and only requires the two spenders' signature push-data to differ—same-`M` Schnorr re-signing would still satisfy DSP validation unless hybrid DSP policy also requires differing sighash digests (`M_1 ≠ M_2`). Protocols chaining unconfirmed children off a quantum-exposed spend should account for TXID malleability or wait for confirmation.

## Limitations

- **Per-input spend size (9,750 bytes).** Each spending input consumes nearly the entire 10,000-byte unlocking budget. Standard BCH transactions (`MAX_STANDARD_TX_SIZE = 100 KB`) carry at most 10 hybrid Script inputs per consolidation transaction.
- **Tail VM-limit retry probability (<0.1%).** Wallets must evaluate completed spends locally against `BCH_2026_05` VM limits and re-sign with fresh `opt_rand` in the rare case a signature exceeds `hashDigestIterations` (or `opCost` in heavy custom covenants).
- **DSProof relay requires node policy adoption.** Segment `[0]` provides consensus-level `scriptCode`-to-`scriptPubKey` pinning and the 4-part layout makes single-signer `P2SH32` spends trivially recognizable, but current mainnet nodes only generate and relay DSPs for P2PKH outputs until a policy update recognizes the canonical template (initially with compact Schnorr-only proofs, transitioning to full hybrid proofs carrying `slhdsa_sig` and requiring `M_1 ≠ M_2` in a post-quantum threat model).
- **Standalone `OP_CHECKSIGVERIFY` interaction with future secp256k1 deprecation.** As detailed in the CHIP-2026-12 section, migration mechanics are still early and unsettled; absent a consensus carve-out for this canonical `verifier_body`, a future deprecation of standalone `secp256k1` `OP_CHECKSIG` would require sweeping into native CHIP-2026-06 compound keys (or, for post-deprecation Path B Appendix targets, using a native compound key or an atomic SLH-DSA script wrapping `slhdsa_cds_body` without `OP_CHECKSIG` or `OP_INPUTINDEX`).
- **Signing latency.** FIPS 205 SLH-DSA-SHA2-128s signing takes ~0.6 s in portable C (multi-second on mobile/hardware signers), best suited to vaults, cold storage, and high-value covenants.

## Conclusion

Post-quantum hybrid signatures with byte-for-byte CHIP-2026-06 wire parity are deployable on Bitcoin Cash today without a consensus upgrade. Starting from `mainnet_pat`'s first mainnet SPHINCS+ verifier, six refinements—meta-programmed WOTS+ dispatch with non-malleable `input_0` budget padding, hybrid AND composition, strictly 64-byte Schnorr `OP_CHECKSIGVERIFY` + `OP_CHECKDATASIGVERIFY` sighash verification, P2SH32 self-pinning for DSProof induction, hot-loop `opCost` optimization, and a two-layer `'SLH'`-namespaced (`0x534c4800..0x534c4811`) architecture separating `hybrid_prefix` (61B) and `slhdsa_cds_body` (615B)—produce audit-once `(4 -> 1)` strict-`NULLFAIL` building blocks supporting every BCH sighash flag, zero-edit `OP_OVER` gating, MAST-style lazy loading via `OP_DEFINE`, standalone pure-SLH-DSA contracts, and provable 128-bit post-quantum binding.

Where native proposals such as CHIP-2026-06[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) optimize for P2PKH reuse and native C verification once activated, this construction gives Bitcoin Cash immediate, fork-free quantum-resistant custody and modular smart-contract composability on `BCH_2026_05`.

## Appendix A — Cryptographic Soundness Proof for CS + CDS Binding

We analyze the security of binding `OP_CHECKSIGVERIFY` (CS) and `OP_CHECKDATASIGVERIFY` (CDS) through a shared 64-byte BCH Schnorr signature in `hybrid_prefix` (`verifier_body`).

### Adversarial Model

Let $P = dG \in E(\mathbb{F}_p)$ be the compressed secp256k1 public key (prime subgroup order n, field prime $p \equiv 3 \pmod 4$) and `pk_SLH` be the SLH-DSA-SHA2-128s public key, committed inside the `P2SH32` locking script (or via the host contract's key commitment). Consider two adversaries attempting to obtain a `true` (`<1>`) return from `verifier_body` on an unauthorized transaction with sighash m₁:

- **Classical Adversary (`A_class`):** A PPT adversary that may possess a total break of SLH-DSA, attempting to forge against secp256k1 Schnorr.
- **Quantum Adversary (`A_quant`):** A QPT adversary capable of running Shor's algorithm to recover $d = \log_G(P)$ and arbitrary curve discrete logarithms, and observing valid SLH-DSA signatures under `pk_SLH` on one or more authorized digests $M_1, \dots, M_q$ (e.g., from an unconfirmed mempool spend or reused key), attempting to spend with a different transaction sighash $m_1 \notin \{M_1, \dots, M_q\}$ without forging SLH-DSA.

### Lemma 1 (Strict BCH Schnorr Dispatch and Unique Nonce Point)

In any execution where `verifier_body` returns `true` (`<1>`), `compound_sig` is non-empty, both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` execute BCH Schnorr verification (never ECDSA), and both reconstruct the identical secp256k1 curve point $R' \in E(\mathbb{F}_p) \setminus \{\mathcal{O}\}$.

**Proof.** If `compound_sig` is empty (`""`), `hybrid_prefix` passes `""` to `slhdsa_cds_body`, which returns `false` (`<0>`). For any non-empty `compound_sig`, `hybrid_prefix` enforces `len(secp_sig) == 64` (via `<1> OP_SPLIT`, `<0x40> OP_EQUALVERIFY`, `<64> OP_SPLIT`) and `len(ht) == 1` (via `OP_SIZE <7857> OP_NUMEQUALVERIFY`, `<7856> OP_SPLIT`). Hence `OP_CHECKSIGVERIFY` always receives a 65-byte argument `secp_sig || ht`, and `OP_CHECKDATASIGVERIFY` always receives the identical 64-byte `secp_sig = (r, s)` alongside the same 33-byte `secp_pk = P`. Under Bitcoin Cash consensus rules[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html), 65-byte `OP_CHECKSIG` signatures and 64-byte `OP_CHECKDATASIG` signatures are unconditionally parsed as BCH Schnorr—ECDSA is never invoked.

BCH Schnorr verification checks that P is a valid non-infinity point on secp256k1, 0 ≤ r < p, and 0 ≤ s < n; computes the challenge $e = \text{SHA256}(r \parallel P \parallel m) \bmod n$ (interpreting the 32-byte digest as a big-endian unsigned integer); computes R' = sG − eP; and requires:

$$
R' \neq \mathcal{O}, \qquad R'.x = r, \qquad \left(\frac{R'.y}{p}\right) = +1
$$

where $\left(\frac{\cdot}{p}\right)$ is the Jacobi/Legendre symbol modulo p. For any x-coordinate r, the curve equation $y^2 \equiv r^3 + 7 \pmod p$ admits at most two solutions ±y (mod p). Because p ≡ 3 (mod 4), −1 is a quadratic non-residue modulo p, so:

$$
\left(\frac{-y}{p}\right) = \left(\frac{-1}{p}\right)\left(\frac{y}{p}\right) = -\left(\frac{y}{p}\right)
$$

Thus at most one curve point R' satisfies both R'.x = r and $\left(\frac{R'.y}{p}\right) = +1$. Since both verifiers share the same r, passing both checks forces them to reconstruct the exact same point R'. ∎

*(Why ECDSA fails here: ECDSA verifies only $R'.x \equiv r \pmod n$ without pinning the sign of R'.y. That 1-bit sign ambiguity allows a quantum adversary knowing d to set R₁ = −R₂ and construct a single ECDSA signature validating against two distinct digests m₁ ≠ M, completely defeating post-quantum binding. Strict `<0x40>` Schnorr enforcement eliminates this 1-bit gap.)*

### Theorem 1 (Quantum Binding of Transaction Sighash m₁ to SLH-DSA Message M)

Let $m_1 = \text{Sighash}(\text{tx}, \text{in}, \text{ht}) \in \{0,1\}^{256}$ be the transaction sighash checked by `OP_CHECKSIGVERIFY`, and let $M = \text{SHA256}(\text{mid}) \in \{0,1\}^{256}$ be the digest verified by both `OP_CHECKDATASIGVERIFY` and SLH-DSA. Any adversary—classical or quantum, even knowing d—that obtains `true` from `verifier_body` with m₁ ≠ M must produce (r, m₁) satisfying:

$$
\text{SHA256}(r \parallel P \parallel m_1) \equiv \text{SHA256}(r \parallel P \parallel M) \pmod n
$$

**Proof.** By Lemma 1, passing both `OP_CHECKSIGVERIFY` (digest m₁) and `OP_CHECKDATASIGVERIFY` (digest `M = SHA256(mid)`) with the same (r, s, P) reconstructs the identical point R':

$$
sG - e_1 P = R' = sG - e_2 P
$$

where $e_1 = \text{SHA256}(r \parallel P \parallel m_1) \bmod n,\; e_2 = \text{SHA256}(r \parallel P \parallel M) \bmod n$. Rearranging yields $(e_1 - e_2) P = \mathcal{O}$. Because secp256k1 has prime order n and P is non-infinity, this holds if and only if $e_1 \equiv e_2 \pmod n$. Because `OP_CHECKDATASIGVERIFY` hashes `mid` internally with SHA-256 and `hybrid_prefix` immediately executes `OP_SHA256` on the exact same 32-byte `mid` to feed `slhdsa_cds_body`, the CDS digest and the SLH-DSA message are identically M; substituting any second preimage `mid' ≠ mid` with `SHA256(mid') = M` leaves M unchanged. ∎

### QROM Hardness Bounds Against `A_quant`

Modeling SHA-256 as a quantum random oracle:

1. **Mod-n wraparound is negligible.** Congruence modulo n occurs either via exact 256-bit hash equality (probability 2⁻²⁵⁶ per trial) or via two distinct digests differing by ±n. Since $2^{256} - n \approx 2^{128.35}$, a random 256-bit digest falls in [n, 2²⁵⁶) with probability ≈ $2^{-127.65}$, adding only ≈ $2 \cdot 2^{-127.65} \cdot 2^{-256} \approx 2^{-382.65}$ per trial—negligible relative to 2⁻²⁵⁶. (Even if the adversary first searches over r to force $\text{SHA256}(r \parallel P \parallel M)$ into the two-representative band $[0, 2^{256}-n) \cup [n, 2^{256})$—costing $\approx 2^{126.65}$ classical or $\approx 2^{63.3}$ quantum queries—having two congruent target digests instead of one speeds up the subsequent $m_1$ search by at most $2\times$ classically or $\sqrt{2}\times$ quantumly, leaving the asymptotic bounds unchanged.)
2. **No birthday shortcut.** Because the *same* r must appear as the prefix of both `SHA256(r || P || m_1)` and `SHA256(r || P || M)`, an adversary cannot build independent tables over distinct `r_a ≠ r_b` and collide them. Evaluating T distinct values of r with $q_t \le q$ target challenges and $K_t$ candidate challenges for each $r_t$ costs $Q = \sum_{t=1}^{T}(q_t + K_t)$ queries while testing at most $\sum_{t=1}^{T} q_t K_t \le q \sum_{t=1}^{T} K_t \le Qq$ same-r pairs (strictly linear in Q, with no Q² birthday gain); the same obstruction blocks quantum collision/claw-finding shortcuts, since even an adversary handed the full target set `{SHA256(r || P || M_i)}` for every r at zero query cost still hits a match (or mod-n twin) on each fresh `(r, m_1)` query with probability at most O(q / 2²⁵⁶), reducing directly to multi-target preimage search. For each fixed r, `r || P[0..31]` fills SHA-256 block 1, allowing midstate reuse for at most a 2x constant-factor speedup per candidate m₁, which does not affect the asymptotic bounds.
3. **Single- and multi-target query bounds.** For a single observed SLH-DSA signature on M, breaking binding requires $\Omega(2^{256})$ classical queries or $\Omega(2^{128})$ quantum queries (Grover bound). Across q observed SLH-DSA signatures on distinct messages $M_1, \dots, M_q$ under the same key, the multi-target second-preimage bound is $\Omega(2^{256}/q)$ classical queries and $\Omega(2^{128}/\sqrt{q})$ quantum queries—remaining far above NIST Level 1 security (e.g., ≥ 118-bit quantum query complexity even at q = 2²⁰ reused signatures, versus ≈ 2⁶⁴ Grover queries for AES-128).

### Theorem 2 (Hybrid Unforgeability)

Spending a `P2SH32` output locked to this verifier on an unauthorized transaction with sighash m₁ implies at least one of:

1. **Hash-commitment preimage / second-preimage break:** Breaking 256-bit preimage or second-preimage resistance of the `P2SH32` script hash (which commits to `compound_pk`, `init`, and `verifier_body`), or (in MAST / custom key-hash modes) `SHA256(verifier_body)`, `SHA256(slhdsa_cds_body)`, or the host contract's key commitment (Ω(2²⁵⁶) classical / Ω(2¹²⁸) quantum; drops to ~80-bit quantum if `P2SH20` is chosen).
2. **Classical secp256k1 forgery (`A_class`):** Forging a valid BCH Schnorr signature under P on m₁ (holds even under a total break of SLH-DSA).
3. **Post-quantum forgery or binding break (`A_quant`):** Either forging a FIPS 205 Pure SLH-DSA-SHA2-128s signature on m₁ under `pk_SLH` (128-bit PQ EUF-CMA) or breaking Theorem 1's SHA-256 second-preimage binding between m₁ and a previously signed M (128-bit PQ).

## Appendix B — Signer and Integrator Obligations

- **Key derivation and seed hygiene.** Derive both legs from a single master seed so backups share one recovery domain. Expand the 48-byte FIPS 205 `SLH-DSA-SHA2-128s` seed (`SK.seed(16) || SK.prf(16) || PK.seed(16)`) via a KDF/XOF (never zero-pad `PK.seed`, which degrades multi-target security).
- **Canonical signing pipeline.** For each input:
    1. Compute the BIP143/BCH sighash preimage for the chosen `ht` using the full `prevout_0` as `scriptCode` (or `verifier_body` when invoked via `<'SLH'> OP_INVOKE` in Pattern 3A, since CHIP-2025-05 scopes `OP_CHECKSIGVERIFY`'s covered bytecode to the invoked function body; Pattern 3B inlines `hybrid_prefix` and signs the full outer `redeemScript`).
    2. Compute `mid = SHA256(preimage)` and `M = SHA256(mid)` (raw internal byte order).
    3. Produce a 64-byte BCH Schnorr signature `secp_sig` over `M` (never DER ECDSA).
    4. Produce a 7,856-byte FIPS 205 Pure SLH-DSA-SHA2-128s signature `slhdsa_sig` over `M` with empty context `ctx = ""`.
    5. Pack `compound_sig = 0x40 || secp_sig || slhdsa_sig || ht` and push `[compound_sig, mid, filler(1,024 zero bytes)]` in `input_0`.
- **Hardcode `init` in the locking/redeem script.** Because BCH does not enforce `MINIMALIF`, always pass `init` as `<1>` or `<0>` from the locking/redeem script (or an internal boolean opcode)—never unchecked from `input_0`.
- **Local VM evaluation and tail retry.** Evaluate the completed unlocking script locally against `BCH_2026_05` VM limits before broadcasting. If `hashDigestIterations` exceeds `floor((L + 41) / 2)` or `opCost` exceeds `(L + 41) * 800` (<0.1% of signatures at default 1,024-byte padding), re-run step 4 with a fresh `opt_rand` (hedged signing) to roll a lighter WOTS+ digest without altering the transaction.
- **Sighash discipline.** Because the unmodified template accepts all valid BCH sighash flags, wallets must enforce their own signing policy (normally `SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS`, `0x61`), and covenants requiring a pinned flag should prepend the 8-byte `OP_OVER` guard from Pattern 1.

## Revisions

**Revision 2.0**
- Factored `verifier_body` (676B, `SHA256 = 0xf6cf2294...c8e0`) into `hybrid_prefix` (61B) + standalone-reusable `slhdsa_cds_body` (615B, `SHA256 = 0xbc31404b...b9a7`), with new mainnet spend vector [TX `db797e72...4da9`](https://bchexplorer.cash/tx/db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9).
- Adopted `OP_CHECKDATASIG`-style `(4 -> 1)` stack interface (`[compound_sig, mid, compound_pk, init] -> [valid]`), decoupling key authentication (standalone `prevout_0` segment `[2]` embeds raw 66-byte `compound_pk` + `<1>`) and adding strict `NULLFAIL` (`"" -> 0`, non-empty invalid -> abort) plus an explicit `init` boolean for future multi-invocation reuse.
- Moved internal helper functions to the 4-byte `'SLH'` namespace (`0x534c4800..0x534c4811`, with `'SLH'` / `'SLH-DSA'` as optional outer MAST conventions).
- Hoisted constant `0x000000` ADRS padding out of `fn_merkle` (66B) and `fn_wots_pk` (143B), consumed WOTS+ `prefix` in step 14 (`0x7c5e` / `0x77`), and switched WOTS+ checksumming to backward `OP_RSHIFTBIN` with `OP_IFDUP OP_NOT OP_UNTIL`, saving ~233k `opCost` per spend (~408k `opCost` remaining at the hash ceiling) and adding Bitauth IDE `[[ ... ]]` stack labels.

**Revision 1.2**
- Clarified single-execution-per-input behavior of `v1`'s `verifier_body` under `OP_DEFINE` (resolved in Revision 2.0 via the `init` flag).

**Revision 1.1**
- Docs and tooling polish only (no bytecode or canonical `SHA256` changes).
- Aligned DSProof notes with BCHN (`scriptCode` pinning vs. node policy, existing CashTokens support, `hashUtxos` wire gap, `compound_pk`-only reconstruction).
- Fixed accounting nits, MAST `OP_INVOKE` `scriptCode` scoping (CHIP-2025-05), and draft CHIP-2026-12 notes (unsettled status, possible consensus carve-out, Path B `OP_INPUTINDEX` caveat).
- Tightened Appendix A QROM bounds (chosen-`r` mod-`n` wraparound and non-uniform `(q_t, K_t)` query sums).
- Streamlined `templates/check-metrics.mjs` with canonicality checks.

**Revision 1**
- Initial public specification of the standardized 4-part `P2SH32` hybrid `Schnorr-secp256k1 + SLH-DSA-SHA2-128s` verifier ([`v1` mainnet TX `d6566a2f...e341`](https://bchexplorer.cash/tx/d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341)), canonical PQ-namespaced 639-byte `verifier_body` (`0x505100..0x505111`, `SHA256 = 0x9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a`), non-malleable `input_0` budget padding, VM resource accounting, zero-edit composition patterns, CHIP-2026-12 migration context, and formal CS + CDS soundness proof (Appendix A).

## License

[MIT No Attribution](https://opensource.org/license/mit-0/).

## Acknowledgments

This work builds directly on `mainnet_pat`'s pioneering first mainnet SPHINCS+ verifier for Bitcoin Cash—which proved that FIPS 205 verification fits inside `BCH_2026_05` Script—and on CHIP-2026-06's compound wire format and scheme analysis. Thanks to the Bitcoin Cash VM upgrade authors for targeted VM limits, BigInt arithmetic, bounded loops, functions, bitwise operations, and P2S standardness, without which pure-Script post-quantum verification would remain impossible.

## References

1. Google Quantum AI: [Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf) (2026)
2. mainnet_pat, bitcoincashautist: [CHIP-2026-06: Post-Quantum and Hybrid Signatures](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) (2026)
3. NIST: [FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) (2024)
4. Dreyzehner, J.: [CHIP-2021-05: Targeted Virtual Machine Limits](https://github.com/bitjson/bch-vm-limits/) (2025)
5. Dreyzehner, J.: [CHIP-2024-07: High-Precision Arithmetic for Bitcoin Cash](https://github.com/bitjson/bch-bigint/) (2025)
6. Dreyzehner, J.: [CHIP-2021-05: Bounded Looping Operations](https://github.com/bitjson/bch-loops) (2026)
7. Dreyzehner, J.: [CHIP-2025-05: Function Definition and Invocation Operations](https://github.com/bitjson/bch-functions) (2026)
8. Dreyzehner, J.: [CHIP-2025-05: Re-Enable Bitwise Operations](https://github.com/bitjson/bch-bitwise) (2026)
9. Dreyzehner, J.: [CHIP-2024-12: Pay to Script](https://github.com/bitjson/bch-p2s) (2026)
10. General Protocols: [CHIP-2021-02: Native Introspection Opcodes](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) (2022)
11. Bitcoin Cash Specification: [HF-20180820: OP_CHECKDATASIG and OP_CHECKDATASIGVERIFY](https://documentation.cash/protocol/forks/op_checkdatasig.html) (2018)
12. Bitcoin Cash Specification: [2019-05-15 Schnorr Signature Specification](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) (2019)
13. Dreyzehner, J.: [CHIP-2022-02: CashTokens (incl. P2SH32)](https://cashtokens.org/docs/spec/chip) (2023)
14. bitcoincashautist: [CHIP-2026-12: Quantum-Resistant Bitcoin Cash (A Challenge-Based Transition Protocol)](https://gitlab.com/0353F40E/pqcm) (2026)
