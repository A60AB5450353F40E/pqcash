**Hybrid Post-Quantum Signatures in Bitcoin Cash Script (Schnorr-secp256k1 + SLH-DSA-SHA2-128s)**

    Author: bitcoincashautist, mainnet_pat
    Last Edit Date: 2026-12-07 (revision 1.2)

**Abstract.** Post-quantum (PQ) signature proposals for Bitcoin-derived networks generally assume that native opcode support via consensus hard fork is a prerequisite, because stateless hash-based schemes require thousands of hash evaluations per spend. While consensus proposals such as CHIP-2026-06 offer the cleanest long-term path for native verification and Double-Spend Proof (DSP) coverage, Bitcoin Cash's May 2025 and May 2026 virtual machine upgrades make a complete FIPS 205 Pure SLH-DSA-SHA2-128s verifier executable in pure BCH Script today, with no consensus change.

Building on `mainnet_pat`'s first mainnet SPHINCS+ contract—which verified atomic SLH-DSA signatures over an introspection-constructed sighash—we present a modular, DSProof-ready, non-malleable hybrid `Schnorr-secp256k1 + SLH-DSA-SHA2-128s` verifier with byte-for-byte wire parity with CHIP-2026-06 v0.2. Four design choices bring the verifier comfortably inside consensus limits while making it composable across arbitrary contracts: runtime meta-programming of the WOTS+ hash-chain dispatch table via `OP_DEFINE` paired with non-malleable VM-budget padding, AND-composed hybrid authentication, sighash *verification* rather than *construction* via `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` over a strictly 64-byte BCH Schnorr signature, and a standardized 4-part `P2SH32` template separating a 12-byte self-pinning preamble, a 6-byte filler check, per-UTXO key commitment, and a static, PQ-namespaced (`0x505100..0x505111`) 639-byte `verifier_body`. The verifier body is a pure, audit-once `(4 -> 1)` module with a single constant `SHA256` across all UTXOs and contracts—supporting all BCH sighash flags, external sighash gating via `OP_PICK`, MAST-style lazy loading via `<0x5051> OP_DEFINE`, and 128-bit post-quantum binding soundness in the Quantum Random Oracle Model for SHA-256.

**Keywords:** Blockchain · Post-Quantum Cryptography · SLH-DSA · SPHINCS+ · Hybrid Signatures · Schnorr · DSProofs · Bitcoin Cash Script.

## Introduction

Bitcoin Cash secures funds with elliptic-curve signatures over secp256k1, whose discrete-logarithm assumption falls to Shor's algorithm on a sufficiently large fault-tolerant quantum computer[\[1\]](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf). Consensus proposals such as CHIP-2026-06[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) address this by overloading `OP_CHECKSIG` with a scheme registry and vendored C verifiers. Until such an upgrade activates—or for covenant protocols that want quantum-resistant authorization without waiting on consensus changes—users and contract authors need a construction that executes on mainnet today.

Pure-Script emulation of post-quantum signatures was long regarded as infeasible under Bitcoin Script limits. Leading lattice schemes (ML-DSA, FN-DSA) hash with SHAKE-256 (SHA-3), which Script lacks, while stateless hash-based schemes (FIPS 205 SLH-DSA / SPHINCS+[\[3\]](https://csrc.nist.gov/pubs/fips/205/final)) require roughly 2,100 SHA-256 invocations per spend. Two consecutive BCH VM upgrades removed those barriers: targeted VM limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) and 10,000-byte integers[\[5\]](https://github.com/bitjson/bch-bigint/) in May 2025 lifted the 520-byte element cap to 10,000 bytes and scaled hash-iteration and operation-cost budgets with unlocking length; bounded loops[\[6\]](https://github.com/bitjson/bch-loops), functions[\[7\]](https://github.com/bitjson/bch-functions), bitwise operations[\[8\]](https://github.com/bitjson/bch-bitwise), and P2S standardness[\[9\]](https://github.com/bitjson/bch-p2s) in May 2026 supplied compact iteration, subroutines, and standard relay up to the 10,000-byte unlocking ceiling.

This construction evolved in five stages:

1. **First mainnet SPHINCS+ verifier (`mainnet_pat`).** Demonstrated that FIPS 205 SLH-DSA-SHA2-128s verifies inside `BCH_2026_05` consensus limits as an atomic (non-hybrid) contract, using native introspection opcodes[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) to rebuild the transaction sighash preimage on-chain for a fixed sighash flag (`0x61`).
2. **Meta-programmed WOTS+ function table and non-malleable budget padding.** Replaced runtime inner loops and static chain unrolling with a compact startup loop that dynamically synthesizes WOTS+ chain functions via `OP_DEFINE`, and generated multi-byte zero literals via `OP_NUM2BIN`. Because shrinking the verifier reduced total unlocking length below the `hashDigestIterations` threshold, a 1,024-byte zero filler is pushed in `input_0` and strictly verified via `<0> <1024> OP_NUM2BIN OP_EQUALVERIFY`—buying the required VM hash budget without exposing malleability or bloating `redeemScript` (which stays 690 bytes, cutting `[0]`'s self-pinning hash cost by more than half).
3. **Hybridization (`secp256k1 + SLH-DSA`).** Adopted CHIP-2026-06's AND-composed compound key and compound signature layout so that breaking either secp256k1 (via a quantum computer) or SLH-DSA (via a young wallet signer bug or cryptanalytic advance) alone cannot steal funds.
4. **CS + CDS sighash verification and 1-bit malleability removal.** Replaced on-chain sighash *construction* with sighash *verification* by checking the exact same 64-byte BCH Schnorr signature under both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` against a 32-byte mid-hash `mid = SHA256(preimage)`. Strictly enforcing the 64-byte Schnorr prefix (`<0x40>`) closed ECDSA's 1-bit `R_y` sign-flip gap, eliminated introspection from the cryptographic core, and restored native support for every valid BCH sighash flag.
5. **DSProof self-pinning, modular `verifier_body`, and `"PQ"` function namespace.** Refactored the standalone script into a 4-part `P2SH32` standard template featuring a 12-byte `OP_ACTIVEBYTECODE` self-pinning preamble for unambiguous Double-Spend Proof induction, lifted `pk_hash` out of `verifier_body` so every deployment shares one constant `SHA256(verifier_body)`, and placed all 18 internal `OP_DEFINE` slots inside the collision-safe `0x505100..0x505111` (`"PQ"`) namespace.

## Comparison With Native Opcode Overloading (CHIP-2026-06)

This script and CHIP-2026-06 v0.2[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) are complementary rather than competing: both verify the exact same `secp256k1 + FIPS 205 Pure SLH-DSA-SHA2-128s` compound wire format (`0x08` dispatch byte, `0x40`-framed 64-byte Schnorr leg, 7,856-byte SLH-DSA leg, single trailing sighash byte). Neither locks users into a single commitment width: CHIP-2026-06 supports `P2PKH20`, `P2PKH32`, `P2SH20`, and `P2SH32`, while this script defaults to `P2SH32` (128-bit PQ pre-spend security) and can also be wrapped in `P2SH20` (~80-bit Grover preimage resistance) if compact legacy addresses are preferred (replacing segment `[0]` with `<0xa914> OP_ACTIVEBYTECODE OP_HASH160 <0x87> OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY` or omitting `[0]` if no DSProof support is needed).

| Property | This Script (BCH_2026_05) | CHIP-2026-06 v0.2 (Native Overload) |
| --- | --- | --- |
| Consensus change required | None (deployable today) | Hard fork (Upgrade 13, tentative 2028) |
| Output / commitment options | P2SH32 (default, 128-bit PQ) or P2SH20 (~80-bit PQ) | P2PKH20, P2PKH32, P2SH20, or P2SH32 |
| Wire format parity | Exact (0x08 tag, 66B pk, 7,922B sig) | Exact (0x08 tag, 66B pk, 7,922B sig) |
| Single-input unlock size | 9,745 bytes | ~7,992 bytes (P2PKH) |
| Supported sighash flags | All BCH flags | All BCH flags |
| Double-Spend Proof (DSP) | Ready via 12B P2SH32 self-pinning (needs node policy) | Native P2PKH20 via existing opaque-blob wire |
| Validation cost model | ~4,360 SHA-256 iters, ~7.23M opCost (standard CashVM) | Native C verifier (sigcheck cost = 33) |
| Tail VM-limit retry risk | <0.1% (reroll via opt_rand) | None (worst-case sigcheck calibrated) |
| Custom contract composability | Drop-in (~1,288B room) or MAST via 0x5051 OP_DEFINE | Native OP_CHECKSIG / OP_CHECKDATASIG |

For long-horizon cold storage and quantum-resistant covenants today, the Script verifier removes consensus wait time at a ~1.75 KB per-spend overhead. Once CHIP-2026-06 activates, wallets holding the exact same hybrid keypairs migrate directly to native `OP_CHECKSIG` spends.

## Dependencies

Required by the verifier on `BCH_2026_05`:

| Capability | Since | Role |
| --- | --- | --- |
| OP_CHECKDATASIGVERIFY[\[11\]](https://documentation.cash/protocol/forks/op_checkdatasig.html) | 2018 | Binds Schnorr signature to SHA256(mid) = M |
| BCH Schnorr signatures[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) | 2019 | Unique nonce point R' via Jacobi symbol on R'.y |
| Native introspection[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) | 2022 | P2SH32 self-pinning preamble only (OP_ACTIVEBYTECODE, OP_INPUTINDEX, OP_UTXOBYTECODE); absent from verifier_body |
| P2SH32[\[13\]](https://cashtokens.org/docs/spec/chip) | 2023 | 128-bit PQ script-hash lock (P2SH20 optional for ~80-bit PQ) |
| Targeted VM limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) | 2025 | 10,000-byte element limit; length-scaled hash/opCost budgets |
| 10,000-byte integers[\[5\]](https://github.com/bitjson/bch-bigint/) | 2025 | 168-bit md and 144-bit WOTS+ nibble packing |
| Bounded loops[\[6\]](https://github.com/bitjson/bch-loops) | 2026 | WOTS+ table synthesis, FORS (14), XMSS (7), Merkle walks |
| Functions (OP_DEFINE/OP_INVOKE)[\[7\]](https://github.com/bitjson/bch-functions) | 2026 | Dynamic WOTS+ dispatch (0x505100..0f), fn_merkle (0x505110), fn_wots_pk (0x505111) |
| Bitwise operations[\[8\]](https://github.com/bitjson/bch-bitwise) | 2026 | OP_AND bitmasking and OP_LSHIFTNUM / OP_RSHIFTNUM |
| P2S standardness[\[9\]](https://github.com/bitjson/bch-p2s) | 2026 | Lifts 1,650-byte unlocking standardness cap to 10,000 bytes |

Note the clean separation: `verifier_body` itself uses **zero** introspection opcodes. Introspection appears exclusively in the 12-byte `[0]` self-pinning preamble of the standalone `P2SH32` template.

## The Standardized 4-Part P2SH32 Template and Verifier Primitive

The reference Libauth / Bitauth IDE templates live in `templates/` (and can be opened directly in Bitauth IDE via the convenience links below):

- **Blank template:** [templates/hybrid-schnorr-slhdsa-128s.template.json](templates/hybrid-schnorr-slhdsa-128s.template.json) ([Open in Bitauth IDE](https://ide.bitauth.com/import-gist/aa573de94b73a1078c80b39e81473c9c))
- **Mainnet spend vector ([TX `d6566a2f...e341`](https://bchexplorer.cash/tx/d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341)):** [templates/hybrid-schnorr-slhdsa-128s-debug.mainnet-d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341.json](templates/hybrid-schnorr-slhdsa-128s-debug.mainnet-d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341.json) ([Open in Bitauth IDE](https://ide.bitauth.com/import-gist/cfc3759fb8138126d8475055074624ef); `verifier_body` inlined into `prevout_0` for interactive stack stepping in `input_0`; `BCH_2026_05` measured: `L = 9,745B`, `opCost = 6,966,007 / 7,828,800`, `hashDigestIterations = 4,040 / 4,893`, `sigChecks = 2 / 227`)
- **Verification & metrics script:** [templates/check-metrics.mjs](templates/check-metrics.mjs) (verifies `BCH_2026_05` execution, `SHA256(verifier_body)`, and VM budget metrics via `@bitauth/libauth`)
- **Canonical `SHA256(verifier_body)`:** `0x9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a`

### Standardized 4-Part `prevout_0` Structure

To make the standalone `P2SH32` output trivially recognizable by wallets, indexers, and future DSProof relays without re-parsing the cryptographic body, `prevout_0` is partitioned into four fixed segments totaling 690 bytes:

```text
// [0] P2SH32 self-pinning preamble (12B): bind signed redeemScript to exact UTXO locking bytecode
<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT
OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY

// [1] Non-malleable VM budget padding check (6B): verifies 1,024 zero-byte filler from input_0
<0> <1024> OP_NUM2BIN OP_EQUALVERIFY

// [2] Per-UTXO key commitment: HASH256(compound_pk) (33B push)
</* hash256(compound pubkey) */>

// [3] Static, auditable verifier body (639B)
//     SHA256 = 0x9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a
verifier_body
```

| Segment | Serialized Size | Variability | Purpose |
| --- | --- | --- | --- |
| [0] Self-pinning preamble | 12 bytes | Constant | Cryptographically binds signed scriptCode to exact UTXO P2SH32 locking bytecode |
| [1] VM budget padding check | 6 bytes | Constant (tunable F) | Enforces non-malleable 1,024-byte zero filler pushed by input_0 without bloating redeemScript |
| [2] Key commitment push | 33 bytes | Per-UTXO | Pushes 32-byte HASH256(compound_pk) onto stack for verifier_body |
| [3] verifier_body | 639 bytes | Constant | Pure (4 -> 1) hybrid verifier with canonical SHA256 0x9103374c...fb1a |

### Why Segment `[0]` Hardens P2SH32 for Double-Spend Proofs

In Bitcoin Cash's sighash algorithm, `OP_CHECKSIG` commits to `scriptCode` (the executed redeemScript) rather than the UTXO's `scriptPubKey` unless `SIGHASH_UTXOS` (`0x20`) is set. While a full node validating a DSProof looks up `txOut` from its UTXO/mempool view and can check `txOut.scriptPubKey` directly as a matter of relay policy, nothing in consensus prevents an arbitrary `redeemScript` from being reused inside a `P2SH20` downgrade, a bare script, or a larger multi-branch script truncated by `OP_CODESEPARATOR`—nor can a verifier inspecting `(tx1_sig, tx2_sig, redeemScript)` deduce the locking template from the signed `scriptCode` alone.

Placing `[0]` as the **very first instruction** of `prevout_0` adds consensus-level `scriptCode`-to-`scriptPubKey` pinning on top of node policy checks:

1. **Exact `scriptCode` identity:** Because no `OP_CODESEPARATOR` precedes `[0]` and none appears before `OP_CHECKSIGVERIFY` in `[3]`, `OP_ACTIVEBYTECODE` returns the exact full `redeemScript` that `OP_CHECKSIGVERIFY` signs as `scriptCode`.
2. **Consensus-enforced `P2SH32` binding:** Constructing `0xaa20 || HASH256(redeemScript) || 0x87` and asserting equality with `OP_INPUTINDEX OP_UTXOBYTECODE` guarantees at consensus time that any valid signature over `prevout_0` can only spend that exact standalone `P2SH32` lock—even without `SIGHASH_UTXOS`—ruling out bare-script execution, `P2SH20` downgrades, or `OP_CODESEPARATOR`-prefix embedding. (Because `OP_UTXOBYTECODE` excludes any CashTokens prefix, `[0]` works identically on token-bearing UTXOs.)
3. **Simple node policy matching:** Because segments `[0]`, `[1]`, and `[3]` are fixed byte sequences (matchable by prefix and constant `SHA256(verifier_body)`), a full node extending DSProof policy to this canonical template can match `txOut.scriptPubKey == P2SH32(HASH256(redeemScript))`, confirm single-signer canonical structure without running general VM script execution, and validate conflicting signatures directly.

This supports a two-phase DSProof relay upgrade path:

- **Pre-quantum (compact Schnorr-only DSP):** Following BCHN's existing mempool-assisted DSP model—which looks up the spent `txOut` from the UTXO set / mempool and recovers the spender's public key from one conflicting `spendingTx` in `mempool.mapNextTx`—a node already has `redeemScript` (pinned to `txOut.scriptPubKey` by `P2SH32` and `[0]`) and `compound_pk` (pinned by `[2]`), so the DSP message only needs to carry the 65-byte `secp_sig || ht` per spender, matching P2PKH compactness. Alternatively, because `[0]`, `[1]`, and `[3]` are fixed constants, a wire format carrying the 66-byte `compound_pk` once per proof can reconstruct the exact 690-byte `redeemScript` and validate directly against `txOut` without requiring `spendingTx` in the mempool.
- **Post-quantum (full hybrid DSP):** Once a quantum adversary can derive `secp_sk` within mempool propagation time, a Schnorr-only DSP validator could be griefed with false-positive proofs over arbitrary consensus-invalid conflicting spends (carrying forged Schnorr signatures without a valid `slhdsa_sig`). At that point, DSP messages must additionally carry the 7,856-byte `slhdsa_sig` leg per spender (`mid` is omitted because the validator computes the sighash digest from the transaction preimage fields), verify both legs, and require differing sighash digests (`M_1 ≠ M_2`).

*(Note: current mainnet node relay policy covers P2PKH spends only—already supporting token-bearing UTXOs via local `txOut.tokenDataPtr` lookup—while rejecting `SIGHASH_UTXOS` because the 2020-09-20 `dsproof-beta` wire format lacks `hashUtxos`. Recognizing this canonical `P2SH32` template in node policy lets a validator verify `HASH256(redeemScript)` against `txOut.scriptPubKey`, verify `HASH256(compound_pk)` against `[2]`, and check both spenders' signatures directly via `DSPSignatureChecker`—and adding `hashUtxos` on the wire extends coverage to `SIGHASH_UTXOS` spends.)*

### Unlocking Stack and Wire Format

On entry to `prevout_0`, the unlocking script (`input_0`) pushes four items onto the main stack, bottom to top: `[compound_sig, compound_pk, mid, filler]`. Segment `[0]` leaves the stack unchanged, segment `[1]` verifies and pops `filler`, and segment `[2]` pushes `pk_hash`—handing `verifier_body` the exact 4-item stack `[compound_sig, compound_pk, mid, pk_hash]`.

| Element | Length (Bytes) | Layout | Role |
| --- | --- | --- | --- |
| compound_sig | 7,922 | 0x40 \|\| secp_sig (64B) \|\| slhdsa_sig (7,856B) \|\| ht (1B) | Hybrid signature and sighash flag |
| compound_pk | 66 | secp_pk (33B) \|\| 0x08 \|\| slhdsa_pk (32B) | Compressed secp256k1 key, 0x08 tag, SLH-DSA key |
| mid | 32 | SHA256(sighash_preimage) | First SHA-256 pass of BCH double-SHA256 sighash |
| filler | 1,024 | 0x00 * 1,024 (verified & popped by [1]) | Non-malleable VM hashDigestIterations padding |
| pk_hash (pushed by [2]) | 32 | HASH256(compound_pk) | Key commitment (128-bit PQ preimage security) |

Both `compound_sig` and `compound_pk` match CHIP-2026-06 v0.2 byte for byte (`0x08` = `SLH-DSA-SHA2-128s`, bare fixed-length keys in canonical ascending order `secp256k1 < SLH-DSA-SHA2-128s`, framed variable-length secp leg `0x40 || 64B Schnorr`, bare 7,856-byte SLH-DSA leg, single trailing `ht`). The SLH-DSA leg follows FIPS 205 Pure SLH-DSA-SHA2-128s[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) (Algorithm 24, `ctx = ""`, `n=16, h=63, d=7, h'=9, a=12, k=14, w=16, m=30`):

- `slhdsa_pk` (32 bytes): `PK.seed (16B) || PK.root (16B)`.
- `slhdsa_sig` (7,856 bytes): `R (16B) || SIG_FORS (2,912B) || SIG_HT (4,928B)`.
    - `SIG_FORS`: 14 trees × (16-byte secret leaf + 192-byte height-12 auth path) = 2,912 bytes.
    - `SIG_HT`: 7 layers × (560-byte WOTS+ signature + 144-byte height-9 XMSS auth path) = 4,928 bytes.
- `ht` (1 byte): Any valid BCH sighash flag (`SIGHASH_FORKID` mandatory by consensus; `ALL`/`NONE`/`SINGLE`, `ANYONECANPAY`, and `SIGHASH_UTXOS` all work natively).

### Seven-Stage Execution Pipeline Inside `verifier_body`

1. **Key Commitment, `mid` Check, and CS + CDS Verification (Section 1).** Checks `<2> OP_PICK OP_HASH256 OP_EQUALVERIFY` against the top-of-stack `pk_hash`, enforces `len(mid) == 32`, checks `len(compound_pk) == 66` and dispatch byte `0x08`, and splits `compound_sig` while strictly requiring length prefix `0x40` (64-byte Schnorr) and exact `7,857`-byte remainder (`7,856B` SLH-DSA + `1B` `ht`). It runs `OP_CHECKSIGVERIFY` on `(secp_sig || ht, secp_pk)` and `OP_CHECKDATASIGVERIFY` on `(secp_sig, mid, secp_pk)`, computes `M = SHA256(mid)`, and arranges `[slhdsa_sig, slhdsa_pk, M]`.
2. **Meta-Programmed WOTS+ Table Construction (Section 2).** Loops downward from `k = 14` to `1`, synthesizing bytecode for Functions `0x505100..0x50510f` via `OP_DEFINE`. Each iteration prepends `OP_OVER || OP_k || wots_step_suffix` onto `Fn(k+1)` and defines `0x5051 || byte(k)`, so invoking `Fn(0x5051 || byte(d))` executes steps `d..14` as straight-line bytecode with zero loop overhead inside WOTS+ chains.
3. **Core Subroutine Registration (Section 3).** Registers `fn_merkle` as `0x505110` and `fn_wots_pk` as `0x505111`.
4. **Key/Signature Splitting and `H_msg` (Section 4).** Splits `PK.seed`, `PK.root`, `R`, `SIG_FORS`, and `SIG_HT`; computes the 30-byte Pure SLH-DSA digest with domain separator `0x0000` (`ctx = ""`) and MGF1 counter `0x00000000`; pads `PK.seed` with 48 zero bytes (via `<0> <48> OP_NUM2BIN`) to a full 64-byte SHA-256 block; and extracts `md` (168-bit BigInt), `idx_tree` (54-bit), and `idx_leaf` (9-bit).
5. **FORS Verification (Section 5).** Loops over all 14 FORS trees, extracting 12-bit indices from `md` (MSB-first `base_2b`), hashing each secret leaf under `FORS_TREE` (type `3`), walking 12 Merkle levels via `0x505110`, and compressing the 14 roots under `FORS_ROOTS` (type `4`) into the 16-byte `fors_pk`.
6. **XMSS Hypertree Verification (Section 6).** Loops over all 7 layers, invoking `0x505111` (`wots_pkFromSig`) and `0x505110` (height-9 XMSS Merkle walk, type `2`), shifting `idx_tree` right by 9 bits per layer.
7. **Cleanup and Root Comparison (Section 7).** Drops all intermediates, restores the altstack to its exact pre-call state, and compares the recovered root against `PK.root` via `OP_EQUAL`.

## Function Registry (`0x5051` / `"PQ"` Namespace)

All 18 internal `OP_DEFINE` / `OP_INVOKE` identifiers reside in the 3-byte `0x5051` (`"PQ"` in ASCII) namespace rather than small-integer slots (`0..17`), preventing collisions with host contracts and compilers such as CashScript while leaving the 2-byte prefix `0x5051` itself free for outer contracts to define `verifier_body`.

| Function ID | Name | Registration | Stack Input (Bottom to Top) | Stack Output | Behavior |
| --- | --- | --- | --- | --- | --- |
| 0x5051 | verifier_body (convention) | Outer contract (optional) | [compound_sig, compound_pk, mid, pk_hash] | [valid (bool)] | Reserved convention for MAST-style outer contracts invoking verifier_body |
| 0x505100 | wots_chain_0 | Dynamic (Sec. 2) | [prefix, x] | [prefix, x_15] | Runs steps 0..14 (15 hashes); step 0 uses 0x780100 |
| 0x505101..0x50510e | wots_chain_d | Dynamic (Sec. 2) | [prefix, x] | [prefix, x_15] | Runs steps d..14 (15 - d hashes); step k uses OP_OVER OP_k |
| 0x50510f | wots_chain_15 | Dynamic (Sec. 2) | [prefix, x] | [prefix, x] | Empty body (<0>); 0 hashes for digit d = 15 |
| 0x505110 | fn_merkle | Static (Sec. 3) | [adrs_prefix, auth_path, leaf_idx, leaf_node, tree_height] | [root_node] | Walks tree_height Merkle levels with truncated SHA-256 |
| 0x505111 | fn_wots_pk | Static (Sec. 3) | [layer_tree_prefix, kp_be4, wots_sig, msg_16B] | [wots_pk_16B] | Computes WOTS+ checksum, invokes 0x5051\|\|byte(d) on 35 chains, hashes under WOTS_PK |

Two small encoding details keep dispatch canonical across all 16 digits:

- Step `0` is prepended outside the `OP_BEGIN ... OP_UNTIL` loop using `<0x780100>` (`OP_OVER <0x00>`) because `OP_0` (`0x00`) pushes an empty byte string rather than the 1-byte zero required by compressed ADRS encoding, whereas steps `1..14` map directly to `OP_1..OP_14` (`0x51..0x5E`).
- Inside `fn_wots_pk`, the dynamic target ID is built with `<0x5051> OP_SWAP <1> OP_NUM2BIN OP_CAT`, ensuring digit `0` (empty VM integer) serializes as `0x00` (`0x505100`) and digits `1..15` serialize as `0x01..0x0f` (`0x505101..0x50510f`).

Crucially, `verifier_body` never reads stack items deeper than its 4 arguments and pops every element it pushes onto the altstack. It is a **fail-fast `(4 -> 1)` verifier** with internal call depth 2 (`0x505111 -> 0x50510d`): Section 1 aborts via `*VERIFY` on malformed inputs, wrong `pk_hash`, or failed Schnorr/CDS checks, while Section 7 exits with `OP_EQUAL` so tail calls satisfy `CLEANSTACK` directly without an extra `OP_1`.

## Operational Boundaries and VM Resource Budgets

Under `BCH_2026_05` consensus and standard relay rules, every spending input is bounded by a 10,000-byte unlocking bytecode cap, a 10,000-byte stack element cap, and length-scaled budgets driven by `L = len(unlockingBytecode)`.

### Unlocking Bytecode Breakdown (Standard 4-Part `P2SH32` Template)

| Component | Serialized Size (Bytes) | Encoding |
| --- | --- | --- |
| compound_sig push | 7,925 | OP_PUSHDATA2 (3B) + 7,922B |
| compound_pk push | 67 | Direct push 0x42 (1B) + 66B |
| mid push | 33 | Direct push 0x20 (1B) + 32B |
| filler push | 1,027 | OP_PUSHDATA2 (3B) + 1,024 zero bytes |
| redeemScript push header | 3 | OP_PUSHDATA2 (3B) |
| [0] Self-pinning preamble | 12 | OP_ACTIVEBYTECODE + OP_UTXOBYTECODE check |
| [1] VM budget padding check | 6 | <0> <1024> OP_NUM2BIN OP_EQUALVERIFY |
| [2] pk_hash push | 33 | Direct push 0x20 (1B) + 32B |
| [3] verifier_body | 639 | Sections 1..7, fn_merkle (71B), fn_wots_pk (147B) |
| Total unlockingBytecode | 9,745 | 255B spare headroom under 10,000B limit |

### VM Budget Profile

| Resource | Standard Limit Formula | Budget at L = 9,745 | Typical Verifier Usage | Status |
| --- | --- | --- | --- | --- |
| unlockingBytecode | 10,000 bytes | 10,000 | 9,745 | 255B spare |
| Max stack element | 10,000 bytes | 10,000 | 7,922 (compound_sig) | Safe |
| sigChecks | floor((L + 41) / 43) | 227 | 2 (CS + CDS) | Abundant |
| opCost | (L + 41) * 800 | 7,828,800 | ~7,226,000 avg (~92.3%; ~7.66M near hash ceiling) | Tight (co-binding) |
| hashDigestIterations | floor((L + 41) / 2) | 4,893 | ~4,360 avg (~159 std dev) | Primary binding constraint |

*(Under CHIP-2021-05, `floor((L + 41) / 2)` and `192` `opCost` per hash iteration are the **standard relay** limits; block consensus relaxes these to `floor((L + 41) * 7 / 2)` = `34,251` hash iterations and `64` `opCost` per hash iteration, while keeping the `(L + 41) * 800` `opCost` ceiling.)*

### Hash-Iteration Accounting and the 1,024-Byte Filler

Under CHIP-2021-05[\[4\]](https://github.com/bitjson/bch-vm-limits/), a single-round SHA-256 call over `b` bytes consumes $1 + \lfloor (b + 8) / 64 \rfloor$ compression iterations; double-hash operations (`OP_HASH256` and `OP_CHECKSIGVERIFY`) add `+1` for the final 32-byte pass. Every SLH-DSA-SHA2-128s tweakable hash prefixes the 64-byte padded `PK.seed` and a 22-byte compressed `ADRS`, placing WOTS+ steps and FORS leaves at 102 bytes and Merkle internal nodes at 118 bytes—each costing **2 iterations per hash** (and exactly **1,623** standard `opCost` per WOTS+ step, or 1,367 under consensus rules):

- **`P2SH32` lock + segment `[0]` self-pinning**: Two `OP_HASH256` evaluations over the 690B `redeemScript` (once in the `P2SH32` locking script, once via `OP_ACTIVEBYTECODE OP_HASH256`) = **24 iterations** (moving the 1,024B zero blob out of `redeemScript` into `input_0` cuts this from 56 to 24, and saves a further 16 iterations in `OP_CHECKSIGVERIFY`'s `scriptCode` preimage—48 iterations saved overall).
- **Segment `[1]` filler check**: `<0> <1024> OP_NUM2BIN OP_EQUALVERIFY` = **0 iterations** (`1,427` `opCost`; `2,551` including `input_0`'s push).
- **Section 1 & `H_msg`**: `OP_HASH256` on 66B `compound_pk` (3) + `OP_CHECKSIGVERIFY` over the 849B/881B top-level BIP143/BCH signing serialization (15; 16–17 on token-bearing UTXOs, where any ≥ 34B CashTokens prefix crosses 888B with `SIGHASH_UTXOS`, ≥ 71B crosses 952B, and ≥ 39B crosses 888B without `SIGHASH_UTXOS`) + `OP_CHECKDATASIGVERIFY` single-round SHA-256 on 32B `mid` (1) + `OP_SHA256` on 32B `mid` (1) + two 2-block hashes in `H_msg` (4) = **24 iterations**.
- **FORS verification (`k=14, a=12`)**: 14 × 2 = 28 leaf + 14 × 12 × 2 = 336 Merkle + 5 (`FORS_ROOTS`, 310B) = **369 iterations**.
- **XMSS fixed work (`d=7, h'=9`)**: 7 × 9 × 2 = 126 Merkle + 7 × 11 = 77 (`WOTS_PK`, 646B) = **203 iterations**.
- **WOTS+ hash chains (variable)**: Across 7 layers × 35 chains (245 chains), each nibble `d_i` ∈ {0, …, 15} runs `15 - d_i` steps. Each layer averages 240 message steps plus ~27 checksum steps, totaling ≈ 1,870 steps, or **≈ 3,740 iterations** (σ ≈ 159 iterations across 7 layers, with mild right-skew from checksum carry transitions).

Fixed work totals exactly **620 iterations**, giving `total = 620 + 2W` (for example, the mainnet debug vector's measured `4,040` iterations corresponds to exactly `W = 1,710` WOTS+ steps). Expected consumption is **≈ 4,360 iterations** and **≈ 7.23M standard `opCost`** against standard relay budgets of **4,893 iterations** (~533 iterations margin, ≈ 3.34σ, >99.9% first-try pass rate) and **7,828,800 `opCost`** (~603k average margin; ~171k remaining even at the 4,892-iteration ceiling, `W = 2,136`). Without the 1,024-byte filler, `L = 8,712` bytes yields only 4,376 iterations and 7,002,400 `opCost`—causing the vast majority of valid signatures to fail on `opCost` and nearly half to fail on `hashDigestIterations`. In the rare upper tail (<0.1%), the signer simply re-signs with FIPS 205 hedged signing (fresh `opt_rand` rerolls `R` and all downstream digests without modifying the transaction) or increments `nLockTime`.

## Extending and Composing `verifier_body` Without Editing It

Because `verifier_body` is a pure `(4 -> 1)` function with a single constant `SHA256` and a collision-safe `0x505100..0x505111` namespace, contract authors **audit `verifier_body` once and never modify its internals**.

### The Filler-Replacement Rule

Inside custom contracts that embed `verifier_body` inline, custom opcodes and extra unlocking arguments replace `[1]`'s zero-byte filler 1-for-1 without reducing the hash budget. Let `B_code` be the byte length of added opcodes, `B_args` be the serialized byte length of any extra unlocking pushes, and `H_extra` be extra SHA-256 iterations incurred by the custom logic—including any additional hashing from inline `redeemScript` growth in the `P2SH32` lock, segment `[0]` (if kept), and `OP_CHECKSIGVERIFY`'s `scriptCode` preimage (up to 3 iterations per 64 bytes of `B_code`). Set the reduced filler length `F` (in bytes) in `<0> <F> OP_NUM2BIN OP_EQUALVERIFY` to:

$$
F = \max\!\big(0,\; 1024 - B_{\text{code}} - B_{\text{args}} + 2 H_{\text{extra}}\big)
$$

subject to the 10,000-byte unlocking ceiling:

$$
B_{\text{code}} + B_{\text{args}} + F \le 1{,}279 \text{ bytes}
$$

*(Note: custom contracts must also respect `opCost`, which averages ~92.3% of standard budget in the standalone template and nets `798` `opCost` per byte of `F` after the `1` `opCost`/byte charged each by `input_0`'s push and `OP_NUM2BIN`; if added logic incurs `C_extra` `opCost`—including `192 * H_extra` for extra standard-relay hash iterations plus `100` per extra unlocking push and `B_args` for extra pushed bytes—ensure $F \ge \max(0,\; 1024 - B_{\text{code}} - B_{\text{args}} + \lceil C_{\text{extra}} / 798 \rceil)$ as well. The `1,279`-byte ceiling assumes `F >= 256` (3-byte push header and 3-byte `<F>`); shrinking `F` below push-encoding boundaries (`256`, `128`, `76`, `17`) recovers 1–4 extra bytes of headroom while trimming 0–2 iterations from the hash budget. When `F = 0`, omitting `[1]`'s 6-byte check and the 3-byte filler push header recovers 9 bytes to `1,288` bytes; omitting `[0]`'s 12-byte self-pinning preamble in custom non-template contracts recovers a further 12 bytes and 12 `hashDigestIterations`, raising total inline headroom to `1,300` bytes. If custom logic pushes `F` against the ceiling, signers can recover 200–300 iterations and ~162k–243k standard `opCost` by grinding `opt_rand` across a few dozen candidate signatures.)*

### Pattern 1: Prepending Constraints and Sighash Gating via `OP_PICK`

Place timelocks, CashTokens introspection checks, or sighash-flag policies between `[1]` (reduced filler check) and `[2]` (`pk_hash`). Invalid spends fail fast before SLH-DSA runs, and `[2] + [3]` remain untouched.

Enforcing a specific sighash flag (such as `SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS`, `0x61`) requires **zero edits to `verifier_body`**. After `[1]` verifies and pops `filler` (and before `[2]` pushes `pk_hash`), the stack is `[compound_sig, compound_pk, mid]`, so `compound_sig` sits at depth `2` and a 9-byte prefix pins its trailing `ht` byte cleanly:

```text
// [0] Optional P2SH32 self-pinning preamble (assumed kept in F = 1026 below)
// [1] Non-malleable filler check (21B guards below + ~18k opCost -> F = 1026 per rule,
//     or reduce by B_code - ceil(C_extra / 798) when guards are cheap)
// Unlocking stack on entry: [compound_sig, compound_pk, mid, filler(F zero bytes)]
<0> <1026> OP_NUM2BIN OP_EQUALVERIFY

// Enforce SIGHASH_ALL|FORKID|UTXOS (0x61) WITHOUT editing verifier_body (9 bytes):
// Stack: [compound_sig, compound_pk, mid]
<2> OP_PICK                       // Copy compound_sig to top
OP_SIZE OP_1SUB OP_SPLIT OP_NIP   // Extract final byte (ht); fails if empty
<0x61> OP_EQUALVERIFY             // Or `<0x20> OP_AND <0x20> OP_EQUALVERIFY` for bit check

// Optional covenant / timelock guards (stack remains [compound_sig, compound_pk, mid])
<144> OP_CHECKSEQUENCEVERIFY OP_DROP
<0> OP_OUTPUTVALUE <10000> OP_GREATERTHANOREQUAL OP_VERIFY

// [2] Per-UTXO key commitment + [3] Unmodified verifier_body
</* hash256(compound pubkey) */>
verifier_body
```

Because Section 1 of `verifier_body` subsequently enforces exact lengths (`1 + 64 + 7856 + 1 = 7922`), the final byte extracted by `OP_SIZE OP_1SUB OP_SPLIT OP_NIP` is guaranteed to be the exact `ht` byte passed to `OP_CHECKSIGVERIFY`. Overhead is 9 bytes, `16,653` `opCost` (~0.21% of budget, offset by ~21 bytes of `L`), and 0 direct `hashDigestIterations` (plus 2–3 indirect iterations when keeping `[0]`, since `redeemScript` crosses the 696-byte SHA-256 block boundary).

### Pattern 2: Appending Post-Verifier Logic

To execute follow-on logic only after hybrid verification passes, append `OP_VERIFY` immediately after `verifier_body` (or after `<0x5051> OP_INVOKE`). On exit, `verifier_body` has consumed `[compound_sig, compound_pk, mid, pk_hash]`, restored the altstack, and preserved any deeper stack items. Because Section 1 aborts via `*VERIFY` rather than returning `false` on malformed inputs or Schnorr/CDS failures, never use `verifier_body` as a soft-failing condition for `OP_IF ... OP_ELSE ...`; treat it as an asserting predicate (bare in tail position to satisfy `CLEANSTACK`, or followed by `OP_VERIFY` mid-script).

### Pattern 3: MAST-Style Lazy Loading via `<0x5051> OP_DEFINE`

In multi-branch contracts—such as a fast classical cooperative `OP_IF` branch paired with an `OP_ELSE` post-quantum recovery or fallback branch—embedding the 639-byte `verifier_body` directly in the redeem script penalizes *every* non-PQ spend with ~640 bytes of dead code.

Because `verifier_body` has **one universal constant `SHA256`** across every UTXO and contract on Bitcoin Cash, the outer contract commits only to that 32-byte digest and loads `verifier_body` from `input_0` on demand when the PQ branch executes:

```text
// Inside outer contract's OP_ELSE (PQ branch):
// Unlocking stack for PQ branch: [..., compound_sig, compound_pk, mid, filler, verifier_body]
OP_DUP OP_SHA256
<0x9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a>
OP_EQUALVERIFY
<0x5051> OP_DEFINE
<0> <F> OP_NUM2BIN OP_EQUALVERIFY // Optional non-malleable filler check (omit if F = 0)
</* 32-byte pk_hash */>
<0x5051> OP_INVOKE                // Leaves [..., bool]; peak control-stack depth = 4 (1 OP_ELSE + 3 calls; limit 100)
```

Key properties of MAST-style lazy loading:

- **Minimal footprint on non-PQ branches:** Inactive branches carry only the ~83-byte stub (`SHA256(verifier_body)` + filler check + `pk_hash` + `OP_DEFINE`/`OP_INVOKE`) instead of embedding `verifier_body`.
- **Zero function-ID collisions:** Defining `verifier_body` at `0x5051` never collides with its internal `0x505100..0x505111` namespace or with the outer contract's `0..N` functions. Because `OP_DEFINE` mutates the input's shared function table and redefining an ID errors, `0x505100..0x505111` remain defined after return (counting toward the 1,000-slot `MAX_MEMORY_SLOTS` limit) and `verifier_body` executes at most once per input evaluation. Under `BCH_2026_05` limits a single 10,000-byte input cannot fit two hybrid signatures anyway (multi-sig composes across sibling inputs, each resetting the table); if a future upgrade raises input and VM limits, verifying multiple signatures in one input would require either splitting table setup and verification into separately pinned modules or a consensus change making `OP_DEFINE` a no-op when redefining identical bytecode at the same ID.
- **Unified non-malleable padding:** Pushing `filler` separately and asserting `<0> <F> OP_NUM2BIN OP_EQUALVERIFY` uses the exact same mechanism as segment `[1]` of the standalone template—keeping the filler absent from non-PQ spends, non-malleable on PQ spends, counted toward `unlockingBytecode` when the PQ branch runs, costing 0 extra `hashDigestIterations`, and preserving the single universal `SHA256(verifier_body)` regardless of `F`. (Under CHIP-2025-05, `OP_INVOKE` sets active bytecode to `verifier_body`, so `OP_CHECKSIGVERIFY` signs `scriptCode = verifier_body` (639B) rather than the outer `redeemScript`. Relative to inline embedding, hashing `verifier_body` via `OP_SHA256` adds 11 `hashDigestIterations`, roughly offset by saving ~9 iterations in the `P2SH32` lock plus $\lfloor B_{\text{outer}} / 64 \rfloor$ iterations in `OP_CHECKSIGVERIFY`; size `F` via the Filler-Replacement Rule to account for the outer `redeemScript` and extra PQ-branch arguments. Note also that if an outer contract invokes `0x5051` from multiple distinct branches of the same UTXO under the same `pk_hash`, those branches should be separated by transaction-level constraints or distinct `pk_hash` values because `scriptCode` is identical across calls.)

## Role in Post-Quantum Migration (CHIP-2026-12)

Draft CHIP-2026-12 (*Quantum-Resistant Bitcoin Cash: A Challenge-Based Transition Protocol*[\[14\]](https://gitlab.com/0353F40E/pqcm)) unifies all pre-commitment migration destinations onto a standard 32-byte `P2SH32` script hash (`target_p2sh32_hash`), allowing users to anchor aged pre-commitments today without waiting for CHIP-2026-06. Because CHIP-2026-12 is still an early draft and the exact network migration plan is not yet settled, the considerations below reflect its current draft design:

- **Pre-deprecation proactive vaults (today):** Moving legacy funds into this standardized 4-part `P2SH32` contract provides immediate mainnet hybrid security (classical Schnorr + FIPS 205 SLH-DSA), DSProof readiness, and full sighash flexibility with zero consensus dependencies.
- **Post-deprecation interaction under draft CHIP-2026-12:** Under the current draft, deprecating standalone `secp256k1` `OP_CHECKSIG` calls across P2S/P2SH scripts (and forbidding standalone deprecated keys inside Path B Transaction Appendix entries) would affect Section 1 of `verifier_body`, which invokes `OP_CHECKSIGVERIFY` on a standalone 33-byte `secp_pk` rather than a CHIP-2026-06 compound key. Three paths address this as migration plans mature:
    - **Proactive sweep:** Holders using this `P2SH32` template today can sweep into native CHIP-2026-06 compound keys (exempt from standalone `secp256k1` deprecation) prior to any deprecation activation.
    - **Potential consensus carve-out:** If this canonical `verifier_body` (identifiable by its single constant `SHA256`) sees significant mainnet adoption, a future deprecation upgrade could cleanly carve out a narrow consensus exception permitting its `OP_CHECKSIGVERIFY` call when executed inside this hybrid verifier.
    - **Post-deprecation `target_p2sh32_hash` commitments:** Absent such a carve-out, users locking long-term post-deprecation targets—especially Path B Transaction Appendix entries, which currently forbid both `OP_INPUTINDEX` and standalone deprecated `OP_CHECKSIG` calls—should target either native CHIP-2026-06 compound keys (once activated) or an introspection-based atomic SLH-DSA script that avoids both `OP_CHECKSIG` and `OP_INPUTINDEX` (e.g., by pinning input index `<0>` or taking an explicit index, assuming other introspection opcodes remain permitted).

## Security Analysis

The formal cryptographic proof of CS + CDS binding appears in Appendix A.

| Vector | Bound |
| --- | --- |
| Classical break of SLH-DSA (or signer bug) | OP_CHECKSIGVERIFY enforces secp256k1 Schnorr EUF-CMA |
| Quantum break of secp256k1 (Shor's algorithm) | FIPS 205 Pure SLH-DSA-SHA2-128s + Theorem 1 (128-bit PQ binding) |
| Quantum ECDSA sign-flip forgery (R_1 = -R_2) | Strict <0x40> prefix forces 64B BCH Schnorr (unique R'.y via Jacobi) |
| Bind SLH-DSA sig on M to different tx sighash m_1 | Requires SHA256(r \|\| P \|\| m_1) == SHA256(r \|\| P \|\| M) mod n (2^128 QROM) |
| Substitute mid with second preimage mid' | Both CDS and SLH-DSA verify the identical M = SHA256(mid) |
| Swap compound_pk or dispatch byte | 32B OP_HASH256 pk_hash commitment (128-bit PQ) + exact 66B / 0x08 check |
| Swap redeemScript, filler, or lazy verifier_body | 32B P2SH32 / OP_SHA256 commitment + byte-exact filler OP_EQUALVERIFY |
| scriptCode vs. scriptPubKey ambiguity (DSProofs) | 12B self-pinning preamble [0] binds OP_ACTIVEBYTECODE to OP_UTXOBYTECODE |
| Sighash flag tampering (ht) | ht is committed inside BIP143/BCH sighash m_1; FORKID mandatory |
| Third-party unlocking malleability | Every byte of sig (7,922B), pk (66B), mid (32B), and filler (1,024B) is pinned and verified |
| Quantum / key-holder TXID malleability | Holder of secp_sk can re-sign same M; transaction effects remain invariant |

### Malleability Boundaries

For any classical third party without `secp_sk`, the unlocking script is non-malleable: BCH Schnorr is non-malleable, `compound_pk` and `redeemScript` (including `[0]`, `[1]`, `[2]`, and `[3]` or lazy `verifier_body`) are 256-bit hash-committed, `filler` is verified byte-for-byte via `<0> <1024> OP_NUM2BIN OP_EQUALVERIFY` under `MINIMALDATA`, `mid` is canonical 32 bytes, `ht` is committed inside `m_1`, and every byte of the 7,856-byte `slhdsa_sig` is consumed and verified.

A party possessing `secp_sk`—including a quantum adversary that derives `d` from a revealed `secp_pk` while a spend sits in the mempool—can substitute another valid 64-byte Schnorr signature on the *exact same* digest `M`. This changes the transaction's TXID without altering any input, output, amount, CashToken, or sighash effect—mirroring the identical post-quantum hybrid malleability property noted in CHIP-2026-06 v0.2. Note that under the existing 2020-09-20 `dsproof-beta` specification—which does not track TXID and only requires the two spenders' signature push-data to differ—same-`M` Schnorr re-signing would still satisfy DSP validation unless hybrid DSP policy also requires differing sighash digests (`M_1 ≠ M_2`). Protocols chaining unconfirmed children off a quantum-exposed spend should account for TXID malleability or wait for confirmation.

## Limitations

- **Per-input spend size (9,745 bytes).** Each spending input consumes nearly the entire 10,000-byte unlocking budget. Standard BCH transactions (`MAX_STANDARD_TX_SIZE = 100 KB`) carry at most 10 hybrid Script inputs per consolidation transaction.
- **Tail VM-limit retry probability (<0.1%).** Wallets must evaluate completed spends locally against `BCH_2026_05` VM limits and re-sign with fresh `opt_rand` in the rare case a signature exceeds `hashDigestIterations` or `opCost`.
- **DSProof relay requires node policy adoption.** Segment `[0]` provides consensus-level `scriptCode`-to-`scriptPubKey` pinning and the 4-part layout makes single-signer `P2SH32` spends trivially recognizable, but current mainnet nodes only generate and relay DSPs for P2PKH outputs until a policy update recognizes the canonical template (initially with compact Schnorr-only proofs, transitioning to full hybrid proofs carrying `slhdsa_sig` and requiring `M_1 ≠ M_2` in a post-quantum threat model).
- **Standalone `OP_CHECKSIGVERIFY` interaction with future secp256k1 deprecation.** As detailed in the CHIP-2026-12 section, migration mechanics are still early and unsettled; absent a consensus carve-out for this canonical `verifier_body`, a future deprecation of standalone `secp256k1` `OP_CHECKSIG` would require sweeping into native CHIP-2026-06 compound keys (or, for post-deprecation Path B Appendix targets, using a native compound key or an atomic SLH-DSA script avoiding both `OP_CHECKSIG` and `OP_INPUTINDEX`).
- **Signing latency.** FIPS 205 SLH-DSA-SHA2-128s signing takes ~0.6 s in portable C (multi-second on mobile/hardware signers), best suited to vaults, cold storage, and high-value covenants.

## Conclusion

Post-quantum hybrid signatures with byte-for-byte CHIP-2026-06 wire parity are deployable on Bitcoin Cash today without a consensus upgrade. Starting from `mainnet_pat`'s first mainnet SPHINCS+ verifier, five refinements—meta-programmed WOTS+ dispatch with non-malleable `input_0` budget padding, hybrid AND composition, strictly 64-byte Schnorr `OP_CHECKSIGVERIFY` + `OP_CHECKDATASIGVERIFY` sighash verification, P2SH32 self-pinning for DSProof induction, and a key-agnostic, PQ-namespaced (`0x505100..0x505111`) 639-byte `verifier_body`—produce an audit-once `(4 -> 1)` building block supporting every BCH sighash flag, zero-edit `OP_PICK` gating, MAST-style lazy loading via `<0x5051> OP_DEFINE`, and provable 128-bit post-quantum binding.

Where native proposals such as CHIP-2026-06[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) optimize for P2PKH reuse and native C verification once activated, this construction gives Bitcoin Cash immediate, fork-free quantum-resistant custody and modular smart-contract composability on `BCH_2026_05`.

## Appendix A — Cryptographic Soundness Proof for CS + CDS Binding

We analyze the security of binding `OP_CHECKSIGVERIFY` (CS) and `OP_CHECKDATASIGVERIFY` (CDS) through a shared 64-byte BCH Schnorr signature in Section 1 of `verifier_body`.

### Adversarial Model

Let $P = dG \in E(\mathbb{F}_p)$ be the compressed secp256k1 public key (prime subgroup order n, field prime $p \equiv 3 \pmod 4$) and `pk_SLH` be the SLH-DSA-SHA2-128s public key, committed via `pk_hash = HASH256(compound_pk)`. Consider two adversaries attempting to spend the output on an unauthorized transaction with sighash m₁:

- **Classical Adversary (`A_class`):** A PPT adversary that may possess a total break of SLH-DSA, attempting to forge against secp256k1 Schnorr.
- **Quantum Adversary (`A_quant`):** A QPT adversary capable of running Shor's algorithm to recover $d = \log_G(P)$ and arbitrary curve discrete logarithms, and observing valid SLH-DSA signatures under `pk_SLH` on one or more authorized digests $M_1, \dots, M_q$ (e.g., from an unconfirmed mempool spend or reused key), attempting to spend with a different transaction sighash $m_1 \notin \{M_1, \dots, M_q\}$ without forging SLH-DSA.

### Lemma 1 (Strict BCH Schnorr Dispatch and Unique Nonce Point)

In any execution passing Section 1 of `verifier_body`, both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` execute BCH Schnorr verification (never ECDSA) and reconstruct the identical secp256k1 curve point $R' \in E(\mathbb{F}_p) \setminus \{\mathcal{O}\}$.

**Proof.** Section 1 enforces `len(secp_sig) == 64` (via `<1> OP_SPLIT`, `<0x40> OP_EQUALVERIFY`, `<64> OP_SPLIT`) and `len(ht) == 1` (via `OP_SIZE <7857> OP_NUMEQUALVERIFY`, `<7856> OP_SPLIT`). Hence `OP_CHECKSIGVERIFY` always receives a 65-byte argument `secp_sig || ht`, and `OP_CHECKDATASIGVERIFY` always receives the identical 64-byte `secp_sig = (r, s)` alongside the same 33-byte `secp_pk = P`. Under Bitcoin Cash consensus rules[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html), 65-byte `OP_CHECKSIG` signatures and 64-byte `OP_CHECKDATASIG` signatures are unconditionally parsed as BCH Schnorr—ECDSA is never invoked.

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

Let $m_1 = \text{Sighash}(\text{tx}, \text{in}, \text{ht}) \in \{0,1\}^{256}$ be the transaction sighash checked by `OP_CHECKSIGVERIFY`, and let $M = \text{SHA256}(\text{mid}) \in \{0,1\}^{256}$ be the digest verified by both `OP_CHECKDATASIGVERIFY` and SLH-DSA. Any adversary—classical or quantum, even knowing d—that passes Section 1 with m₁ ≠ M must produce (r, m₁) satisfying:

$$
\text{SHA256}(r \parallel P \parallel m_1) \equiv \text{SHA256}(r \parallel P \parallel M) \pmod n
$$

**Proof.** By Lemma 1, passing both `OP_CHECKSIGVERIFY` (digest m₁) and `OP_CHECKDATASIGVERIFY` (digest `M = SHA256(mid)`) with the same (r, s, P) reconstructs the identical point R':

$$
sG - e_1 P = R' = sG - e_2 P
$$

where $e_1 = \text{SHA256}(r \parallel P \parallel m_1) \bmod n,\; e_2 = \text{SHA256}(r \parallel P \parallel M) \bmod n$. Rearranging yields $(e_1 - e_2) P = \mathcal{O}$. Because secp256k1 has prime order n and P is non-infinity, this holds if and only if $e_1 \equiv e_2 \pmod n$. Because `OP_CHECKDATASIGVERIFY` hashes `mid` internally with SHA-256 and Section 1 immediately executes `OP_SHA256` on the exact same 32-byte `mid` to feed SLH-DSA, the CDS digest and the SLH-DSA message are identically M; substituting any second preimage `mid' ≠ mid` with `SHA256(mid') = M` leaves M unchanged. ∎

### QROM Hardness Bounds Against `A_quant`

Modeling SHA-256 as a quantum random oracle:

1. **Mod-n wraparound is negligible.** Congruence modulo n occurs either via exact 256-bit hash equality (probability 2⁻²⁵⁶ per trial) or via two distinct digests differing by ±n. Since $2^{256} - n \approx 2^{128.35}$, a random 256-bit digest falls in [n, 2²⁵⁶) with probability ≈ $2^{-127.65}$, adding only ≈ $2 \cdot 2^{-127.65} \cdot 2^{-256} \approx 2^{-382.65}$ per trial—negligible relative to 2⁻²⁵⁶. (Even if the adversary first searches over r to force $\text{SHA256}(r \parallel P \parallel M)$ into the two-representative band $[0, 2^{256}-n) \cup [n, 2^{256})$—costing $\approx 2^{126.65}$ classical or $\approx 2^{63.3}$ quantum queries—having two congruent target digests instead of one speeds up the subsequent $m_1$ search by at most $2\times$ classically or $\sqrt{2}\times$ quantumly, leaving the asymptotic bounds unchanged.)
2. **No birthday shortcut.** Because the *same* r must appear as the prefix of both `SHA256(r || P || m_1)` and `SHA256(r || P || M)`, an adversary cannot build independent tables over distinct `r_a ≠ r_b` and collide them. Evaluating T distinct values of r with $q_t \le q$ target challenges and $K_t$ candidate challenges for each $r_t$ costs $Q = \sum_{t=1}^{T}(q_t + K_t)$ queries while testing at most $\sum_{t=1}^{T} q_t K_t \le q \sum_{t=1}^{T} K_t \le Qq$ same-r pairs (strictly linear in Q, with no Q² birthday gain); the same obstruction blocks quantum collision/claw-finding shortcuts, since even an adversary handed the full target set `{SHA256(r || P || M_i)}` for every r at zero query cost still hits a match (or mod-n twin) on each fresh `(r, m_1)` query with probability at most O(q / 2²⁵⁶), reducing directly to multi-target preimage search. For each fixed r, `r || P[0..31]` fills SHA-256 block 1, allowing midstate reuse for at most a 2x constant-factor speedup per candidate m₁, which does not affect the asymptotic bounds.
3. **Single- and multi-target query bounds.** For a single observed SLH-DSA signature on M, breaking binding requires $\Omega(2^{256})$ classical queries or $\Omega(2^{128})$ quantum queries (Grover bound). Across q observed SLH-DSA signatures on distinct messages $M_1, \dots, M_q$ under the same key, the multi-target second-preimage bound is $\Omega(2^{256}/q)$ classical queries and $\Omega(2^{128}/\sqrt{q})$ quantum queries—remaining far above NIST Level 1 security (e.g., ≥ 118-bit quantum query complexity even at q = 2²⁰ reused signatures, versus ≈ 2⁶⁴ Grover queries for AES-128).

### Theorem 2 (Hybrid Unforgeability)

Spending a `P2SH32` output locked to this verifier on an unauthorized transaction with sighash m₁ implies at least one of:

1. **Hash-commitment preimage / second-preimage break:** Breaking 256-bit preimage or second-preimage resistance of the `P2SH32` script hash, the 32-byte `pk_hash` commitment, or (in MAST mode) `SHA256(verifier_body)` (Ω(2²⁵⁶) classical / Ω(2¹²⁸) quantum; drops to ~80-bit quantum if `P2SH20` is chosen).
2. **Classical secp256k1 forgery (`A_class`):** Forging a valid BCH Schnorr signature under P on m₁ (holds even under a total break of SLH-DSA).
3. **Post-quantum forgery or binding break (`A_quant`):** Either forging a FIPS 205 Pure SLH-DSA-SHA2-128s signature on m₁ under `pk_SLH` (128-bit PQ EUF-CMA) or breaking Theorem 1's SHA-256 second-preimage binding between m₁ and a previously signed M (128-bit PQ).

## Appendix B — Signer and Integrator Obligations

- **Key derivation and seed hygiene.** Derive both legs from a single master seed so backups share one recovery domain. Expand the 48-byte FIPS 205 `SLH-DSA-SHA2-128s` seed (`SK.seed(16) || SK.prf(16) || PK.seed(16)`) via a KDF/XOF (never zero-pad `PK.seed`, which degrades multi-target security).
- **Canonical signing pipeline.** For each input:
    1. Compute the BIP143/BCH sighash preimage for the chosen `ht` using the full `prevout_0` as `scriptCode` (or `verifier_body` when invoked via `<0x5051> OP_INVOKE` in Pattern 3, since CHIP-2025-05 scopes `OP_CHECKSIGVERIFY`'s covered bytecode to the invoked function body).
    2. Compute `mid = SHA256(preimage)` and `M = SHA256(mid)` (raw internal byte order).
    3. Produce a 64-byte BCH Schnorr signature `secp_sig` over `M` (never DER ECDSA).
    4. Produce a 7,856-byte FIPS 205 Pure SLH-DSA-SHA2-128s signature `slhdsa_sig` over `M` with empty context `ctx = ""`.
    5. Pack `compound_sig = 0x40 || secp_sig || slhdsa_sig || ht` and push `[compound_sig, compound_pk, mid, filler(1,024 zero bytes)]` in `input_0`.
- **Local VM evaluation and tail retry.** Evaluate the completed unlocking script locally against `BCH_2026_05` VM limits before broadcasting. If `hashDigestIterations` exceeds `floor((L + 41) / 2)` or `opCost` exceeds `(L + 41) * 800` (<0.1% of signatures at default 1,024-byte padding), re-run step 4 with a fresh `opt_rand` (hedged signing) to roll a lighter WOTS+ digest without altering the transaction.
- **Sighash discipline.** Because the unmodified template accepts all valid BCH sighash flags, wallets must enforce their own signing policy (normally `SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS`, `0x61`), and covenants requiring a pinned flag should prepend the 9-byte `OP_PICK` guard from Pattern 1.

## Revisions

**Revision 1.2**
- Clarified single-execution-per-input behavior of `verifier_body` under `OP_DEFINE` (multi-sig via sibling inputs today; split modules or idempotent `OP_DEFINE` if future upgrades raise input/VM limits).

**Revision 1.1**
- Docs and tooling polish only (no bytecode or canonical `SHA256` changes).
- Aligned DSProof notes with BCHN (`scriptCode` pinning vs. node policy, existing CashTokens support, `hashUtxos` wire gap, `compound_pk`-only reconstruction).
- Fixed accounting nits, MAST `OP_INVOKE` `scriptCode` scoping (CHIP-2025-05), and draft CHIP-2026-12 notes (unsettled status, possible consensus carve-out, Path B `OP_INPUTINDEX` caveat).
- Tightened Appendix A QROM bounds (chosen-`r` mod-`n` wraparound and non-uniform `(q_t, K_t)` query sums).
- Streamlined `templates/check-metrics.mjs` with canonicality checks.

**Revision 1**
- Initial public specification of the standardized 4-part `P2SH32` hybrid `Schnorr-secp256k1 + SLH-DSA-SHA2-128s` verifier ([blank template](templates/hybrid-schnorr-slhdsa-128s.template.json), [mainnet debug vector](templates/hybrid-schnorr-slhdsa-128s-debug.mainnet-d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341.json), [TX `d6566a2f...e341`](https://bchexplorer.cash/tx/d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341)), canonical PQ-namespaced 639-byte `verifier_body` (`0x505100..0x505111`, `SHA256 = 0x9103374c1b889957e6cec8496562b7d17e7db3ca14f085fedafbe2ee017afb1a`), non-malleable `input_0` budget padding, VM resource accounting, zero-edit composition patterns (`OP_PICK` sighash gating and MAST lazy loading), CHIP-2026-12 migration context, and formal CS + CDS soundness proof (Appendix A).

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
