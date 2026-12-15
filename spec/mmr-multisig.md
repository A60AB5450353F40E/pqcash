# Universal Post-Quantum Vault v6.0 — MMR Delegated Multisig Specification

Status: Specification Freeze (v6.0, pending external verification)
Template: ../templates/pq-vault-v6-mmr-multisig.template.json
Reference Implementation: ../src/mmr.mjs

## 1. Delegated Authorization Model

`router_ms` implements **scheme-agnostic delegated threshold authorization** behind the standard 62-byte `prevout_ms` Layer 1 shell (`Fn <0>`). Rather than verifying `M` post-quantum signatures inline inside a single 10,000-byte unlocking script, `router_ms` commits to an ordered list of `N` co-signer locking bytecodes (`scriptPubKey`s) via a Merkle Mountain Range (MMR) accumulator and verifies that `M` distinct leaves from that MMR are co-spent as sibling inputs in the same transaction.

Because authorization is delegated to sibling UTXO spends:

- Co-signers can mix heterogeneous vault profiles (Profiles A, B, C, nested `prevout_ms` vaults, `P2PKH`, or future native PQ locks) within the same `M`-of-`N` policy.
- One set of `M` co-signer inputs can authorize multiple `prevout_ms` vaults (and hundreds of `105B`-wire `prevout_ms` followers) in the same transaction.
- Vault security depends jointly on `router_ms`'s inclusion proofs AND the enrollment and signing invariants specified in Section 5.

## 2. Domain-Separated Merkle Mountain Range (MMR)

### 2.1. Leaf and Internal Node Hashing

To prevent second-preimage and node-height ambiguity (including 64-byte `P2S` locking scripts), leaves and internal nodes use explicit 1-byte domain tags:

```text
leaf(bc)    = SHA256(0x00 || bc)
merge(L, R) = SHA256(0x01 || L || R)
```

### 2.2. Canonical Binary Mountain Decomposition

Let `L_0, L_1, ..., L_{N-1}` be the enrolled co-signer locking bytecodes (`1 <= N <= 2^31 - 1`). Decompose `N` into set bits from most significant (`bit = 30`) down to least significant (`bit = 0`):

- For each set bit `h` where `(N & (1 << h)) != 0`, take the next contiguous slice of `2^h` leaves starting at `offset`, hash each with `leaf(...)`, and pairwise fold adjacent nodes via `merge(L, R)` for `h` levels to obtain a single 32-byte mountain root `peak_p` of height `h`, then advance `offset += 2^h`.
- This yields `P = popcount(N)` peaks `peak_0, ..., peak_{P-1}` ordered strictly from tallest mountain to smallest mountain.

### 2.3. Accumulator Commitment (`mmr_blob`)

```text
mmr_blob       = u32le(N) (4B) || peak_0 (32B) || ... || peak_{popcount(N)-1} (32B)
param_mmr_hash = SHA256(mmr_blob) (32B)
```

Because `N` is encoded explicitly as a 4-byte unsigned/positive `LE4` prefix (`1 <= N < 2^31`), the mountain sizes, heights, and peak count are uniquely determined by `N`.

## 3. Router Bytecode and Proof-to-Peak Verification (`router_ms`)

### 3.1. Router Sizes and Parameters

- `param_threshold_m`: `M` (`1 <= M <= N`).
- `param_entry_depth`: `3 * M + 1`.
- Compiled `router_ms` size:
    - `144` bytes for `1 <= M <= 5` (`param_entry_depth <= 16`, 1-byte `OP_1..OP_16`).
    - `145` bytes for `6 <= M <= 42` (`17 <= param_entry_depth <= 127`, 2-byte push).
    - `146` bytes for `M >= 43` (3-byte push).
- Normalized pattern fingerprint: `0x516e589ca40a5023d3754f5b7a02ca3b48b6f0917f68217a4272050155a20cfb` (pinned in `templates/v6-bytecode-manifest.json`).

### 3.2. Unlocking Stack ABI

For every leader spend (`depth > 1`; `nSequence` nibble 6 `== 0xA` is REQUIRED, including standalone `N = 1` spends—set `tx.locktime = 0` or `<= floor(HeightToTick(tip) / 600)` per `CHIP-2025-03`), push `M` triplets in strictly ascending `leaf_idx` order (`0 <= idx_0 < idx_1 < ... < idx_{M-1} < N`), with `idx_0` nearest the top of the stack:

```text
[
  sib_{M-1}, proof_{M-1}, idx_{M-1},
  ...,
  sib_0,     proof_0,     idx_0,
  mmr_blob,
  router_ms,
  prevout_ms
]
```

where:
- `idx_k` (`ScriptNum`): MMR leaf index (`0 <= idx_k < N`).
- `proof_k` (`32 * h_k` bytes): concatenated 32-byte Merkle siblings from height `0` up to `h_k - 1` inside `idx_k`'s mountain.
- `sib_k` (`ScriptNum`): transaction input index (`0 <= sib_k < tx.inputs.length`) of the co-spent UTXO whose `OP_UTXOBYTECODE(sib_k)` equals `L_{idx_k}`.

Followers (`depth == 1`, `nSequence` nibble 6 `!= 0xA`) unlock with `[pushNum(leader_idx), pushBytes(prevout_ms)]` (64B unlock / 105B wire).

### 3.3. On-Chain Verification Steps

1. Assert `OP_DEPTH == 3 * M + 1`, assert `(OP_INPUTSEQUENCENUMBER(self) >> 24) & 0x0f == 0x0a`, and assert `SHA256(mmr_blob) == param_mmr_hash`.
2. Split `mmr_blob` at byte 4 into `N = OP_BIN2NUM(mmr_blob[0..4])` and `peaks` (stashed on altstack), and initialize `prev_idx = -1`.
3. For each triplet `(sib_k, proof_k, idx_k)`:
    - Enforce `prev_idx < idx_k < N` and update `prev_idx = idx_k`.
    - Compute initial node `curr = SHA256(0x00 || OP_UTXOBYTECODE(sib_k))` (`OP_UTXOBYTECODE` aborts if `sib_k` is out of range).
    - Walk upward while `(idx_k >> (h + 1)) != (N >> (h + 1))`: split 32 bytes from `proof_k`, order `(curr, sib_hash)` by parity `(idx_k >> h) & 1`, and update `curr = SHA256(0x01 || left || right)`.
    - When `(idx_k >> (h + 1)) == (N >> (h + 1))`, assert `proof_k` is now empty (`OP_OVER <0> OP_EQUALVERIFY`, rejecting trailing proof bytes), let `upper = N >> (h + 1)`, compute `peak_idx = popcount(upper)`, and assert `curr == peaks[peak_idx * 32 .. peak_idx * 32 + 32]`.
4. After `M` iterations (`OP_DEPTH == 2`), drop `prev_idx` and `peaks`, leaving truthy `N >= 1` on the main stack for `CLEANSTACK`.

### 3.4. Unweighted vs. Weighted Enrollment

- **Unweighted `M`-of-`N`:** All `N` enrolled `lockingBytecode`s are distinct (`createMultisigVault(..., { allowDuplicates: false })`). Each co-signer UTXO has one `lockingBytecode` and can satisfy at most one `idx_k`.
- **Weighted threshold policy:** Enrolling a co-signer's `lockingBytecode` at `w` distinct leaf indices (`{ allowDuplicates: true }`) grants weight `w`; a single co-spent UTXO at input `sib` can satisfy up to `w` triplets by supplying each distinct `idx_k` with the same `sib`.

## 4. Deterministic Multisig Witness Binding (`ms_witness_pin`, 3 Bytes, O(1))

Because co-signers' sighashes (`0x61` `hashSequence` and `PQV-SH v5.0` Stream 1) commit to every input's `nSequence`, enforcing `nSequence[27:24] == 0xA` directly inside `router_ms` partitions every `prevout_ms` input unconditionally:

- The sole `0xA` input MUST execute `router_ms` (cannot enter `OP_ELSE`).
- Every `!= 0xA` sibling input MUST execute `OP_ELSE` (`depth == 1`; cannot copy `leader_unlock` into `router_ms`). Under `MINIMALDATA` + `CLEANSTACK` + one `0xA` leader, every follower's witness is uniquely forced to `[pushNum(leader_idx), pushBytes(prevout_ms)]`—even when co-signers use bare `OP_CHECKSIG` (`Profile A Classical` / `P2PKH`).
- In the common unweighted case where exactly `M` co-signers each contribute one input, `router_ms`'s strictly ascending `idx_0 < ... < idx_{M-1}` check uniquely fixes every byte of `input_ms_leader` as well, leaving zero witness malleability even without a co-signer pin.
 
Leader witness malleability remains possible ONLY when the transaction provides extra matching choices: (a) an enrolled co-signer spends `>= 2` same-`scriptPubKey` inputs (allowing alternative `sib_k` indices), or (b) `> M` MMR leaves are satisfied in the transaction (allowing alternative sorted `M`-subsets of `idx_k`). Spend-script-capable co-signers (Profiles A Escape, B, and C) close both cases in O(1) by appending `<SHA256(leader_unlock)> <leader_idx> ms_witness_pin` (`37B` for `leader_idx <= 16`) inside their authenticated `spend_script`:

```text
// ms_witness_pin (3B, O(1), SHA256 = 0xaea49c36e618ff805098f2a55b16bae7d6f8ff16088fe1cf31410585c250001a)
// Stack contract: [sha256_leader_ss (32B), leader_idx] -> [] (0 net altstack, 0 Fn IDs)
OP_INPUTBYTECODE OP_SHA256 OP_EQUALVERIFY
```

- Multi-vault spends repeat `<sha256_v> <leader_idx_v> ms_witness_pin` sequentially for each `prevout_ms` group in the transaction.

## 5. Mandatory Setup and Operational Invariants

Vault creation and signing software MUST enforce all six invariants:

1. **Full-TX sighash on every co-signer:** Every enrolled co-signer UTXO MUST sign all inputs and outputs (`0x61` `SIGHASH_ALL | SIGHASH_UTXOS` or Mode 2 `sighash_builder`). Enrolling a script that signs `ANYONECANPAY`, `NONE`, or `SINGLE` is insecure: an attacker collecting `M` unrelated partial spends can co-spend them to drain the multisig vault. Wallets SHOULD dedicate distinct co-signer addresses exclusively to MMR signing; replenishing a co-signer address via dust/small change outputs is safe ONLY for reusable profiles (**Profile B** and **Profile C**), whereas **Profile A** co-signers MUST NOT be replenished after a classical spend (which reveals `secp_pk` and voids post-quantum protection on future spends).
2. **No self-inclusion or cyclic delegation:** `prevout_ms`'s own `lockingBytecode` MUST NOT appear in its MMR, and nested `prevout_ms` vaults MUST form a strict DAG (never a cycle such as Vault X enrolling Vault Y while Vault Y enrolls Vault X, which would allow zero-signature mutual satisfaction).
3. **Deduplication check:** Unweighted setups MUST verify all `N` locking bytecodes are byte-distinct.
4. **`P2SH32` commitment rule:** Multi-party vaults MUST use `P2SH32` (default) so co-signer set setup cannot be subverted by classical `2^80` `HASH160` collision grinding (unless `P2SH20` is established via a binding cryptographic commit-reveal ceremony over all `N` scripts).
5. **Confirmation policy (0-conf caveat):** Because `router_ms` authenticates co-signer `lockingBytecode`s rather than specific co-signer outpoints, a colluding quorum holding multiple UTXOs at their co-signer addresses can construct two conflicting multisig transactions spending disjoint co-signer UTXOs without triggering input-level double-spend proofs on the co-signers. Receivers SHOULD await block confirmation for `router_ms` spends.
6. **VM-limit and witness-size spendability verification:** Although the MMR format admits `1 <= M <= N < 2^31`, vault creation software MUST verify prior to funding that the chosen `(M, N)` policy and co-signer types can be spent within `BCH_2026_05` standard limits (`10,000B` leader unlocking bytecode, `100 KB` standard TX size including all `M` co-signer unlocks, `opCostLimit`, and `hashLimit`) under worst-case tallest-mountain proofs.

## 6. Measured CashVM Boundary Metrics (`BCH_2026_05`)

Measured via `bench/mmr-multisig.mjs` across worst-case proofs in the tallest mountain (`0` bytes of filler):

| Policy | Peaks | Router Bytes | Leader Unlock L | Measured Leader opCost | % of opCostLimit | Measured Hash Iters | % of hashLimit | Follower opCost / Hash |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2-of-3 | 2 | 144 | 348 | 35,258 | 11.3% | 14 | 7.2% | 5,376 / 3 |
| 3-of-5 | 2 | 144 | 479 | 61,602 | 14.8% | 23 | 8.8% | 5,376 / 3 |
| 5-of-9 | 2 | 144 | 778 | 118,898 | 18.1% | 43 | 10.5% | 5,376 / 3 |
| 7-of-10 | 2 | 145 | 979 | 163,168 | 20.0% | 57 | 11.2% | 5,376 / 3 |
| 10-of-15 | 4 | 145 | 1,278 | 223,840 | 21.2% | 75 | 11.4% | 5,376 / 3 |
| 20-of-31 | 5 | 145 | 2,896 | 529,684 | 22.5% | 181 | 12.3% | 5,376 / 3 |
| 30-of-63 | 6 | 145 | 5,356 | 955,178 | 22.1% | 340 | 12.6% | 5,376 / 3 |
| 30-of-1000 | 6 | 145 | 9,226 | 1,511,379 | 20.4% | 580 | 12.5% | 5,376 / 3 |
