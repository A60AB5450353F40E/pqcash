# Universal Post-Quantum Vault v7.0 — Wallet and Signer Policy Specification

Status: Specification Freeze (v7.0, pending external verification)
Reference Implementation: ../src/vault.mjs, ../src/sighash-pqv.mjs, ../src/mmr.mjs

## 1. Purpose: Consensus Mechanics vs. Signer Policy

On-chain Script enforces structural and cryptographic verification of individual inputs. End-to-end vault security additionally depends on deterministic key-management, transaction-construction, and refusal rules enforced by the wallet and signing device prior to producing a signature. In this specification, **MUST**, **MUST NOT**, and **SHOULD** denote normative wallet/signer obligations.

## 2. Key Generation, Derivation, and Concealment

### 2.1. Master Seed Domain Separation and FIPS 205 Seed Expansion

1. Wallets deriving multiple credentials from one root secret MUST use distinct domain separators for classical `secp256k1` keys (`secp_sk`), primary PQ keys (`main_pq_sk`), and escape PQ keys (`esc_pq_sk`).
2. Every `SLH-DSA-SHA2-128s` keypair MUST be generated from 48 full-entropy pseudorandom bytes (`SK.seed (16B) || SK.prf (16B) || PK.seed (16B)`) produced by a cryptographic KDF or XOF. Signers MUST NOT zero-pad or reuse `PK.seed` across distinct keypairs unless multi-key parameter sharing is explicitly analyzed.

### 2.2. Profile-Specific Key-Exposure Rules

1. **Profile A (`router_a`) — Strict Public-Key Concealment:**
    - Profile A's post-quantum escape property holds ONLY while `secp_pk` remains computationally hidden behind `SHA256(secp_pk)` (`param_secp_pk_hash`).
    - Wallets MUST NOT expose a Profile A `secp_pk` in unencrypted watch-only descriptors, xpubs shared with third parties, or cross-protocol key reuse.
    - When spending classically (`sel = <1>`), wallets MUST sweep all existing UTXOs locked to that `scriptPubKey` in the same transaction (via follower aggregation), send change to a fresh address, and mark the spent address burned against future deposits.
    - HD wallets MUST derive a distinct `esc_pk` per address index so that `param_esc_branch_hash` revealed inside `router_a` during classical spends cannot correlate addresses.
    - If a Profile A address receives funds after `secp_pk` has already been revealed, wallets MUST treat those UTXOs as classical-only until swept to a fresh address.
    - **Stateful concealment caveat:** Although `SLH-DSA` itself is stateless, Profile A's post-quantum guarantee depends on off-chain `secp_pk` concealment state that a seed backup alone cannot recover (e.g., an unbroadcast, rejected, or reorged classical transaction, or a spend from a second device). Deployments requiring purely seed-stateless multi-device recovery SHOULD default to Profile B or Profile C.
2. **Profile B (`router_b`) — Hot/Cold Signer Isolation:**
    - For reusable addresses, `compound_pk` is public after the first hybrid spend (`sel = <1>`), while `esc_pk` and `esc_cds_body` remain hidden behind `esc_bh`.
    - Deployments using `esc_pk` as an implementation-bug or operational backup SHOULD keep `esc_sk` offline/air-gapped and isolated from the hot hybrid signing stack. Note that if both `main_pq` and `esc_pq` instantiate the same cryptographic primitive (`SLH-DSA-SHA2-128s`), the escape branch provides key and operational independence, not algorithmic diversity.
3. **Profile C (`router_c`) — Pure-PQ Authorization:**
    - Stores zero persistent `secp256k1` keys at rest. Address reuse is safe under the security of the PQ signature scheme and commitment hashes.
4. **Watch-Only Descriptors:**
    - Watch-only templates SHOULD embed precomputed 32-byte branch hashes (`param_secp_pk_hash`, `param_main_branch_hash`, `param_esc_branch_hash`, `param_c_branch_hash`) rather than raw dormant public keys.

### 2.3. Address-Generation Safety, `0x08` Tagging, and Manifest Pinning

1. **Silent branch-burn prevention (`rev6.0` vs. `rev7.0`):** Because `rev6.0` and `rev7.0` share identical `62B` outer shells and router structures, hashing an untagged `32B` SLH-DSA public key into `bh` alongside `rev7.0` `slhdsa_cds` (`575B`) compiles cleanly without error and permanently renders that branch unspendable.
2. **Mandatory pre-funding checks:** Before displaying any funding address, vault creation software MUST (a) enforce a typed `33B` `0x08`-prefixed atomic PQ public-key representation (`len == 33 && pk[0] == 0x08`), (b) pin exact `templates/v7-bytecode-manifest.json` module digests and router fingerprints per stored vault record, and (c) execute an offline dry-run spend verification of every committed branch against the generated locking script.
3. **No wire-shape inference:** Wallets MUST derive signing protocol behavior (e.g., `rev7.0` Script `hybrid_cds` over raw `msg_69B` vs. future native `CHIP-2026-06_PQGS` `OP_CHECKDATASIG` over `SHA256(msg_69B)`) strictly from the pinned vault manifest / verifier commitment, never from `66B` public-key or `7,921B` signature byte lengths.

## 3. Aggregation and `nSequence` Construction Rules

Implemented in `assertAggregationPolicy` (`src/vault.mjs`):

1. **Single leader per `scriptPubKey`:** When consolidating `N > 1` UTXOs sharing the exact same `lockingBytecode`, the wallet MUST select at most ONE input as the leader (`nSequence` nibble 6 `== 0xA`, e.g., `0xfaffffff`) and MUST set nibble 6 `!= 0xA` (e.g., `0xffffffff`) on all `N - 1` followers. Emitting two `0xA` leaders for the same `scriptPubKey` allows third parties to malleate follower `leader_idx` pushes without invalidating signatures.
2. **Full-transaction sighash mandatory when aggregating:** A signer MUST NOT sign any input whose `nSequence` has `(nSequence >> 24) & 0x0f == 0x0a` unless the signature commits to all transaction inputs and outputs:
    - Mode 1 (`cs_cds_sighash`) and Profile A Classical: `ht` MUST be `0x61` (`SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS`). Legacy `0x41` (which omits `hashUtxos`) MUST NOT be used for aggregating spends, preventing input-value and CashTokens substitution on hardware and multi-party signers.
    - Mode 2 (`sighash_builder`): always commits to all inputs, prevouts, and outputs.
3. **Non-aggregating and partial-sighash spends:** For single-input spends (`N = 1`) or any partial sighash (`ANYONECANPAY`, `NONE`, `SINGLE`), the signer MUST verify `(curr.nSequence >> 24) & 0x0f != 0x0a` before signing so no unauthorized same-address follower can attach to the input.
4. **`nLockTime` interaction:** Because `0xfaffffff != 0xffffffff` enables consensus `nLockTime` checks, standard wallets not intending a future locktime MUST set `tx.locktime = 0` (or `<= floor(HeightToTick(tip) / 600)` per `CHIP-2025-03`, which equals `tip_height` prior to activation; or `< MTP(tip)` for timestamp locktimes `>= 500,000,000`). Evaluating against the tip's tick `HeightToTick(tip)` rather than the candidate block's tick prevents 1-block inclusion delays on 600-tick grid boundaries.

## 4. Normative Signing Pipelines

Hardware and air-gapped signers MUST reconstruct `spend_script` (and verify the underlying transaction commitment) locally rather than blindly signing an externally supplied 69-byte message.

### 4.1. Mode 1 Pipeline (`cs_cds_sighash`)

1. Validate Section 3 aggregation rules for `inputIndex`.
2. Generate a fresh one-time keypair `(d_eph, P_eph)` from a CSPRNG (or a secret-keyed PRF bound to the transaction preimage) across **all** profiles—including Profile B Hybrid (`sel = <1>`), where persistent `secp_pk` is already authenticated in Layer 2 over `msg_69B`—so Mode 1 target count is strictly `q = 1` on every spend and persistent `secp_sk` is never reused in Layer 3.
3. Compute `mid = SHA256(BchSighashPreimage(tx, sourceOutputs, inputIndex, scriptCode = cs_cds_sighash, ht))` (BCH Replay-Protected Sighash with `SIGHASH_FORKID` and `CHIP-2022-02` CashTokens extensions).
4. Produce 64-byte BCH Schnorr signature `secp_tx_sig` over message hash `SHA256(mid)` using `d_eph`, then zeroize/discard `d_eph` immediately after signing to prevent classical `secp_tx_sig` re-signing if memory is later inspected.
5. Construct `spend_script`:
    ```text
    [filler_check(F)] || <mid (32B)> || <ht (1B)> || <P_eph (33B)>
    || <cs_cds_sighash (12B)> <3> OP_DEFINE <3> OP_INVOKE || [optional_pins]
    ```
6. Construct `msg_69B = SHA256(spend_script) || curr_txhash (32B) || LE5(curr_vout) (5B)`.
7. Produce branch CDS signature over `msg_69B`:
    - Hybrid (`hybrid_cds`): `0x40 || SchnorrSign(secp_sk, SHA256(msg_69B)) (64B) || SlhDsaSign(main_pq_sk, msg_69B, ctx = "") (7,856B)`.
    - Pure-PQ (`slhdsa_cds`): `SlhDsaSign(pq_sk, msg_69B, ctx = "") (7,856B)`.

### 4.2. Mode 2 Pipeline (`sighash_builder`, `'PQV-SH\x05\x00'`)

1. Validate Section 3 aggregation rules (`<= 1` `0xA` leader per `scriptPubKey`).
2. Run `validateMode2CashTokensPolicy({ tx, sourceOutputs })` (`spec/sighash-v5.md` Section 6). If the check fails, the signer MUST refuse to sign until ambiguous outputs are split or offending inputs are excluded.
3. Compute `sighash_digest = computeSighashBuilderDigest({ tx, sourceOutputs, inputIndex })`.
4. Construct `spend_script`:
    ```text
    [filler_check(F)] || sighash_builder (270B) || <sighash_digest (32B)> OP_EQUALVERIFY || [optional_pins]
    ```
5. Construct `msg_69B = SHA256(spend_script) || curr_txhash (32B) || LE5(curr_vout) (5B)` and sign with Pure SLH-DSA (`ctx = ""`) or `hybrid_cds`.

### 4.3. Profile A Classical Pipeline (`sel = <1>`)

1. Validate Section 3 aggregation rules and confirm `ht == 0x61` (preferred; commits to all follower values and CashTokens) or explicit `ht`.
2. Compute `mid = SHA256(BchSighashPreimage(tx, sourceOutputs, inputIndex, scriptCode = router_a, ht))`.
3. Sign `SHA256(mid)` using 64-byte BCH Schnorr (preferred) or `LOW_S` + `STRICTENC` DER ECDSA, append `ht`, unlock with `[secp_sig_ht, secp_pk, <1>, router_a, prevout_a]`, and mark the Profile A address burned.

## 5. VM Budget Filler Sizing and Hedged Retry Loop

Because WOTS+ chain work varies with the randomized message digest (`mean = 4,316` hash iterations, `sd ~ 159` iterations; discrete support `H = 576 + 30k` because each WOTS+ layer satisfies `45 + C - D(C) == 0 (mod 15)` at 2 SHA-256 iterations per step), wallets MUST verify every signed leader input locally against `BCH_2026_05` standard VM limits (`opCostLimit`, `hashLimit`, `sigChecksLimit`, `len(unlockingBytecode) <= 10,000`) prior to broadcast.

### 5.1. Recommended Filler Sizes (`F`) for SLH-DSA-SHA2-128s

| Spend Path | Recommended F | Leader Unlock L | Approx. Hash Headroom | Approx. Normal-Tail Retry Rate |
| --- | --- | --- | --- | --- |
| Profile B Hybrid + Mode 1 | 850B | 9,777B | +562 (~3.53 sd) | ~0.02% |
| Profile C / Escape + Mode 1 (high margin) | 1,000B | 9,759B (C) | +558 (~3.51 sd) | ~0.02% |
| Profile C / Escape + Mode 1 (compact) | 850B | 9,609B (C) | +483 (~3.04 sd) | ~0.12% |
| Profile B Hybrid + Mode 2 | 919B (max) | 10,000B | Scales with N/tokens | Local check required |
| Profile A Escape + Mode 2 | 1,042B (max) | 10,000B | +668 (N=1) .. +90 (N=247) | ~0.001% (N=1), ~2.3% (N=150), ~10% (N=200), ~49% (N=247) |
| Profile B Escape + Mode 2 | 1,046B (max) | 10,000B | +668 (N=1) .. +90 (N=247) | ~0.001% (N=1), ~2.3% (N=150), ~10% (N=200), ~49% (N=247) |
| Profile C Pure-PQ + Mode 2 | 1,087B (max) | 10,000B | +668 (N=1) .. +90 (N=247) | ~0.001% (N=1), ~2.3% (N=150), ~10% (N=200), ~49% (N=247) |

*(Mode 2 retry rates above assume BCH-only 1-output transactions and reflect the tighter of the two VM limits under normal-tail approximations with `sd ~ 159` hash iterations / `~129k` `opCost`: `hashLimit` dominates up to `N ~ 225`, whereas `opCostLimit` dominates near the mean-cost ceiling at `N = 245..247`, where projected `opCost` headroom drops to `+17.7k..+2.2k` (~0.027% of `opCostLimit`). `N = 247` is a mean-cost boundary, NOT a wallet guarantee; token-bearing inputs/outputs (`114B` records) and extra outputs reduce capacity proportionally. Wallets SHOULD enforce a conservative operational batch cap—e.g., `<= 100` BCH-only inputs or local CashVM preflight budget checks—when batching Mode 2 spends.)*

If `extraSpendBytecode` (such as `ms_witness_pin`, 37B per pinned vault for `leader_idx <= 16`) is appended to `spend_script` on an `L = 10,000B`-capped spend, reduce `F` byte-for-byte so `L` stays `<= 10,000B`.

### 5.2. Local Retry Procedure

If local `BCH_2026_05` evaluation exceeds `opCostLimit` or `hashLimit`, the signer MUST generate fresh hedged randomness `opt_rand` (FIPS 205 Algorithm 22 / randomized signing) to obtain an independent `R` and re-sign `msg_69B` (the underlying `spend_script` does not change). Using hedged signing here is a `rev7.0` CashVM-budget retry requirement (not a FIPS 205 security requirement): deterministic `SLH-DSA` signing (`opt_rand = PK.seed`) MUST NOT be used on high-fan-in Mode 2 transactions where a fixed `(sk, msg_69B)` pair could deterministically land above the VM budget ceiling.
