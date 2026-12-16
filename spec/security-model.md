# Universal Post-Quantum Vault v7.0 — Security Model and Cryptographic Analysis

Status: Specification Freeze (v7.0, pending external verification)

## 1. Primitive Security Taxonomy

To avoid conflating NIST post-quantum security categories, ideal-hash query bounds, and composed protocol guarantees, v7.0 classifies underlying primitives as follows:

| Primitive / Construction | Role in v7.0 | Classical Assumption / Generic Bound | Quantum Assumption / Generic Bound |
| --- | --- | --- | --- |
| FIPS 205 Pure SLH-DSA-SHA2-128s | Layer 2 PQ CDS signature | NIST Security Category 1 (~128-bit classical EUF-CMA) | NIST Security Category 1 (hash-based EUF-CMA) |
| secp256k1 BCH Schnorr | Profile A main & Profile B hybrid hedge | ~128-bit ECDLP / Schnorr EUF-CMA | Broken by Shor's algorithm (0-bit PQ secrecy) |
| SHA-256 / SHA-256d (fixed target) | P2SH32, router/branch hashes, SHA256(spend_script) | ~2^256 generic preimage / 2nd-preimage queries | ~2^128 generic Grover query complexity |
| SHA-256 / SHA-256d (collision) | Interactive multi-party setup, BCH native sighash / PQV-SH sub-hashes | ~2^128 generic birthday queries | ~2^85 generic quantum collision query complexity (2^(256/3)) |
| HASH160 (sole-owner P2SH20) | Optional legacy 23B lock | ~2^160 generic preimage / ~2^80 collision | ~2^80 generic Grover preimage / ~2^53 quantum collision |

*(Note: Quantum figures above denote idealized generic oracle query complexities, without accounting for circuit depth, serial SHA-256 latency, or quantum memory costs.)*

## 2. Profile Authorization Predicates and Independence Assumptions

Let `S` denote valid `secp256k1` Schnorr/ECDSA authorization, `P_1` primary PQ authorization, and `P_2` escape PQ authorization:

1. **Profile A (`S OR P_2`):** Classically unforgeable if BOTH `S` and `P_2` hold. Post-quantum unforgeable on an unspent address ONLY under the signer-policy precondition (`spec/signing-policy.md` Section 2.2) that `secp_pk` has never been exposed; once `secp_pk` is public, a quantum adversary computing `d = log_G(secp_pk)` satisfies `S` directly.
2. **Profile B (`(S AND P_1) OR P_2`):**
    - Against a classical adversary with a break of `P_1` (but not `S` and not `P_2`), the `S AND P_1` main branch remains unforgeable via `hybrid_cds_prefix`'s `OP_CHECKDATASIGVERIFY` over `msg_69B`. However, overall vault unforgeability STILL assumes `P_2` is not broken, because `sel = <0>` authorizes spends using `P_2` alone.
    - When `P_1` and `P_2` both instantiate `SLH-DSA-SHA2-128s` with isolated keys/signers, `P_2` hedges against hot-signer implementation bugs or `secp256k1` opcode deprecation, whereas hedging against a mathematical break of `SLH-DSA-SHA2-128s` requires instantiating `P_2` with an algorithmically independent family (or requiring a hybrid/multisig escape).
3. **Profile C (`P_1`):** Unforgeability relies directly on `P_1` and hash commitments, with zero persistent elliptic-curve keys. Note that Profile C + Mode 1 still executes `secp256k1` verification opcodes at spend time (relying on Section 3's algebraic reduction rather than discrete-log secrecy), whereas Profile C + Mode 2 eliminates elliptic-curve execution completely.

## 3. Shared-Signature Binding Analysis (`cs_cds_sighash`, Mode 1)

Mode 1 binds native `OP_CHECKSIGVERIFY` (`scriptCode = cs_cds_sighash`) to a PQ-authenticated 32-byte digest `mid` by passing the **same** 64-byte BCH Schnorr signature `(r, s)` and 33-byte compressed public key `P` to both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY`. Crucially, the algebraic reduction below requires **zero secrecy** of the discrete logarithm `d = log_G(P)`.

### 3.1. Lemma 1 — Strict BCH Schnorr Dispatch and Unique Curve Point `R'`

**Statement.** In any non-aborting execution of `cs_cds_sighash`, both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` execute BCH Schnorr verification (never ECDSA) and reconstruct the exact same non-infinity curve point `R'` on `secp256k1`.

**Proof.**
1. `cs_cds_sighash` enforces `len(secp_tx_sig) == 64` (`<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY`), appends the 1-byte `ht` (`65` bytes total) for `OP_CHECKSIGVERIFY`, and passes the original 64-byte `secp_tx_sig = (r, s)` and identical 33-byte `P` to `OP_CHECKDATASIGVERIFY`. Under Bitcoin Cash consensus rules (2019-05-15 Schnorr specification), 65-byte `OP_CHECKSIG` signatures and 64-byte `OP_CHECKDATASIG` signatures are unconditionally verified as BCH Schnorr.
2. For message digest `m`, BCH Schnorr checks `P != O`, `0 <= r < p`, `0 <= s < n`, computes `e = int_BE(SHA256(r || P || m)) mod n`, reconstructs `R' = s*G - e*P`, and requires:
    - `R' != O`
    - `x(R') == r` (over `F_p`, not mod `n`)
    - `Jacobi(y(R'), p) == +1`
3. Over `F_p`, `y^2 == r^3 + 7 (mod p)` has at most two roots `+y` and `-y`. Because the `secp256k1` field prime satisfies `p == 3 (mod 4)`, `-1` is a quadratic non-residue modulo `p`, so `Jacobi(-y, p) = -Jacobi(y, p)`. At most one curve point `R'` has `x(R') == r` and `Jacobi(y(R'), p) == +1`. Because `(r, P)` are identical in both checks, both verifications reconstruct the identical curve point `R'`. Q.E.D.

*(Remark on ECDSA: The unique-point proof relies on BCH Schnorr's Jacobi y-parity check over `F_p` and does not extend to ECDSA, which checks only `x(R') == r (mod n)` and permits opposite points `R_1 = -R_2` under the same `(r, s)` when `d` is known. Enforcing 64-byte BCH Schnorr closes this algebraic degree of freedom.)*

### 3.2. Theorem 1 — Algebraic Reduction to Same-Prefix Challenge Congruence

**Statement.** Let `m_1 = SHA256(SHA256(BchSighashPreimage(tx, in, cs_cds_sighash, ht)))` be the 32-byte BCH Replay-Protected Sighash (`SIGHASH_FORKID`, with `CHIP-2022-02` CashTokens extensions) checked by `OP_CHECKSIGVERIFY`, and let `M = SHA256(mid)` be the 32-byte digest checked by `OP_CHECKDATASIGVERIFY`, where `(mid, ht, P, cs_cds_sighash)` are fixed inside `spend_script`. Any adversary—classical or quantum, **even given explicit knowledge of `d = log_G(P)`**—that causes `cs_cds_sighash` to succeed with `m_1 != M` MUST produce `(r, m_1)` (`0 <= r < p`, `m_1 != M`) such that:

```text
int_BE(SHA256(r || P || m_1)) == int_BE(SHA256(r || P || M))  (mod n)
```

**Proof.** By Lemma 1, both verifications reconstruct the identical point `R'` in the prime-order-`n` group generated by `G` (`P != O`):

```text
s*G - e_1*P = R' = s*G - e_2*P
  <=> (e_1 - e_2)*P = O
  <=> e_1 == e_2 (mod n)
```

where `e_1 = int_BE(SHA256(r || P || m_1)) mod n` and `e_2 = int_BE(SHA256(r || P || M)) mod n`. Q.E.D.

*(Conversely, if `m_1 == M`, anyone knowing `d` can compute valid `(r', s')` for the authorized digest `M`, mutating TXID without changing `m_1`; see Section 5.)*

### 3.3. Generic Random-Oracle and Quantum Random-Oracle Hardness Analysis

Modeling `H = SHA256` as an ideal random oracle over 97-byte inputs `r (32B) || P (33B) || digest (32B)`:

1. **Negligible mod-`n` folding slack:** Because `2^256 - n = 0x14551231950b75fc4402da1732fc9bebf < 2^129`, at most two integers in `[0, 2^256)` map to the same residue modulo `n`, and a random output falls in the upper wraparound band `[n, 2^256)` with probability `< 2^-127`. Even if an attacker pre-searches `r` so `H(r || P || M)` lands in the two-representative band `[0, 2^256 - n)`, each candidate `m_1 != M` has at most 2 winning 256-bit outputs out of `2^256` (`<= 2^-255` classical success per query).
2. **Prefix coupling via `r || P`:** Unlike an unconstrained collision game `H(x_1) == H(x_2)` (which falls to `~2^128` classical birthday or `~2^85` quantum collision search), `r || P` is shared across both evaluations `H(r || P || m_1)` and `H(r || P || M)` for fixed `P` and fixed `M` (`q = 1` when `P = P_eph` is fresh per spend, or `q` targets `(P, M_1..M_q)` if `P` is reused across `q` spends). Varying `r` simultaneously randomizes the target value `H(r || P || M) mod n` that `H(r || P || m_1) mod n` must hit.
3. **Expected generic query scaling:**
    - Classical ROM: `Omega(2^256 / q)` oracle queries (`Omega(2^256)` for fresh ephemeral `P_eph`, `q = 1`).
    - Quantum ROM (generic search bound): Conditioning on all target values `T_r = H(r || P || M) mod n` leaves the remaining outputs `H(r || P || m_1) mod n` (`m_1 != M`) independent of `T_r` with per-location hit probability `<= 2 / 2^256 = 2^-255`. By standard QROM distributional search bounds (e.g., Cojocaru–Garay–Song), a `Q`-query quantum algorithm—even querying `(r, m_1)` in joint superposition—achieves advantage `O(Q^2 / 2^256)` for a single target (`q = 1` with fresh `P_eph`, requiring `Omega(2^127.5)` queries) and `O(q * Q^2 / 2^256)` across `q` targets sharing the same `P`. Using a fresh discarded `P_eph` on every Mode 1 spend (including Profile B Hybrid) enforces `q = 1`. A full adaptive protocol-level QROM security proof and concrete SHA-256 instantiation remain outside this generic random-oracle analysis.

## 4. Conditional End-to-End Unforgeability Summary

Under the wallet and signer obligations of `spec/signing-policy.md` (and `spec/mmr-multisig.md` for `router_ms`), authorizing an unintended transaction effect from a `P2SH32` v7.0 vault requires at least one of:

1. **Commitment preimage/collision break:** Finding a second preimage (or setup-time collision in interactive multi-party flows) on `P2SH32`, `leader_router_hash`, `bh`, `param_b_root`, `param_mmr_hash`, or `SHA256(spend_script)`.
2. **Signature forgery:**
    - Profile A Classical (`sel = <1>`): Forging `secp256k1` (or recovering `secp_sk` via Shor's algorithm if `secp_pk` was exposed in violation of Profile A policy).
    - Profile B Hybrid (`sel = <1>`): Forging `secp256k1` AND `PQ_1` classically, or forging `PQ_1` quantumly.
    - Pure-PQ / Escape branches (`Profile C`, `Profile A/B sel = <0>`): Forging `FIPS 205 Pure SLH-DSA-SHA2-128s` on `msg_69B`.
3. **Transaction-digest or gadget break:**
    - Mode 1: Satisfying Theorem 1's congruence (`m_1 != M`), or finding a BCH Replay-Protected Sighash (`SIGHASH_FORKID` + `SIGHASH_UTXOS`) SHA-256d second preimage (or interactive chosen-transaction collision) with `m_1 == M`.
    - Mode 2: Finding a `PQV-SH v5.0` SHA-256 / `SHA256-S16` second preimage or collision (assuming `validateMode2CashTokensPolicy` was enforced at signing time).
4. **MMR co-signer compromise (`router_ms`):** Compromising a valid threshold of enrolled co-signer scripts (subject to `spec/mmr-multisig.md` Section 5).

## 5. Malleability Taxonomy

| Threat Model | Profile A Classical | Mode 1 (cs_cds_sighash) | Mode 2 (sighash_builder) | router_ms + ms_witness_pin |
| --- | --- | --- | --- | --- |
| Classical third party (no secret keys) | Non-malleable (Schnorr; LOW_S ECDSA) | Non-malleable (d_eph discarded) | Non-malleable | Followers deterministically non-malleable (under single-0xA-leader policy); leader non-malleable with M single-input co-signers or >= 1 3B ms_witness_pin |
| Vault owner / holder of d or d_eph | Can re-sign TXID (same effects) | Can re-sign secp_tx_sig (same mid & effects) | Non-malleable on pure-PQ legs without new PQ sig (B Hybrid secp_sk can re-sign secp_cds_sig for same msg_69B) | Co-signer re-sign mutates TXID only (effects invariant) |
| Quantum mempool attacker (Shor on public P) | Full spend if secp_pk exposed; safe on unspent Escape | Can re-sign secp_tx_sig for SAME mid (TXID mutates; outputs invariant) | Outputs PQ-bound; TXID PQ non-malleable on pure-PQ legs (A/B Escape, C) with PQ non-malleable co-inputs (B Hybrid secp_cds_sig remains re-signable for same msg_69B) | Inherits Mode 1 vs Mode 2 and authorization branch of co-signers |

Mode 2 eliminates the classical `OP_CHECKSIG` transaction-signature gadget (`cs_cds_sighash`). Workflows that depend on unconfirmed parent TXID stability—such as unconfirmed CPFP child chains or an unconfirmed CashTokens genesis child immediately spending an unconfirmed `vout = 0` parent output—in the presence of a live quantum mempool adversary MUST use Mode 2 (`sighash_builder`) on pure-PQ authorization branches (Profile C or Profile A/B Escape), alongside PQ non-malleable witnesses on every other input in the transaction.

## 6. Proposed Double-Spend Proof Extension (DSP v2) — Semantics

Because v7.0 vaults do not execute top-level `OP_CHECKSIG` inside `prevout_*`, standard `dsproof-beta` nodes do not emit proofs automatically. A proposed v7.0-aware DSP v2 verifier MUST distinguish **conflicting transaction commitments** from benign signature re-randomization:

1. **Exact bytecode matching:** DSP verifiers MUST match the exact 6-byte prefix and 24-byte suffix of `prevout_*` (plus `P2SH32`/`P2SH20` hash equality on disputed outpoint `U`) and exact canonical router/spend-script templates—never push-stripped pattern fingerprints.
2. **Conflict requirement (`digest_1 != digest_2`):** Two valid branch-CDS authentications over `(SHA256(spend_script_1) || U_37B)` and `(SHA256(spend_script_2) || U_37B)` constitute a double-spend proof ONLY when the extracted transaction commitments differ (`mid_1 != mid_2` in Mode 1, `sighash_digest_1 != sighash_digest_2` in Mode 2, or differing committed transaction effects across distinct spend-script templates), preventing hedged SLH-DSA re-rolls (`R_1 != R_2` on the identical `spend_script`), filler-length changes on the same transaction commitment, or quantum `secp_tx_sig`-only TXID mutations on the same `mid` from raising false double-spend alerts.
3. **Follower proofs:** O(N) follower conflict proofs reconstruct `hashPrevouts` (Mode 1 / Profile A Classical) or Stream 1 `in_hash` (Mode 2) to prove that an authenticated `0xA` leader `curr_outpoint != U` sharing `U`'s `lockingBytecode` included `U` as a non-`0xA` follower input in a conflicting transaction.
