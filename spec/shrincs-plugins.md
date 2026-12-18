# Appendix (rev7.1) — Experimental SHRINCS-Derived CheckDataSig Plug-Ins

Status: Experimental Additive Appendix (rev7.1; v7.0 core shells, routers, and modules frozen)
Upstream Reference: BIP 363 Draft v0.2.0 (`SHRINCS/shrincs-bip`)
Template: ../templates/pq-vault-v7.1-shrincs.template.json
Manifest: ../templates/v7.1-shrincs-manifest.json
Reference Implementation: ../src/shrincs.mjs

> **Experimental warning:** BIP 363 (SHRINCS) is an early Draft (v0.2.0) whose parameters and security proof remain under active review, and the `0xf1` / `0xf2` key-prefix bytes are provisional experimental tags outside the assigned `CHIP-2026-06_PQGS` registry. Do not use these plug-ins for production custody prior to upstream stabilization and independent audit.

## 1. Design Goal: Separate Plug-Ins Over Frozen v7.0 MAST

SHRINCS (BIP 363) combines a compact stateful hash-based signature scheme (FXMSS + WOTS+C) with a reduced-budget stateless fallback (`SLH-DSA-SHA2-128s` at 2^40 signatures). Because `pq-vault-v7` already implements spend-time branch switching and key isolation inside Layer 2 (`router_a`, `router_b`, `router_c`), rev7.1 decomposes SHRINCS into two independent, 33-byte-key `(3 -> 1)` `CheckDataSig` plug-ins rather than a single monolithic 49-byte-key verifier:

- **`stateful_cds` (`0xf1`, 399B):** Standalone FXMSS + WOTS+C (`ctx = ""`), composable directly with frozen v7.0 `hybrid_cds_prefix` (`29B`) into `hybrid_stateful_cds` (`428B`).
- **`stateless_cds` (`0xf2`, 573B):** Pure FIPS 205 `SLH-DSA-SHA2-128s-2^40` (`d = 5, h' = 9, a = 13, k = 10, w = 16, m = 24, ctx = ""`).

Keeping the two schemes separate eliminates cross-root key baggage, preserves exact 33B / 66B key-shape parity with `0x08` `SLH-DSA-128s`, keeps the `573B` stateless verifier off-chain on every stateful spend, and enforces strict key independence between primary and escape MAST branches.

## 2. Plug-In Contracts, Tags, and Function Namespaces

Both plug-ins satisfy all five `spec/architecture.md` §6 invariants (arity `3 -> 1`, strict `NULLFAIL` checked prior to key validation, internal tag & length checks, zero net altstack, and disjoint function namespaces):

| Module | Bytes | SHA-256 of Bytecode | Prefix Tag | Tagged PK | Signature Size | Fn Namespace |
| --- | --- | --- | --- | --- | --- | --- |
| stateful_init | 69 | 0x503c72a6c24143136270e0fd993f8c2ef5e6dde65c41405bcb871a98e76c914b | — | — | — | 'FXM' (0x46584d..0f) |
| stateful_cds_core | 330 | 0xee25f2b817c50ec5fe40819e8bbeb8caadaa80b42065d31e730aba3bb7bc5cf8 | 0xf1 | 33B (0xf1 \|\| pk_seed \|\| sf_root) | 548B - 4,615B | 'FXM' |
| stateful_cds | 399 | 0xf1836f2b6f4c1196acf8e90e182b9476a7c9f8fa50398975e966baba839bf236 | 0xf1 | 33B | 548B - 4,615B | 'FXM' |
| hybrid_stateful_cds | 428 | 0xbf99458dc64d0fad1161314b267ce103e1c15832e767ca49144692485306f638 | 0xf1 (PQ leg) | 66B (secp_pk \|\| 0xf1 \|\| pk_seed \|\| sf_root) | 613B - 4,680B | 'FXM' |
| stateless_init | 253 | 0x320d545e9cafab86ff3ac8499d150278f776db6e30dff3ce008e6e893a873868 | — | — | — | 'S40' (0x533430..11) |
| stateless_cds_core | 320 | 0x9c09837d0f3126f62113d19692480056a0b240dcd169b44068f3287b1318983d | 0xf2 | 33B (0xf2 \|\| pk_seed \|\| sl_root) | 5,776B | 'S40' |
| stateless_cds | 573 | 0x809f2292879124cc86f2b88aaac7f0439cbdb56440e24c17ba3c22eb0baf8abc | 0xf2 | 33B | 5,776B | 'S40' |

### 2.1. Standalone `stateful_cds` (`0xf1`) Signature and Digest Format

- Signature layout: `leaf_height (1B, 0..254) || R (16B) || leaf_index (1..4B BE, width = ceildiv(min(depth, 32), 8)) || counter (2B BE) || wots_c_chains (512B) || fxmss_auth (16 * depth B)`, where `depth = 255 - leaf_height` and `leaf_index < 2^min(depth, 32)`.
- Digest (`ctx = ""`): `leaf_9B = leaf_height (1B) || BE8(leaf_index)`, `digest_32B = SHA256(R || pk_seed || SHA256(R || pk_seed || sf_root || leaf_9B || 0x0000 || msg) || leaf_9B)`.
- `H_grind`: `SHA256(pk_seed || zeros(48) || leaf_9B || 0x16 || digest_32B || zeros(8) || counter)[:16]`; enforces constant nibble sum `== 240`, yielding strictly fixed WOTS+C verification work (`240` `F` steps = `480` SHA-256 iterations, zero variance, zero VM-budget retries).

### 2.2. Standalone `stateless_cds` (`0xf2`) Parameters

Pure FIPS 205 `SLH-DSA-SHA2` with `n = 16, w = 16, d = 5, h' = 9 (h = 45), a = 13, k = 10, m = 24` (`2^40` signature budget, `ctx = ""`). On `msg_69B`, the inner `H_msg` preimage remains `119B` (2 SHA-256 blocks).

## 3. Profile Compositions (Frozen v7.0 Shells and Routers)

All four compositions reuse the immutable `62B` `prevout_*` shell and `router_a` (`105B`), `router_b` (`69B`), `router_c` (`62B`), and `router_ms` (`144B`/`145B`) byte-for-byte:

| Profile | Policy | Router (v7.0) | `sel = <1>` Branch | `sel = <0>` Branch | Mode 1 Leader L (F) | Mode 2 Ceiling (100 KB TX) |
| --- | --- | --- | --- | --- | --- | --- |
| Profile A | secp OR stateless | router_a (105B) | Classical secp | stateless_cds (0xf2) | 271B / ~7,160B (F=450) | ~435-465 (escape) |
| Profile B Hybrid | (secp AND stateful) OR stateless | router_b (69B) | hybrid_stateful_cds (secp AND 0xf1) | stateless_cds (0xf2) | 1,434B (F=0, D=1) / ~7,200B (F=450) | ~850 (stateful) / ~435-465 (escape) |
| Profile B Plain | stateful OR stateless | router_b (69B) | stateful_cds (0xf1) | stateless_cds (0xf2) | 1,307B (F=0, D=1) / ~7,200B (F=450) | ~850 (stateful) / ~435-465 (escape) |
| Profile C | stateless only | router_c (62B) | stateless_cds (0xf2) | — | 7,127B (F=450) | ~435-465 |

## 4. Measured CashVM Benchmarks (`BCH_2026_05`)

Reproduced by `node bench/shrincs.mjs` (BCH-only `P2SH32` inputs, 1 `P2SH32` output, `leader_idx = 0`):

### 4.1. `0xf1` Stateful (`FXMSS + WOTS+C`)

| Spend Case | Sig Bytes | Leader L | TX Bytes | Meas. opCost (% Limit) | Meas. Hash Iters (% Limit) |
| --- | --- | --- | --- | --- | --- |
| B Plain UXMSS D=1 (Mode 1, F=0) | 548 | 1,307 | 1,404 | 709,122 (65.8%) | 524 (77.7%) |
| B Plain UXMSS D=8 (Mode 1, F=0) | 660 | 1,419 | 1,516 | 754,083 (64.6%) | 538 (73.7%) |
| B Plain UXMSS D=31 (Mode 1, F=0) | 1,031 | 1,790 | 1,887 | 913,403 (62.4%) | 584 (63.8%) |
| B Plain UXMSS D=255 (Mode 1, F=0) | 4,615 | 5,374 | 5,471 | 3,347,762 (77.3%) | 1,032 (38.1%) |
| B Hybrid UXMSS D=1 (Mode 1, F=0) | 548 | 1,434 | 1,531 | 739,920 (62.7%) | 527 (71.5%) |
| B Hybrid UXMSS D=31 (Mode 1, F=0) | 1,031 | 1,917 | 2,014 | 944,898 (60.3%) | 587 (60.0%) |
| B Hybrid BXMSS D=10 (Mode 1, F=0) | 693 | 1,579 | 1,676 | 798,996 (61.7%) | 545 (67.3%) |
| B Plain UXMSS D=1 (Mode 1, N=935, F=0) | 548 | 1,307 | 99,476 | 709,315 (65.8%) | 524 (77.7%) |
| B Plain UXMSS D=1 (Mode 2, N=1, F=0) | 548 | 1,461 | 1,558 | 677,088 (56.3%) | 532 (70.8%) |
| B Plain UXMSS D=1 (Mode 2, N=50, F=0) | 548 | 1,461 | 6,703 | 1,071,500 (89.2%) | 647 (86.2%) |
| B Plain UXMSS D=1 (Mode 2, N=100, F=600) | 548 | 2,070 | 12,562 | 1,475,953 (87.4%) | 765 (72.5%) |
| B Plain UXMSS D=1 (Mode 2, N=500, F=4,900) | 548 | 6,370 | 58,864 | 4,734,925 (92.3%) | 1,705 (53.2%) |
| B Plain UXMSS D=1 (Mode 2, N=850, F=8,530) | 548 | 10,000 | 99,244 | 7,583,883 (94.4%) | 2,529 (50.4%) |

### 4.2. `0xf2` Stateless (`SLH-DSA-SHA2-128s-2^40`)

| Spend Case | Leader L | TX Bytes | Meas. opCost | opCost Headroom | Meas. Hash Iters | Hash Headroom |
| --- | --- | --- | --- | --- | --- | --- |
| Profile C 0xf2 (Mode 1, N=1, F=450) | 7,127 | 7,224 | 4,257,915 | +1,476,485 | 2,949 | +635 |
| Profile C 0xf2 (Mode 1, N=880, F=450) | 7,127 | 99,521 | 4,282,714 | +1,451,686 | 2,979 | +605 |
| Profile C 0xf2 (Mode 2, N=1, F=3,169) | 10,000 | 10,097 | 4,449,273 | +3,583,527 | 3,227 | +1,793 |
| Profile C 0xf2 (Mode 2, N=250, F=3,169) | 10,000 | 36,242 | 6,535,038 | +1,497,762 | 3,902 | +1,118 |
| Profile C 0xf2 (Mode 2, N=400, F=3,169) | 10,000 | 51,994 | 7,806,964 | +225,836 | 4,315 | +705 |
| Profile C 0xf2 (Mode 2, N=475, F=3,169, lucky sig) | 10,000 | 59,869 | 8,001,767 | +31,033 | 3,981 | +1,039 |

*(As in `SLH-DSA-128s`, `0xf2` Mode 2's mean-cost ceiling around `N ~ 435-465` is bounded by `opCostLimit`, and hedged signing retries apply near the boundary; `0xf1` stateful is fixed-work and never requires VM-budget retries.)*

### 4.3. Mainnet Verification Transactions (`rev7.1`)

All 9 `rev7.1` SHRINCS spend paths (Profiles A Escape, B Hybrid `UXMSS`/`BXMSS` & Escape, B Plain `UXMSS` & Escape, C Mode 1/2, and `2-of-3` MMR multisig with stateful `0xf1` co-signers and `3B` `ms_witness_pin`) were executed live on Bitcoin Cash mainnet as a chained sequence of aggregated (`0xfaffffff` leader + `0xffffffff` follower) mixed BCH + CashTokens `P2SH32` spends via `scripts/matrix-demo-tx.mjs`:

| Profile & Path | Layer 3 Binding Mode | Token Input | Mainnet TX |
| --- | --- | --- | --- |
| Profile A Escape (`0xf2` stateless) | Mode 2 `sighash_builder` (0-CS, `F=500`) | Leader (#0) | [`9c368372...8b6dc`](https://bchexplorer.cash/tx/9c368372466d8e60ae706e39dbe35dfad07329d025cdc119d4918feb1468b6dc) |
| Profile B Hybrid (`secp AND 0xf1` UXMSS `D=1`) | Mode 1 `cs_cds_sighash` (`F=0`) | Follower (#1) | [`1bf5d3f7...03211`](https://bchexplorer.cash/tx/1bf5d3f7382ab0c46a016a89fabe07aaeccb5cd2a0927f9de749b22251c03211) |
| Profile B Hybrid (`secp AND 0xf1` BXMSS `D=5`) | Mode 2 `sighash_builder` (0-CS, `F=0`) | Leader (#0) | [`d9e2a8b7...9621f`](https://bchexplorer.cash/tx/d9e2a8b78096a7979fdddfa7330334e229b458a3ea186d80b0e3ba5f2999621f) |
| Profile B Hybrid Escape (`0xf2` stateless) | Mode 2 `sighash_builder` (0-CS, `F=500`) | Leader (#0) | [`af062fbe...773d0`](https://bchexplorer.cash/tx/af062fbecce12ac51a7f051913776407d846520153dc207bcd2d0d33b27d73d0) |
| Profile B Plain (`0xf1` UXMSS `D=8`) | Mode 2 `sighash_builder` (0-CS, `F=0`) | Follower (#1) | [`7eeea788...04d9c`](https://bchexplorer.cash/tx/7eeea78828373fe8b86c127f6deb6e1a9b52a19a90618581b64adfb0a2304d9c) |
| Profile B Plain Escape (`0xf2` stateless) | Mode 1 ephemeral `cs_cds_sighash` (`F=450`) | Leader (#0) | [`41fe752d...2a97f`](https://bchexplorer.cash/tx/41fe752d253068c8a4ae437bfa0694e0f02cb1cc6b31907303fb0507d092a97f) |
| Profile C (`0xf2` stateless) | Mode 1 ephemeral `cs_cds_sighash` (`F=450`) | Leader (#0) | [`a775d45e...0974f`](https://bchexplorer.cash/tx/a775d45e647cbd64e37157a6b816cc8241a97c63196d0654bd87f4123eb0974f) |
| Profile C (`0xf2` stateless) | Mode 2 `sighash_builder` (0-CS, `F=500`) | Follower (#1) | [`4d2d7a30...5921f`](https://bchexplorer.cash/tx/4d2d7a30e4addfb0b46c41d6e33b7062fff6718a614ae71460d3acd18a25921f) |
| MMR Multisig (`2-of-3`, `0xf1` co-signers) | `router_ms` + Profile B Plain `0xf1` Mode 1 (`F=0`) + `3B` `ms_witness_pin` | Leader (#0) | [`a47c426f...4fae6`](https://bchexplorer.cash/tx/a47c426f0b9e04dcb221b75d04d92b8180d315c3ad79d997b4991470e6c4fae6) |

## 5. Mandatory Stateful Signer & Security-Model Obligations

1. **Monotonic state counter (`0xf1`):** Reusing a `state_ctr` under the same `0xf1` key to sign two distinct `msg_69B` values enables forgeries. Wallets MUST persist `state_ctr + 1` (or an exhaustion marker) in durable, rollback-resistant storage *before* computing an FXMSS signature, disallow concurrent stateful signing, never back up or restore state counters, and immediately switch to the `sel = <0>` `0xf2` stateless escape branch whenever state is lost, restored from seed, or uncertain.
2. **Aggregation synergy:** Consolidating up to ~935 (Mode 1) or ~850 (Mode 2) same-address UTXOs via Layer 1 `nSequence` nibble-6 (`0xA`) aggregation consumes only a single stateful leaf (`state_ctr += 1`).
3. **EUF-CMA only (no BUFF / MBS):** Per BIP 363, SHRINCS claims EUF-CMA only (not SUF-CMA or message-bound signatures; a malicious signer can grind a single signature valid for two messages in ~2^70 SHA-256 compressions). Single-owner vault unforgeability is unaffected, while DSP v2 verifiers (`spec/security-model.md` §6) should note this signer-side equivocation bound.
4. **Independent branch seeds:** Primary (`0xf1`) and escape (`0xf2`) branches MUST be generated from independent 48-byte domain-separated seeds per `spec/signing-policy.md` §2.1.
