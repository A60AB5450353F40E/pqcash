# Universal Post-Quantum Vault Architecture and SLH-DSA-SHA2-128s Verifier in Bitcoin Cash Script

    Author: bitcoincashautist
    Last Edit Date: 2026-12-18 (revision 7.1.1 — rev7.1 SHRINCS Mainnet Verification & Chained Matrix Generator; v7.0/v7.1 Bytecode Frozen)

**Abstract.** We present a three-layer post-quantum (PQ) vault architecture executable in pure Bitcoin Cash Script using the May 2025 and May 2026 virtual-machine upgrades (`BCH_2026_05`), requiring no additional consensus changes while preserving an offline spend-time upgrade path to `OP_SIGHASH` (`CHIP-2026-06_OSH`) and key-format alignment with overloaded `OP_CHECK[DATA]SIG` (`CHIP-2026-06_PQGS`).

A fixed `62B` `P2SH` redeem-script template (`P2SH32` default for ~128-bit generic quantum fixed-target preimage resistance, or zero-script-change `P2SH20` for sole-owner legacy compatibility) commits to a pluggable `leader_router` via a single 32-byte `SHA256` hash and enables `64B` (`105B`-wire) cross-input followers opted in via `nSequence` nibble 6 (`bits 27..24 == 0xA`, BIP 68 / `OP_CSV` compatible and committed by both BCH's Replay-Protected Sighash (`SIGHASH_FORKID`) and `PQV-SH v5.0`) at a constant `5,376` `opCost` per follower. Four standardized profiles share this exact outer template: **Profile A** (`105B`, `secp0 OR scheme1`), **Profile B** (`69B`, branchless `scheme0 OR scheme1`), **Profile C** (`62B`, fixed-size `scheme0`), and **MMR Multisig** (`144B`/`145B`, scheme-agnostic `M`-of-`N` and weighted delegated multisig with built-in leader `nSequence` enforcement).

Every single-owner CDS branch commits to a two-component leaf hash `bh = SHA256(SHA256(cds_body) || SHA256(pk))` and authenticates a fixed `69B` outpoint-pinned message `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` via a `575B` `CHIP-2026-06_PQGS` `0x08`-tagged FIPS 205 Pure `SLH-DSA-SHA2-128s` (NIST Category 1) verifier (`slhdsa_cds`, averaging `~5.99M` `opCost`) strictly before executing `spend_script`. At spend time, wallets choose between two Layer 3 transaction-binding modes: a `12B` `cs_cds_sighash` gadget giving constant leader Script cost with respect to follower count (size-bounded at **~855–860 same-address inputs per 100 KB TX**, including Pure-PQ Profile C via a fresh ephemeral `P_eph`), or a `270B` zero-`OP_CHECKSIG` `SHA256-S16` digest (`sighash_builder`, `'PQV-SH\x05\x00'`) with a projected BCH-only consolidation ceiling of **~150–247 inputs** if standalone `secp256k1` opcodes are ever deprecated.

**Keywords:** Blockchain, Post-Quantum Cryptography, SLH-DSA, SPHINCS+, Hybrid Signatures, Schnorr, Cross-Input Aggregation, Merkle Mountain Range, Multisig, MAST, Bitcoin Cash Script.

[*(link to discussion)*](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745)

## Repository Map & Specifications

Normative specifications live under `spec/`, Bitauth IDE wallet templates and pinned digests under `templates/`, reusable signing/verification code under `src/`, and tests/benchmarks under `test/` and `bench/`:

| Path | Role |
| --- | --- |
| [spec/architecture.md](spec/architecture.md) | Normative 3-layer script specification, function table, and plug-in contract |
| [spec/signing-policy.md](spec/signing-policy.md) | Mandatory wallet/signer key-concealment, `nSequence`, `nLockTime`, and retry rules |
| [spec/sighash-v5.md](spec/sighash-v5.md) | Normative Mode 2 `'PQV-SH\x05\x00'` / `SHA256-S16` wire digest and CashTokens refusal policy |
| [spec/mmr-multisig.md](spec/mmr-multisig.md) | Normative `router_ms` delegated threshold multisig, setup invariants, and `3B` `ms_witness_pin` |
| [spec/security-model.md](spec/security-model.md) | Primitive security taxonomy, CS+CDS algebraic reduction, malleability table, and DSP v2 semantics |
| [spec/shrincs-plugins.md](spec/shrincs-plugins.md) | Experimental `rev7.1` appendix: SHRINCS-derived `0xf1` `stateful_cds` (FXMSS+WOTS+C) & `0xf2` `stateless_cds` (`SLH-DSA-128s-2^40`) |
| [templates/pq-vault-v7-slhdsa-128s.template.json](templates/pq-vault-v7-slhdsa-128s.template.json) | Unified `BCH_2026_05` Libauth template (Profiles A, B, C, Mode 1/2, `0x08`-tagged `slhdsa_cds`) |
| [templates/pq-vault-v7-mmr-multisig.template.json](templates/pq-vault-v7-mmr-multisig.template.json) | Standalone `BCH_2026_05` MMR `M`-of-`N` multisig template (`prevout_ms`, `router_ms`, `ms_witness_pin`) |
| [templates/pq-vault-v7.1-shrincs.template.json](templates/pq-vault-v7.1-shrincs.template.json) | Additive `rev7.1` Libauth template composing `0xf1` / `0xf2` plug-ins over frozen `v7.0` shells, routers, and `hybrid_cds_prefix` |
| [templates/v7-bytecode-manifest.json](templates/v7-bytecode-manifest.json) | Machine-readable single source of truth for exact shell bytes, fingerprints, and SHA-256 digests |
| [templates/v7.1-shrincs-manifest.json](templates/v7.1-shrincs-manifest.json) | Pinned digests for experimental `rev7.1` SHRINCS plug-in modules and reused `v7.0` module checks |
| [scripts/check-bytecode.mjs](scripts/check-bytecode.mjs) | Deterministic verifier checking all templates against the bytecode manifests |
| [scripts/fetch-nist-vectors.mjs](scripts/fetch-nist-vectors.mjs) | Reproducible extractor for official NIST `ACVP-Server` FIPS 205 `SLH-DSA-SHA2-128s` vectors |
| [scripts/generate-vectors.mjs](scripts/generate-vectors.mjs) | Deterministic generator for cross-language static interoperability vectors under `vectors/` |
| [scripts/matrix-demo-tx.mjs](scripts/matrix-demo-tx.mjs) | Public-seed CLI chained mainnet test-matrix generator for `rev7.1` SHRINCS and `v7.0` SLH-DSA suites |
| [scripts/mmr-demo-tx.mjs](scripts/mmr-demo-tx.mjs) | Public-seed CLI demo generating/signing `2-of-3` MMR multisig + Profile C + `ms_witness_pin` transactions |
| [vectors/](vectors/) | Frozen NIST FIPS 205 KATs plus static cross-language `PQV-SH v5.0`, MMR, and profile vectors |
| [src/](src/) | Reference encoding, BCH native / `PQV-SH` sighash serializers, Mode 2 policy checker, SLH-DSA, MMR, and vault signers |
| [test/](test/) | `node:test` suites (`bytecode`, `slhdsa-unit`, `vectors`, `nist-fips205`, `vault-matrix`, `mmr-multisig`, real `vault-slhdsa`) |
| [bench/](bench/) | Reproducible CashVM benchmark sweeps (`fan-in.mjs` and `mmr-multisig.mjs`) |

### Quick Start

```bash
npm ci               # Reproducible install from committed package-lock.json
npm run check        # Verify fixed shell bytes, canonical module digests, composition & router patterns
npm run test:fast    # Unit, static golden vectors, CashTokens refusal policy, matrix & MMR tests
npm run test:vectors # Cross-language static PQV-SH v5.0, MMR, and vault-profile vectors in CashVM
npm run test:nist    # Official NIST ACVP FIPS 205 SLH-DSA-SHA2-128s sample vectors in CashVM
npm test             # Full suite including real FIPS 205 SLH-DSA-SHA2-128s spends
npm run test:shrincs # Experimental rev7.1 SHRINCS 0xf1 stateful & 0xf2 stateless CashVM suite
npm run bench        # Run Mode 1/Mode 2 fan-in and MMR (M, N) CashVM benchmarks
npm run bench:shrincs # Measure rev7.1 SHRINCS 0xf1/0xf2 CashVM costs and fan-in ceilings
```

All verification suites run without network access after `npm ci` installs dependencies; official NIST fixtures and static interoperability vectors are committed under `vectors/`.

> **Research & test-fixture warning:** `createVaultSuite()` in `src/vault.mjs` derives deterministic test keys from a 1-byte seed and defaults to a mock PQ verifier (`useRealSlh = false`) for fast test and benchmark sweeps. It is provided strictly for reproducible verification, not for generating funded wallets or securing real assets.

## Architecture Overview

Revision 7.0 preserves a strict 3-layer separation so authorization policy is committed at funding time while transaction binding is selected at spend time ([spec/architecture.md](spec/architecture.md)):

1. **Layer 1 (`prevout_*`, `62B` outer redeem-script template):** Commits to a single 32-byte `leader_router_hash` (`Fn <0>`). Same-`scriptPubKey` followers (`depth == 1`, `64B` unlock / `105B` wire for `leader_idx <= 16`) run a 2-iteration `OP_BEGIN ... OP_UNTIL` mutual-exclusion check verifying `self.nSeq[27:24] != 0xA` and `leader.nSeq[27:24] == 0xA` (BIP 68 / `OP_CSV` compatible; canonical values `0xfaffffff`, `0x0a00xxxx`, `0x0a40xxxx`). Because `0xfaffffff != 0xffffffff` activates consensus `nLockTime` enforcement, wallets not setting a future locktime MUST use `tx.locktime = 0` (or `<= floor(HeightToTick(tip) / 600)` per `CHIP-2025-03`[\[19\]](https://gitlab.com/0353F40E/fablous/-/blob/master/readme.md?ref_type=heads), which equals `tip_height` prior to activation; or `< MTP(tip)` for timestamp locktimes `>= 500,000,000`).
2. **Layer 2 (`router_*`, `62B`–`145B` pluggable authorization):** Commits to keys, `CheckDataSig` verifiers, and policy topology. Single-owner routers pack `(cds_body, pk)` into `bh = SHA256(SHA256(cds_body) || SHA256(pk))` and verify `<1> OP_INVOKE OP_VERIFY` over the fixed `69B` outpoint-pinned message `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` (fitting FIPS 205 Pure SLH-DSA `H_msg` inside an exact 2-block `128B` SHA-256 preimage) strictly before invoking `spend_script` (`Fn <2>`). `router_ms` enforces `self.nSeq[27:24] == 0xA` directly so follower slots can never copy a leader unlock.
3. **Layer 3 (`spend_script`, spend-time transaction binding):** Chooses **Mode 1** (`12B` `cs_cds_sighash` at `Fn <3>`, constant leader Script cost with respect to follower count, native `SIGHASH_UTXOS` CashTokens support) or **Mode 2** (`270B` zero-`OP_CHECKSIG` `sighash_builder` implementing `'PQV-SH\x05\x00'`), VM-budget filler `F`, and optional `3B` O(1) `ms_witness_pin` checks.

### Vault Profile Matrix & `A -> B -> C` Lifecycle

| Profile | Policy | Router Size | At-Rest Privacy | Typical Leader Unlock | Capacity / 100 KB TX | Best Fit |
| --- | --- | --- | --- | --- | --- | --- |
| Profile A | secp0 OR scheme1 | 105B | Both keys & escape scheme hashed (SHA256) | 271B (314B wire, classical) | ~949 (classical) / ~859 (Mode 1 eph) / ~150-247 proj. (Mode 2) | Classical daily UX (beats P2PKH at N >= 6) + concealed-key PQ escape (strict non-reuse) |
| Profile B | scheme0 OR scheme1 (default: (Schnorr AND PQ_1) OR PQ_2) | 69B (branchless) | 2-leaf root SHA256(main_bh \|\| esc_bh) | 9,777B (F=850, Mode 1) | ~859 (Mode 1) / ~150-247 proj. (Mode 2) | Reusable addresses, hybrid classical+PQ hedge, and cold isolated backup |
| Profile C | scheme0 (default: Pure PQ) | 62B (fixed-size) | Single bh = SHA256(SHA256(cds) \|\| SHA256(pk)) | 9,609B (F=850) / 9,759B (F=1,000) | ~860 (Mode 1) / ~150-247 proj. (Mode 2) | Minimalist pure-PQ authorization endgame (zero persistent secp256k1 keys) |
| MMR Multisig | M-of-N / weighted delegated (spec/mmr-multisig.md) | 144B (M <= 5) / 145B (M <= 42) | Co-signer scriptPubKeys hashed in MMR | 348B (2-of-3) to 9,226B (30-of-1000) | Up to ~9-10 SLH-DSA or ~30+ Profile A co-signers, or hundreds of followers w/ smaller quorums (shared 100 KB TX budget) | Heterogeneous / weighted PQ treasuries |

All four profiles share the same `62B` outer redeem-script template and `105B`-wire follower format, enabling a progressive **A -> B -> C** custody migration where unspent UTXOs remain indistinguishable on-chain:
- **Profile A** gives classical daily spends while keeping `secp_pk` and the PQ escape hidden—wallets MUST never expose `secp_pk` (no address reuse, distinct `esc_pk` per HD index; see [spec/signing-policy.md](spec/signing-policy.md)).
- **Profile B** keeps reused addresses PQ-safe after `compound_pk` is public, with `Schnorr AND PQ_1` on the main path and an isolated `PQ_2` escape path.
- **Profile C** removes persistent `secp256k1` keys entirely (using ephemeral `P_eph` in Mode 1 today or zero-`OP_CHECKSIG` Mode 2 if `secp256k1` is deprecated).

*(For byte-for-byte `CHIP-2026-06_PQGS v0.2` single-signature `OP_CHECKSIG` parity, unmodified `dsproof-beta`, or inline `OP_CHECKSIG` contract composability, see legacy `rev3.0` under the [`rev3.0` release tag](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0).)*

### Comparison With CHIP-2026-06_PQGS and Quantumroot

| Property | This Spec v7.0 (BCH_2026_05) | CHIP-2026-06_PQGS v0.3 (Native)[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) | Quantumroot Preview (Schnorr + LM-OTS)[\[17\]](https://blog.bitjson.com/quantumroot/) |
| --- | --- | --- | --- |
| Additional consensus change | None (uses BCH_2026_05) | Hard fork (tentative 2028) | None (uses BCH_2026_05) |
| PQ signature scheme | FIPS 205 SLH-DSA-128s (stateless, pluggable) | Protocol scheme registry | RFC 8554 LM-OTS (stateful one-time) |
| Authority token setup | None (single P2SH32 or P2SH20 address) | None (P2PKH / P2SH) | Minting & rotating CashToken authority UTXO |
| Same-address follower unlock | 64B (105B wire; 5,376 opCost) | ~7,992B per input (no aggregation) | 71B (112B wire) |
| Cross-address aggregation | No (single-address fan-in) | No | Yes (400+ unique addresses, 177B/addr) |
| Inputs / 100 KB TX (BCH-only) | ~859-860 (Mode 1) / ~150-247 proj. (Mode 2) | ~12 (P2PKH) | 800+ same-address / 400+ unique addresses |
| Spend-time upgrade to OP_SIGHASH | Yes (no UTXO migration) | Protocol-defined sighashes | Yes (signed verification script) |
| Survives secp256k1 deprecation | Yes (all profiles via Mode 2 on pure-PQ / escape branches) | Yes (compound keys exempt) | Yes (Token Spend path) |

The two pure-Script constructions are also potentially complementary: placing a Quantumroot authority CashToken inside a v7.0 vault or MMR multisig could combine stateless SLH-DSA custody with cross-address sweeps (proposed composition).

## Canonical Bytecode Registry

`npm run check` verifies fixed shell bytes, canonical parameter-free module SHA-256 digests, module composition (`slhdsa_cds`, `hybrid_cds`), and normalized router structures against [templates/v7-bytecode-manifest.json](templates/v7-bytecode-manifest.json). `npm run test:vectors` additionally verifies complete parameterized compilation against frozen profile and MMR fixtures.

| Module | Size | SHA-256 of Bytecode | Role |
| --- | --- | --- | --- |
| cs_cds_sighash | 12B | 0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097 | Fn <3> (Mode 1): constant 12B scriptCode for CS+CDS |
| hybrid_cds_prefix | 29B | 0xe675fe641b4d57d1ea77a6b264784e8a7a735b317cf82d1afb42fbcaad9ecce9 | Zero-CS (3 -> 3) scheme-agnostic hybrid Schnorr CDS adapter |
| s16_flush | 11B | 0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c | Fn <3> (Mode 2): SHA256-S16 1,015B block flush |
| tok_in_prefix | 32B | 0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f | Fn <4> (Mode 2): 114B token prevout prefix builder |
| tok_out_prefix | 30B | 0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e | Fn <5> (Mode 2): 114B token output prefix builder |
| sighash_builder | 270B | 0x248f0deb8fec9fbf8c8fac8fe5027d62eaf523ea844e74b832124c5fb653ac67 | Zero-CS 3-stream SHA256-S16 'PQV-SH\x05\x00' (0 -> 1) |
| slhdsa_init | 253B | 0xef8bbab580a66adcab9895077ae96d2d56347ec4681f2d07e607307b47d959b8 | Stack-neutral (0 -> 0) registrar for 'SLH' & 'SLH'\|\|0x01..0x11 |
| slhdsa_cds_core | 322B | 0x218e24e26fab0e1694671da24d78643eebc0b4d788d4f4145a6c2d21beb63ce2 | Reusable (3 -> 1) strict-NULLFAIL 0x08-tagged SLH-DSA core |
| slhdsa_cds | 575B | 0xea3ca149b65e56d90a817748c3429614ff8216a403401c1aebcbf5c8b8456d76 | 1-shot (3 -> 1) plug-in: slhdsa_init \|\| slhdsa_cds_core |
| hybrid_cds | 604B | 0x9553cd18b8b4e15302b720078451de2391e48a4b119c23e141a8bdc6ea54e5e3 | 1-shot (3 -> 1): hybrid_cds_prefix \|\| slhdsa_cds |
| ms_witness_pin | 3B | 0xaea49c36e618ff805098f2a55b16bae7d6f8ff16088fe1cf31410585c250001a | Layer 3 O(1) multisig leader pin: OP_INPUTBYTECODE OP_SHA256 OP_EQUALVERIFY |

All `62B` outer shells share fixed prefix `0x748c6376a820` (`6B`) and suffix `0x880089008a67c06576c76bcb01188e60975a9c666c6c8768` (`24B`) around the 32-byte `leader_router_hash`. Normalized push-stripped pattern fingerprints (for indexer/RPC classification only, never consensus/DSP checks): `prevout_*` `0x7afae434...5ad6`, `router_a` `0x59a292a3...7a69`, `router_b` `0xa70c16ab...f5a8`, `router_c` `0x52b69c83...8283`, and `router_ms` `0x516e589c...0cfb`.

## Verification Status & Benchmarks

### Evidence Status Matrix

| Scope | Evidence in Repository | Notes |
| --- | --- | --- |
| Canonical modules & structure | Verified (`npm run check`, `test/bytecode.test.mjs`) | Exact shell bytes, normalized router patterns, and 11 module SHA-256 digests |
| Official NIST ACVP FIPS 205 sample vectors | Verified in Libauth `BCH_2026_05` VM (`test/nist-fips205.test.mjs`) | Independent interoperability testing against `usnistgov/ACVP-Server` `SLH-DSA-SHA2-128s` pure (`ctx = ""`) `sigGen`/`sigVer` vectors (zero `@noble/post-quantum` import) |
| Static cross-language vectors | Verified in Libauth `BCH_2026_05` VM (`test/vectors.test.mjs`) | Frozen JS-generated `PQV-SH v5.0` / `SHA256-S16`, MMR multisig, and Profiles A/B/C compilation & `msg_69B` fixtures |
| Single-owner real SLH-DSA spends | Verified on BCH mainnet & Libauth `BCH_2026_05` VM (`test/vault-slhdsa.test.mjs`) | All 6 single-owner 2-in aggregated BCH + CashTokens spend paths verified live on mainnet (see below); Mode 1 `N = 840`, Mode 2 `N = 100`, bit-flip/length/NULLFAIL negatives in VM |
| MMR multisig & `ms_witness_pin` | Verified on BCH mainnet & Libauth `BCH_2026_05` VM (`test/mmr-multisig.test.mjs`, `test/vault-slhdsa.test.mjs`) | Real FIPS 205 `2-of-3` Profile C + `3B` `ms_witness_pin` 2-in aggregated BCH + CashTokens spend verified live on mainnet; `1`-of-`1` through `30`-of-`1000`, weighted, and `0xA` leader guard in VM |
| Experimental `rev7.1` SHRINCS plug-ins (`0xf1`/`0xf2`) | Verified on BCH mainnet & Libauth `BCH_2026_05` VM (`test/vault-shrincs.test.mjs`) | All 9 chained aggregated BCH + CashTokens spend paths (Profiles A/B Hybrid/B Plain/C + `2-of-3` MMR multisig w/ `0xf1` co-signers & `ms_witness_pin`) verified live on mainnet ([spec/shrincs-plugins.md](spec/shrincs-plugins.md) §4.3) |
| Mode 2 high-N sweeps (`N > 100`) | Measured wrapper + calibrated projection (`bench/fan-in.mjs`) | Modeled from 6 real `@noble/post-quantum` signatures (`SLH_BASE_OP ~ 5.995M`, `4,316` avg hash iters) |
| Historical production & formal verification | Applies to `rev3.0`, not yet re-run on `v7.0` | **[PQVault](https://pqvault.cash)**[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7) formally verified `rev3.0` in Lean 4, Z3 SMT, and a BCHN C++20 oracle |
| Independent non-JS impl., negative BCHN C++ differential & rev7 audit | Outstanding | All 7 positive profile paths validated live on mainnet; systematic negative C++ differential tests, independent impl., and external `v7.0` audit not yet completed |

### Mainnet Verification Transactions (v7.0)

All four `v7.0` profiles (6 single-owner paths + `2-of-3` MMR multisig with real FIPS 205 Profile C co-signers and `3B` `ms_witness_pin`) were executed live on Bitcoin Cash mainnet as aggregated (`0xfaffffff` leader + `0xffffffff` follower) mixed BCH + CashTokens `P2SH32` spends, covering both token-bearing leaders and a token-bearing follower:

| Profile & Path | Layer 3 Binding Mode | Token Input | Mainnet TX |
| --- | --- | --- | --- |
| Profile A (Classical) | Native Schnorr `0x61` (`router_a`) | Leader (#0) | [`3971ab1a...beab2`](https://bchexplorer.cash/tx/3971ab1aa8144c673b054959f1cc681e97dc237051fd2cfecf8316d4fcabeab2) |
| Profile A (Escape) | Mode 2 `sighash_builder` (0-CS) | Leader (#0) | [`9d8fed13...81eb6`](https://bchexplorer.cash/tx/9d8fed13cba7e228ba361d14b5dff1c78def936a278d104f2a42da50b9081eb6) |
| Profile B (Hybrid) | Mode 1 `cs_cds_sighash` | Follower (#1) | [`31285398...55d3f`](https://bchexplorer.cash/tx/31285398c36d000a10631f3263bd0152a07ce9c3848dcac2f70a6a3577255d3f) |
| Profile B (Escape) | Mode 2 `sighash_builder` (0-CS) | Leader (#0) | [`79743062...4cdc7`](https://bchexplorer.cash/tx/7974306228c486791d42f0d162a092ac43c0434661e2c94f5e1082205314cdc7) |
| Profile C (Pure-PQ) | Mode 1 ephemeral `cs_cds_sighash` | Leader (#0) | [`c080a2b7...f4638`](https://bchexplorer.cash/tx/c080a2b71af630e22a911a7e183fa670fd29c6482f32fd38f0a172a7959f4638) |
| Profile C (Pure-PQ) | Mode 2 `sighash_builder` (0-CS) | Leader (#0) | [`ad13d2bd...bf3d7`](https://bchexplorer.cash/tx/ad13d2bd1c767b899248610736200c9b11004319cb5856fa800f23696c7bf3d7) |
| MMR Multisig (`2-of-3`) | `router_ms` + Profile C Mode 1 + `3B` `ms_witness_pin` | Leader (#0) | [`9570ec07...5bc1`](https://bchexplorer.cash/tx/9570ec07e0bb65ebc5cf4fc67357e9cf8875a4f302662fbf187df35cc8eb5bc1) |

### Table 1 — Mode 1 (`cs_cds_sighash`, `F = 850`) & Profile A Classical Fan-In

Reproduced by `npm run bench:fan-in` (BCH-only `P2SH32` inputs, 1 `P2SH32` output, `leader_idx = 0`). Profile A Classical and follower metrics are directly measured; Profile B and C headrooms combine measured wrapper costs with a reference calibration (`SLH_BASE_OP = 5,995,000`, normalized to `4,316` hash iterations across 6 real signatures; individual runs vary slightly with signature randomness):

| Inputs (N) | A Classical TX Size (Meas. opCost = 36,711) | B Hybrid TX Size (Proj. Headroom: +1.73M op / +562 hash) | C Pure-PQ TX Size (Proj. Headroom: +1.65M op / +483 hash) | Meas. Follower opCost / Hash |
| --- | --- | --- | --- | --- |
| 1 | 368B | 9,874B | 9,706B | 0 / 0 |
| 10 | 1,313B | 10,819B | 10,651B | 5,376 / 3 |
| 50 | 5,513B | 15,019B | 14,851B | 5,376 / 3 |
| 100 | 10,763B | 20,269B | 20,101B | 5,376 / 3 |
| 500 | 52,765B | 62,271B | 62,103B | 5,376 / 3 |
| 840 | 88,465B | 97,971B | 97,803B | 5,376 / 3 |

*(Under normal-tail approximations with `sd ~ 159` hash iterations, `F = 850` gives ~0.02% retry rate on Profile B Hybrid and ~0.12% on Profile C; raising Profile C to `F = 1,000` restores `+558` hash headroom / ~0.02% retry rate. See [spec/signing-policy.md](spec/signing-policy.md).)*

### Table 2 — Mode 2 Zero-`OP_CHECKSIG` `sighash_builder` Fan-In (`L = 10,000B` Exact)

Measured wrapper costs and projected mean SLH-DSA totals for Profile B Escape (`F = 1,046`, `opCostLimit = 8,032,800`, `hashLimit = 5,020`, BCH-only `P2SH32` inputs, 1 output; Profile A Escape `F = 1,042` and Profile C `F = 1,087` match within `< 2k` `opCost`):

| Inputs (N) | Est. TX Size | Meas. Wrapper opCost | Meas. Wrapper Hash | Proj. Mean Total opCost | Proj. opCost Headroom | Proj. Mean Total Hash | Proj. Hash Headroom |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10,097B | 47,916 | 36 | 6,042,916 | +1,989,884 | 4,352 | +668 |
| 10 | 11,042B | 112,944 | 57 | 6,107,944 | +1,924,856 | 4,373 | +647 |
| 50 | 15,242B | 441,969 | 151 | 6,436,969 | +1,595,831 | 4,467 | +553 |
| 100 | 20,492B | 844,992 | 269 | 6,839,992 | +1,192,808 | 4,585 | +435 |
| 150 | 25,742B | 1,248,222 | 386 | 7,243,222 | +789,578 | 4,702 | +318 |
| 200 | 30,992B | 1,654,137 | 504 | 7,649,137 | +383,663 | 4,820 | +200 |
| 225 | 33,617B | 1,857,232 | 562 | 7,852,232 | +180,568 | 4,878 | +142 |
| 245 | 35,717B | 2,020,063 | 610 | 8,015,063 | +17,737 | 4,926 | +94 |
| 247 | 35,927B | 2,035,608 | 614 | 8,030,608 | +2,192 | 4,930 | +90 |

*(Token-bearing inputs emit `114B` records and add `tok_in_prefix` / `comm` hashing overhead, reducing Mode 2's ceiling proportionally; Mode 1 remains constant in leader Script cost regardless of tokens or output count. Measured MMR multisig boundary metrics for `2-of-3` through `30-of-1000` appear in [spec/mmr-multisig.md](spec/mmr-multisig.md).)*

## Security, Upgrade Path & Limitations

Full threat modeling, the Mode 1 algebraic reduction (`Lemma 1` / `Theorem 1`), QROM hardness analysis, malleability taxonomy, and proposed DSP v2 semantics are specified in [spec/security-model.md](spec/security-model.md). Key operational constraints:

- **Wallet obligations are mandatory for end-to-end security:** Never expose Profile A `secp_pk` prior to final sweep, emit at most one `0xA` leader per `scriptPubKey` per TX (strictly with full-TX sighashes), enforce `validateMode2CashTokensPolicy` (`src/sighash-pqv.mjs`) before Mode 2 signing, and enforce all mandatory MMR setup and operational invariants in [spec/mmr-multisig.md](spec/mmr-multisig.md) Section 5.
- **Single-address aggregation & standalone scope:** Followers must share the leader's exact `lockingBytecode`, and Layer 1 relies on `OP_DEPTH` (standalone vault scope, not inline covenant embedding).
- **Quantum TXID malleability boundary:** Mode 1 (`cs_cds_sighash`) locks transaction effects even if `d` or `d_eph` is known, but a quantum attacker recovering `d` in the mempool can re-sign `secp_tx_sig` for the identical `mid` (mutating TXID); unconfirmed child-TX chains under live Q-Day conditions should use Mode 2 (`sighash_builder`) on pure-PQ authorization branches (Profile C or Profile A/B Escape) with compatible witnesses across all transaction inputs.
- **Clean upgrade path:** Dormant v7.0 UTXOs can switch `spend_script` directly to native `OP_SIGHASH` (`CHIP-2026-06_OSH`[\[18\]](https://gitlab.com/0353F40E/sighash)) at spend time with zero UTXO migration. If `CHIP-2026-06_PQGS`[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) activates, newly created hybrid vaults keep the exact same Layer 1/2/3 templates and `66B` `0x08`-tagged compressed compound keys—replacing `hybrid_cds` (`604B`) + filler with native `OP_CHECKDATASIG` (`0xba`) at a new vault address (signing `SHA256(msg_69B)` per CHIP §3; standalone atomic `0x08` keys retain Script `slhdsa_cds` under CHIP §4's launch policy).

## Revisions

| Revision | Principal Achievement | Key Changes & Historical Artifacts |
| --- | --- | --- |
| rev7.1.1 | Mainnet verification & chained test-matrix tool for `rev7.1` SHRINCS (zero bytecode changes) | Added public-seed chained mainnet matrix generator (`scripts/matrix-demo-tx.mjs`) supporting `--suite shrincs`, `slhdsa`, and `all` with local `--dry-run` CashVM verification; executed all 9 `rev7.1` aggregated BCH + CashTokens spend paths live on mainnet ([A Escape](https://bchexplorer.cash/tx/9c368372466d8e60ae706e39dbe35dfad07329d025cdc119d4918feb1468b6dc) · [B Hyb UXMSS](https://bchexplorer.cash/tx/1bf5d3f7382ab0c46a016a89fabe07aaeccb5cd2a0927f9de749b22251c03211) · [B Hyb BXMSS](https://bchexplorer.cash/tx/d9e2a8b78096a7979fdddfa7330334e229b458a3ea186d80b0e3ba5f2999621f) · [B Hyb Escape](https://bchexplorer.cash/tx/af062fbecce12ac51a7f051913776407d846520153dc207bcd2d0d33b27d73d0) · [B Plain UXMSS](https://bchexplorer.cash/tx/7eeea78828373fe8b86c127f6deb6e1a9b52a19a90618581b64adfb0a2304d9c) · [B Plain Escape](https://bchexplorer.cash/tx/41fe752d253068c8a4ae437bfa0694e0f02cb1cc6b31907303fb0507d092a97f) · [C Mode 1](https://bchexplorer.cash/tx/a775d45e647cbd64e37157a6b816cc8241a97c63196d0654bd87f4123eb0974f) · [C Mode 2](https://bchexplorer.cash/tx/4d2d7a30e4addfb0b46c41d6e33b7062fff6718a614ae71460d3acd18a25921f) · [MMR 2-of-3](https://bchexplorer.cash/tx/a47c426f0b9e04dcb221b75d04d92b8180d315c3ad79d997b4991470e6c4fae6)); `v7.0` and `v7.1` templates, manifests, and vectors unchanged |
| rev7.1 | Experimental SHRINCS plug-in appendix (purely additive; `v7.0` core frozen) | Added standalone `0xf1` `stateful_cds` (`399B`, FXMSS+WOTS+C, `F=0` across `D=1..255`, `428B` `hybrid_stateful_cds` via frozen `29B` `hybrid_cds_prefix`) and `0xf2` `stateless_cds` (`573B`, Pure FIPS 205 `SLH-DSA-SHA2-128s-2^40`, `5,776B` sig) composed over unchanged `v7.0` shells/routers/Layer 3 across Profiles A, B Hybrid, B Plain, C, and MMR multisig ([spec/shrincs-plugins.md](spec/shrincs-plugins.md), `templates/pq-vault-v7.1-shrincs.template.json`, `templates/v7.1-shrincs-manifest.json`, `src/shrincs.mjs`, `test/vault-shrincs.test.mjs`, `bench/shrincs.mjs`). Zero changes to `v7.0` templates, manifest, or vectors |
| rev7.0.2 | CHIP reference alignment (docs only; zero code/bytecode changes) | Updated external CHIP identifiers and links across `readme.md` and `spec/` to `CHIP-2026-06_PQGS`, `CHIP-2026-06_OSH` (`OP_SIGHASH`), and `CHIP-2026-12` (`pqkm`); tightened Abstract upgrade-path wording. Identical `src/`, `templates/`, and `vectors/` to `rev7.0.1` (`templates/` & `vectors/` frozen at `rev7.0`) |
| rev7.0.1 | Reference & signer-policy hardening (zero bytecode changes) | Incorporates review findings from `mainnet_pat`: fixed positive sign-bit overflow check in `src/encoding.mjs` `num2bin()`; unified Mode 1 on fresh discarded `P_eph` (`q = 1`) across all profiles including Profile B Hybrid; mandated `ht = 0x61` (`SIGHASH_UTXOS`) for aggregating spends; added `0x08` branch-burn / manifest-pinning & `CHIP-2026-06_PQGS` lookalike-wire warnings and sharpened QROM conditioning bound in `spec/`. Identical `templates/` and `vectors/` to `rev7.0` |
| rev7.0 | CHIP-2026-06_PQGS `0x08`-tagged PQ plug-ins | Moved `0x08` scheme-tag check from `hybrid_cds_prefix` (`36B+1B -> 29B`, pure `3 -> 3`) into `slhdsa_cds_core` (`317B -> 322B`, `slhdsa_cds` `575B`, `33B` `0x08 \|\| PK.seed \|\| PK.root` keys across all profiles); `hybrid_cds` shrunk `607B -> 604B` (`-3B`); shell/router templates and Layer 3 modules unchanged from `rev6.0` (new `bh` commitments yield new addresses; `rev6.0` UTXOs remain spendable via `rev6.0` templates); all 7 aggregated BCH + CashTokens spend paths verified live on mainnet ([A Classical](https://bchexplorer.cash/tx/3971ab1aa8144c673b054959f1cc681e97dc237051fd2cfecf8316d4fcabeab2) · [A Escape](https://bchexplorer.cash/tx/9d8fed13cba7e228ba361d14b5dff1c78def936a278d104f2a42da50b9081eb6) · [B Hybrid](https://bchexplorer.cash/tx/31285398c36d000a10631f3263bd0152a07ce9c3848dcac2f70a6a3577255d3f) · [B Escape](https://bchexplorer.cash/tx/7974306228c486791d42f0d162a092ac43c0434661e2c94f5e1082205314cdc7) · [C Mode 1](https://bchexplorer.cash/tx/c080a2b71af630e22a911a7e183fa670fd29c6482f32fd38f0a172a7959f4638) · [C Mode 2](https://bchexplorer.cash/tx/ad13d2bd1c767b899248610736200c9b11004319cb5856fa800f23696c7bf3d7) · [MMR 2-of-3](https://bchexplorer.cash/tx/9570ec07e0bb65ebc5cf4fc67357e9cf8875a4f302662fbf187df35cc8eb5bc1)) |
| rev6.0 | Protocol freeze & reproducible verification | Hardened `router_ms` (`144B`/`145B` w/ `0xA` leader guard) + `3B` O(1) `ms_witness_pin`; single-owner bytecode 100% compatible with `rev5.0`; modular `spec/`, `src/`, bytecode manifest, executable Mode 2 policy, NIST ACVP FIPS 205 & static cross-language `vectors/` |
| rev5.0 | Generalized `nSequence` aggregation & optimization | `62B` shell w/ `nSequence` nibble-6 (`0xA`) followers (`64B` / `105B` wire, `5,376` `opCost`); unified `A/B/C` routers (`105B`/`69B`/`62B`) & `69B` outpoint-pinned CDS; optimized `570B` `slhdsa_cds`, `12B` `cs_cds_sighash`, `270B` `'PQV-SH\x05\x00'` `sighash_builder` |
| rev4.1 | Separating authorization and transaction binding | Initial 3-layer architecture (`57B` `0x4f`-sentinel shell, `316B` `'HYB-AGG\x01'` `tx_builder`, `169B` MMR multisig); all 6 single-owner aggregated BCH + CashTokens spend paths verified live on mainnet (`rev4.1` tag) |
| rev3.0 | Deployment-oriented hybrid custody & escape | `317B` inline `OP_CHECKSIG` wrapper (`56B` `hybrid_prefix`, `118B` `'HYB-MIG\x02'` escape, `613B` `slhdsa_cds_body`), deployed & formally verified by `mainnet_pat`'s [PQVault](https://pqvault.cash) ([GitLab](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0) · [GitHub](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0) · [Hybrid TX](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732) · [Escape TX](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)) |
| rev2.0 | Modularizing the cryptographic verifier | Factored `hybrid_prefix` + standalone reusable `slhdsa_cds_body` ([`v2` TX](https://bchexplorer.cash/tx/db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9)) |
| rev1.x | Executable post-quantum verification in Script | Initial `P2SH32` hybrid `Schnorr + SLH-DSA-SHA2-128s` mainnet verifier, building on `mainnet_pat`'s first mainnet BCH SPHINCS+ verifier ([`v1` TX](https://bchexplorer.cash/tx/d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341)) |

## License

[MIT No Attribution](https://opensource.org/license/mit-0/).

## Acknowledgments

This work builds directly on `mainnet_pat`'s pioneering first mainnet SPHINCS+ verifier for Bitcoin Cash, production [PQVault](https://pqvault.cash) formal verification effort, and `rev7.0` peer review, on `CHIP-2026-06_PQGS: Post-Quantum and Hybrid Signatures`'s compound wire format, and on `bitjson`'s CashVM introspection aggregation and signed-script insights in [Quantumroot](https://blog.bitjson.com/quantumroot/). Thanks to the Bitcoin Cash VM upgrade authors for targeted VM limits, BigInt arithmetic, bounded loops, functions, bitwise operations, and P2S standardness.

## References

1. Google Quantum AI: [Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf) (2026)
2. mainnet_pat, bitcoincashautist: [CHIP-2026-06_PQGS: Post-Quantum and Hybrid Signatures](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) (2026)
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
14. bitcoincashautist: [CHIP-2026-12: Post-Quantum Key Migration (PQKM) for Bitcoin Cash (BCH)](https://gitlab.com/0353F40E/pqkm) (2026)
15. Zander, T., imaginary_username: [Double Spend Proofs (`dsproof-beta`)](https://upgradespecs.bitcoincashnode.org/dsproof/) (2020)
16. mainnet_pat: [PQVault — Production Hybrid PQ Wallet and Formal Verification Guide](https://pqvault.cash/docs/formal-verification) ([Release Announcement](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) (2026)
17. Dreyzehner, J.: [Quantumroot: Quantum-Secure Vaults for Bitcoin Cash](https://blog.bitjson.com/quantumroot/) (2025)
18. bitcoincashautist: [CHIP-2026-06_OSH: Signature Hash Introspection (`OP_SIGHASH`)](https://gitlab.com/0353F40E/sighash) (2026)
19. bitcoincashautist: [CHIP-2025-03: Faster Blocks for Bitcoin Cash](https://gitlab.com/0353F40E/fablous/-/blob/master/readme.md?ref_type=heads) (2026)
20. Bitcoin Cash Specification: [Replay Protected Sighash (`SIGHASH_FORKID`)](https://upgradespecs.bitcoincashnode.org/replay-protected-sighash/) (2017)
