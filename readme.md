**Universal Hybrid Post-Quantum Wrapper and SLH-DSA-SHA2-128s Verifier in Bitcoin Cash Script**

    Author: bitcoincashautist, mainnet_pat
    Last Edit Date: 2026-12-11 (revision 3.1)

**Abstract.** Post-quantum (PQ) signatures on Bitcoin-derived networks are widely assumed to require a consensus hard fork. While native proposals such as `CHIP-2026-06: Post-Quantum and Hybrid Signatures` offer the cleanest long-term path, Bitcoin Cash's May 2025 and May 2026 virtual machine upgrades make a complete hybrid PQ vault executable in pure Script today, with no consensus change.

We specify a scheme-agnostic `317`-byte `P2SH` wrapper—defaulting to `P2SH32` for full 128-bit classical and post-quantum commitment security, with a drop-in `P2SH20` option for sole-owner compatibility with older software limited to legacy `P2PKH`/`P2SH` addresses—combining two paths: a primary `secp256k1 + PQ` hybrid branch with byte-for-byte CHIP-2026-06 v0.2 wire parity, full BCH sighash support, and 128-bit QROM binding soundness; and a hidden, pure-PQ full-transaction escape using zero `OP_CHECKSIG` calls that survives both future standalone `secp256k1` deprecation and primary-PQ cryptanalysis. Using parameterized self-pinning for Double-Spend Proof readiness, lazy-loaded verifier modules, and non-malleable VM-budget padding, we instantiate the wrapper with FIPS 205 Pure SLH-DSA-SHA2-128s within `BCH_2026_05` standard relay limits and verify both spend paths live on Bitcoin Cash mainnet.

**Keywords:** Blockchain, Post-Quantum Cryptography, SLH-DSA, SPHINCS+, Hybrid Signatures, Schnorr, DSProofs, MAST, Bitcoin Cash Script.

[*(link to discussion)*](https://bitcoincashresearch.org/t/universal-hybrid-post-quantum-wrapper-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745)

## Introduction

Bitcoin Cash secures funds with elliptic-curve signatures over secp256k1, whose discrete-logarithm assumption falls to Shor's algorithm on a sufficiently large fault-tolerant quantum computer[\[1\]](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf). Consensus proposals such as `CHIP-2026-06: Post-Quantum and Hybrid Signatures`[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) address this by overloading `OP_CHECKSIG` with a scheme registry and vendored C verifiers. Until such an upgrade activates—or for vaults and covenants requiring immediate quantum resistance without consensus wait time—users need a mainnet-deployable construction that also survives future deprecation of standalone `secp256k1` signatures.

Pure-Script PQ verification was long considered infeasible under Bitcoin Script limits: lattice schemes (ML-DSA, FN-DSA) hash with SHAKE-256, while stateless hash-based schemes (FIPS 205 SLH-DSA / SPHINCS+[\[3\]](https://csrc.nist.gov/pubs/fips/205/final)) require roughly 2,100 SHA-256 invocations per spend. Bitcoin Cash's May 2025 and May 2026 VM upgrades (summarized in [Dependencies](#dependencies)) lifted those barriers, making a compact, standard-relay hybrid PQ wrapper—instantiated with FIPS 205 Pure SLH-DSA-SHA2-128s and backed by a formal QROM soundness proof—practical on mainnet today.

To support both maximum-security custody and legacy-ecosystem interoperability out of the box, the wrapper parameterizes its 12-byte self-pinning preamble across two locking types with identical byte size and VM cost: `P2SH32` (default, providing 128-bit classical collision and post-quantum preimage resistance, required for multi-party vaults where another party influences `redeemScript`) and `P2SH20` (optional for sole-owner vaults receiving from older wallets or exchanges restricted to legacy `P2PKH`/`P2SH` addresses, where 160-bit `HASH160` preimage resistance remains practical against quantum adversaries because Grover's algorithm parallelizes poorly).

## Comparison With Native Opcode Overloading (CHIP-2026-06)

This wrapper and `CHIP-2026-06: Post-Quantum and Hybrid Signatures` v0.2[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) are complementary: the hybrid branch verifies the exact same `secp256k1 + PQ` compound wire format (`compound_pk = secp_pk (33B) || pq_tag (1B) || pq_pk` and `compound_sig = 0x40 || secp_sig (64B) || pq_sig || ht (1B)`) and supports arbitrary future PQ plug-ins alongside FIPS 205 Pure SLH-DSA-SHA2-128s (`0x08`).

| Property | This Wrapper (BCH_2026_05) | CHIP-2026-06 v0.2 (Native Overload) |
| --- | --- | --- |
| Consensus change required | None (deployable today) | Hard fork (Upgrade 13, tentative 2028) |
| Output / commitment options | P2SH32 (default, 128-bit PQ) or P2SH20 (sole-owner legacy compat, ~80-bit PQ) | P2PKH20, P2PKH32, P2SH20, or P2SH32 |
| Wire format parity | Exact on hybrid branch (tag, compound_pk, compound_sig) | Exact |
| Single-input unlock size (SLH-DSA) | 9,765B hybrid / 9,785B escape (317B redeemScript) | ~7,992B (P2PKH) |
| Supported sighash flags | All current & future double-SHA256 flags (hybrid); full-TX HYB-MIG\x02 (escape) | All BCH flags |
| Survives secp256k1 deprecation | Yes (hidden pure-PQ escape branch, 0 OP_CHECKSIG) | Yes (native compound keys exempt) |
| Crypto-agility / backup PQ family | Built-in (independent hidden escape PQ scheme + key) | Protocol-level scheme registry |
| Double-Spend Proof (DSP) | Ready via 12B self-pinning + O(1) escape outpoint (needs node policy) | Native P2PKH20 via existing opaque-blob wire |
| Validation cost model (SLH-DSA) | ~4,355 avg SHA-256 iters, ~7.0M opCost (standard CashVM) | Native C verifier (sigcheck cost = 33) |
| Tail VM-limit retry risk | <0.05% (reroll via opt_rand) | None (worst-case sigcheck calibrated) |
| Custom contract composability | Plug-in (3 -> 1) modules + 56B hybrid_prefix; position-agnostic; strict NULLFAIL | Native OP_CHECKSIG / OP_CHECKDATASIG |

At a ~1.77 KB per-spend overhead, wallets can deploy long-horizon PQ vaults immediately and migrate the exact same hybrid keypairs directly to native `OP_CHECKSIG` once CHIP-2026-06 activates—while keeping a deprecation-proof escape path if standalone `secp256k1` is deprecated beforehand.

## Dependencies

Required by the wrapper and SLH-DSA plug-in on `BCH_2026_05`:

| Capability | Since | Role |
| --- | --- | --- |
| OP_CHECKDATASIGVERIFY[\[11\]](https://documentation.cash/protocol/forks/op_checkdatasig.html) | 2018 | Binds Schnorr signature to SHA256(mid) = M (hybrid_prefix only) |
| BCH Schnorr signatures[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) | 2019 | Unique nonce point R' via Jacobi symbol on R'.y (hybrid_prefix only) |
| CHIP-2021-02: Native Introspection Opcodes[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) | 2022 | P2SH32 self-pinning [0] and escape_builder only (absent from hybrid_prefix and PQ plug-ins) |
| CHIP-2022-02: CashTokens (P2SH32)[\[13\]](https://cashtokens.org/docs/spec/chip) | 2023 | 128-bit PQ script-hash lock (P2SH20 optional for sole-owner legacy software compat) |
| CHIP-2021-05: Targeted Virtual Machine Limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) | 2025 | 10,000-byte element limit; length-scaled hash/opCost budgets |
| CHIP-2024-07: High-Precision Arithmetic[\[5\]](https://github.com/bitjson/bch-bigint/) | 2025 | 168-bit md and 144-bit WOTS+ nibble packing |
| CHIP-2021-05: Bounded Looping Operations[\[6\]](https://github.com/bitjson/bch-loops) | 2026 | Escape rolling hashes, WOTS+ table synthesis, FORS (14), XMSS (7), Merkle walks |
| CHIP-2025-05: Function Definition and Invocation Operations[\[7\]](https://github.com/bitjson/bch-functions) | 2026 | MAST lazy loading ('HYB-CDS', 'ESC-BLD', 'ESC-CDS') and SLH-DSA dispatch ('SLH'\|\|0x00..0x11) |
| CHIP-2025-05: Re-Enable Bitwise Operations[\[8\]](https://github.com/bitjson/bch-bitwise) | 2026 | OP_RSHIFTBIN and OP_LSHIFTNUM / OP_RSHIFTNUM (with 2018's OP_AND bitmasking) |
| CHIP-2024-12: Pay to Script[\[9\]](https://github.com/bitjson/bch-p2s) | 2026 | Lifts 1,650-byte unlocking standardness cap to 10,000 bytes |

Notice the strict separation of concerns: PQ plug-ins (`slhdsa_cds_body`) use **zero** `secp256k1`, `OP_CHECKSIG`, or introspection opcodes; `hybrid_prefix` adds only `OP_CHECKSIGVERIFY` + `OP_CHECKDATASIGVERIFY` (zero introspection); `escape_builder` uses only introspection + `OP_SHA256` (zero `OP_CHECKSIG`); and `prevout_0` uses zero altstack slots.

## Reference Templates, Mainnet Vectors, and Canonical Module Digests

Each Libauth / Bitauth IDE template in `templates/` is paired 1-to-1 with a `.check.mjs` script that verifies bytecode lengths, structural invariants, canonical SHA-256 digests, and (for spend vectors) `BCH_2026_05` standard-relay execution via `@bitauth/libauth`:

- **Universal blank wrapper (scheme-agnostic, 305B `prevout_0`):**
    - [templates/hybrid-schnorr-pq-wrapper.template.json](templates/hybrid-schnorr-pq-wrapper.template.json) ([Open in Bitauth IDE](https://ide.bitauth.com/import-gist/2c649cffb7721222adf3c0bfbeccd0d6))
    - Checker: [templates/hybrid-schnorr-pq-wrapper.template.check.mjs](templates/hybrid-schnorr-pq-wrapper.template.check.mjs)
- **SLH-DSA-SHA2-128s blank template (317B `prevout_0`):**
    - [templates/hybrid-schnorr-slhdsa-128s.template.json](templates/hybrid-schnorr-slhdsa-128s.template.json) ([Open in Bitauth IDE](https://ide.bitauth.com/import-gist/fbdbd37b729abb48bb047c8cc5ce474a))
    - Checker: [templates/hybrid-schnorr-slhdsa-128s.template.check.mjs](templates/hybrid-schnorr-slhdsa-128s.template.check.mjs)
- **SLH-DSA-SHA2-128s mainnet spend vectors (same 317B `P2SH32` lock `0xc1a354f0...2d83`; measured metrics in [VM Budget Profile](#vm-budget-profile-bch_2026_05-standard-relay)):**
    - [templates/hybrid-schnorr-slhdsa-128s.mainnet.json](templates/hybrid-schnorr-slhdsa-128s.mainnet.json) ([Open in Bitauth IDE](https://ide.bitauth.com/import-gist/a9f76e44c1d1679a6cce59ef12414831))
    - Checker: [templates/hybrid-schnorr-slhdsa-128s.mainnet.check.mjs](templates/hybrid-schnorr-slhdsa-128s.mainnet.check.mjs)
    - **Hybrid spend:** [TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732) · **Escape spend:** [TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)
- **Standalone high-fan-in aggregating receiver vault (231B `prevout_0`, [Appendix C](#appendix-c--standalone-high-fan-in-aggregating-receiver-vault-hyb-aggx01)):**
    - [templates/hybrid-schnorr-slhdsa-128s-agg.template.json](templates/hybrid-schnorr-slhdsa-128s-agg.template.json)
    - Checker: [templates/hybrid-schnorr-slhdsa-128s-agg.template.check.mjs](templates/hybrid-schnorr-slhdsa-128s-agg.template.check.mjs)
    - VM test suite & fan-in benchmark: [templates/hybrid-schnorr-slhdsa-128s-agg.template.test.mjs](templates/hybrid-schnorr-slhdsa-128s-agg.template.test.mjs)

### Canonical Module Registry

Every auditable bytecode module has a universal constant `SHA256` across all UTXOs and contracts:

| Module | Size | Canonical SHA-256 | Role |
| --- | --- | --- | --- |
| hybrid_prefix | 56B | 0x17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a | Scheme-agnostic (4 -> 3) CS + CDS Schnorr prefix |
| escape_builder | 118B | 0x6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba | Pure (0 -> 1) 'HYB-MIG\x02' full-TX commitment builder |
| slhdsa_init | 294B | 0x76894a2a1b554bc360ed5c1a100cd988e52538217196af13b5775f6fbe6f0ee7 | Stack-neutral (0 -> 0) registrar for 'SLH'\|\|0x00..0x11 |
| slhdsa_cds_core | 319B | 0xd4236ef48ad5dd6694202fe5dbbc0b330607b11dbc5e8915a7aef8bb46071663 | Reusable (3 -> 1) strict-NULLFAIL SLH-DSA verifier core |
| slhdsa_cds_body | 613B | 0x8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37 | 1-shot (3 -> 1) plug-in: slhdsa_init \|\| slhdsa_cds_core |
| verifier_body | 670B | 0x2f90d80d4f4a6c42c112c73e73c9521b40cd0aacb52d8dbf10f813c998bf1b24 | Inline 1-shot (3 -> 1): <0x08> \|\| hybrid_prefix \|\| slhdsa_cds_body |

*(Internal SLH-DSA helper sizes embedded inside `slhdsa_init`: `wots_step_suffix` = 7B, `fn_merkle` = 66B, `fn_wots_pk` = 143B.)*

### Production Deployments and Formal Verification

- **[PQVault](https://pqvault.cash)** ([Overview](https://about.pqvault.cash) · [GitHub](https://github.com/mainnet-pat/pq-vault) · [Formal Verification](https://pqvault.cash/docs/formal-verification)[\[16\]](https://bitcoincashresearch.org/t/universal-hybrid-post-quantum-wrapper-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) by `mainnet_pat`: Non-custodial, zero-key-storage (RAM-only Web Worker) mainnet wallet deploying the `rev3.0` `317B` Universal Hybrid + Q-Day Escape wrapper (`P2SH20` and `P2SH32`, full BCH + CashTokens support with automated ambiguous-NFT splitting and genesis-outpoint guards). Backed by an end-to-end formal verification suite comprising Lean 4 (143 machine-checked theorems, 0 `sorry`, 0 custom axioms), Z3 SMT (38,347/38,347 BCHN `bch_2026_*` VMB/BigInt vectors and 56/56 contract proofs, including 20/20 for the Universal Hybrid + Q-Day Escape router), and a BCHN C++20 differential oracle (212/212 vectors across `P2SH20` and `P2SH32` matching `@bitauth/libauth`).

## Architecture: The Universal 317B `P2SH32` Wrapper

### `prevout_0` Structure

`prevout_0` stays compact (`317` bytes with two 6-byte filler checks; `305` bytes with fillers omitted) by committing only to 32-byte `SHA256` hashes of the PQ `CheckDataSig` bodies and `escape_builder`, plus 32-byte `HASH256` (`P2PKH32`) commitments to both branches' public keys:

```text
// [0] P2SH32 self-pinning preamble (12B): bind signed redeemScript to exact UTXO locking bytecode
<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT
OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY

// [1] Universal P2PKH32 + MAST hybrid / migration-escape router (305B with fillers; zero altstack usage)
//     Hybrid unlock: [sig, msg(mid),          pk(compound), cds_body,              (filler), <1>]
//     Escape unlock: [sig, msg(esc_msg_hash), pk(esc_pk),   cds_body, esc_builder, (filler), <0>]
OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF // Strict {0, 1} selector (closes non-MINIMALIF gap)
  <0> <F_main> OP_NUM2BIN OP_EQUALVERIFY                 // Optional main_filler_check (6B; F_main = 800)
  OP_DUP OP_SHA256 <main_cds_hash> OP_EQUALVERIFY
  <'HYB-CDS'> OP_DEFINE
  OP_DUP OP_HASH256 <compound_pk_hash> OP_EQUALVERIFY
  <pq_tag>                                               // 1B CHIP-2026-06 tag (0x08 = SLH-DSA-128s)
  hybrid_prefix                                          // 56B inline (signs full 317B redeemScript)
  <'HYB-CDS'> OP_INVOKE
OP_ELSE
  <0> <F_esc> OP_NUM2BIN OP_EQUALVERIFY                  // Optional esc_filler_check (6B; F_esc = 800)
  OP_DUP OP_SHA256 <esc_builder_hash> OP_EQUALVERIFY
  <'ESC-BLD'> OP_TUCK OP_DEFINE OP_INVOKE                // [[ computed_digest ]]
  <3> OP_PICK OP_EQUALVERIFY                             // Enforces computed_digest == esc_msg_hash
  OP_DUP OP_SHA256 <esc_cds_hash> OP_EQUALVERIFY
  <'ESC-CDS'> OP_DEFINE
  OP_DUP OP_HASH256 <esc_pk_hash> OP_EQUALVERIFY
  <'ESC-CDS'> OP_INVOKE
OP_ENDIF
```

| Section | Serialized Size | Variability | Purpose |
| --- | --- | --- | --- |
| [0] Self-pinning preamble | 12 bytes | Constant (P2SH32 or P2SH20) | Binds signed scriptCode to exact UTXO P2SH locking bytecode |
| Selector + OP_IF / OP_ELSE / OP_ENDIF | 6 bytes | Constant | Strict {0, 1} branch check closing BCH's non-MINIMALIF malleability gap |
| Hybrid branch (OP_IF) | 153 bytes (147B w/o filler) | Per-UTXO compound_pk_hash + scheme params | Filler check (6B), MAST 'HYB-CDS' (45B), P2PKH32 (36B), tag (1B), hybrid_prefix (56B), invoke (9B) |
| Escape branch (OP_ELSE) | 146 bytes (140B w/o filler) | Per-UTXO esc_pk_hash + scheme params | Filler check (6B), MAST 'ESC-BLD' + digest check (50B), MAST 'ESC-CDS' (45B), P2PKH32 (36B), invoke (9B) |
| Total prevout_0 | 317 bytes (305B blank) | Fixed length per tag width | Note: pq_tag pushes 1B for 0x01..0x10 (and 0x81), or 2B otherwise (+1B -> 318B) |

*(Integrators needing compatibility with older software—such as legacy wallets or exchanges that only recognize legacy addresses supporting `P2PKH` and `P2SH` (`P2SH20`)—can switch `prevout_0.lockingType` to `"p2sh20"` and swap `param_p2sh_self_pin` to `<0xa914> OP_ACTIVEBYTECODE OP_HASH160 <0x87> OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY`, keeping the exact same 12 bytes and 14 `hashDigestIterations`. Because Grover's algorithm parallelizes poorly—`M` parallel quantum processors yield only a `sqrt(M)` depth speedup—160-bit `HASH160` preimage resistance remains practical against quantum adversaries for **sole-owner** vaults where no untrusted party influences `redeemScript`; multi-party or third-party-parameterized scripts must use `P2SH32` to prevent `2^80` classical ASIC collision attacks.)*

Key design properties of `prevout_0`:

- **Strict `{0, 1}` branch selector in 3 bytes (`OP_DUP OP_SIZE OP_EQUALVERIFY`):** Because `OP_EQUALVERIFY` is byte-exact and the minimal `ScriptNum` encoding of any integer `k >= 2` has byte length strictly less than `k`, the only two byte strings equal to their own byte length are `""` (`0`, taking `OP_ELSE`) and `0x01` (`1`, taking `OP_IF`). Non-canonical truthy values like `0x02` or `0x0100` abort immediately, closing BCH's non-`MINIMALIF` gap without extra opcodes.
- **Full `redeemScript` signing on the hybrid branch:** Because `hybrid_prefix` runs inline inside `prevout_0` rather than inside `OP_INVOKE`, `OP_CHECKSIGVERIFY` signs the entire 317-byte `redeemScript` as `scriptCode`—binding both branches' commitments automatically while keeping `redeemScript` compact.
- **Two-layer key and scheme privacy:** In a normal hybrid spend, `esc_pk`, `escape_builder`, and `esc_cds_body` are never revealed on-chain (protected behind 256-bit hashes). The escape branch can hold an independent PQ keypair and, if desired, an independent PQ signature family (e.g., LMS or FN-DSA-512) without touching the hybrid branch.
- **Stack symmetry on `esc_msg_hash`:** In the escape branch, `input_0_escape` pushes `esc_msg_hash` (32B) in the same stack slot as `mid` and `prevout_0` asserts `<3> OP_PICK OP_EQUALVERIFY` against `computed_digest` (preserving identical `[sig, msg, pk, ...]` bottom-stack symmetry across both branches for debuggers and indexers; custom contracts that prefer omitting `esc_msg_hash` to save 33 unlocking bytes can replace `<3> OP_PICK OP_EQUALVERIFY` with two `OP_SWAP`s—one before defining `'ESC-CDS'` and one before P2PKH32/invoke—saving 1 `redeemScript` byte, or push `esc_cds_body` above `escape_builder` and define `'ESC-CDS'` first to use a single `OP_SWAP` and save 2 `redeemScript` bytes).

### Unlocking Stacks, Wire Format, and Byte Breakdown (SLH-DSA-128s, `F = 800`)

Bottom to top before the P2SH32 `redeemScript` push:
- **Hybrid (`input_0`):** `[compound_sig, mid, compound_pk, main_cds_body, (main_filler), <1>]`
- **Escape (`input_0_escape`):** `[esc_sig, esc_msg_hash, esc_pk, esc_cds_body, escape_builder, (esc_filler), <0>]`

| Stack Slot | Hybrid Push (Wire) | Escape Push (Wire) | Payload Layout & Role |
| --- | --- | --- | --- |
| Signature | 7,925B (OP_PUSHDATA2 + 7,922B) | 7,859B (OP_PUSHDATA2 + 7,856B) | Hybrid: 0x40 \|\| secp_sig (64B) \|\| pq_sig (7,856B) \|\| ht (1B) (or 0B). Escape: pure FIPS 205 esc_sig |
| Message / digest | 33B (0x20 + 32B) | 33B (0x20 + 32B) | Hybrid: mid = SHA256(sighash_preimage). Escape: 'HYB-MIG\x02' esc_msg_hash pinned via <3> OP_PICK OP_EQUALVERIFY |
| Public key | 67B (0x42 + 66B) | 33B (0x20 + 32B) | Hybrid: secp_pk (33B) \|\| pq_tag (0x08) \|\| pq_pk (32B). Escape: PK.seed (16B) \|\| PK.root (16B). Both P2PKH32-checked |
| PQ CDS body | 616B (OP_PUSHDATA2 + 613B) | 616B (OP_PUSHDATA2 + 613B) | slhdsa_init (294B) \|\| slhdsa_cds_core (319B) (or independent escape PQ plug-in), lazy-loaded after OP_SHA256 |
| escape_builder | 0B (omitted) | 120B (OP_PUSHDATA1 + 118B) | 'HYB-MIG\x02' full-TX commitment builder, lazy-loaded at 'ESC-BLD' after OP_SHA256 |
| Filler (optional) | 803B (OP_PUSHDATA2 + 800B) | 803B (OP_PUSHDATA2 + 800B) | 0x00 * 800 non-malleable VM-budget padding verified byte-for-byte |
| Branch selector | 1B (OP_1 = 0x51) | 1B (OP_0 = 0x00) | Strict {0, 1} selector taking OP_IF (hybrid) or OP_ELSE (escape) |
| redeemScript | 320B (OP_PUSHDATA2 + 317B) | 320B (OP_PUSHDATA2 + 317B) | P2SH32 prevout_0 router |
| Total unlockingBytecode L | 9,765B (235B spare) | 9,785B (215B spare) | Under 10,000B standard & consensus ceiling |

### Scheme-Agnostic `hybrid_prefix` (56B)

`hybrid_prefix` (`SHA256 = 0x17ebc58c...002a`) is a pure `(4 -> 3)` adapter `[compound_sig, mid, compound_pk, pq_tag] -> [pq_sig, M, pq_pk]` (or `['', mid, compound_pk]` when `compound_sig == ""`) that hardcodes no PQ key or signature lengths:

1. Stashes `pq_tag` on the altstack and checks `OP_ROT OP_SIZE OP_IF` without copying `compound_sig`.
2. Parses `compound_pk = secp_pk (33B) || dispatch (1B) || pq_pk`, asserting `dispatch == pq_tag` via `OP_FROMALTSTACK OP_EQUALVERIFY` and leaving `pq_pk` length validation to the PQ plug-in.
3. Parses `compound_sig = 0x40 || secp_sig (64B) || pq_sig (>= 1B) || ht (1B)`. Enforcing `<0x40> OP_EQUALVERIFY` guarantees 64-byte BCH Schnorr dispatch, and `OP_SIZE OP_1SUB OP_DUP OP_VERIFY OP_SPLIT` rejects both 0-byte remainder (`INVALID_SPLIT_RANGE`) and 1-byte remainder (`0 OP_VERIFY` aborts), preventing a malformed non-empty `compound_sig` with a 0-byte `pq_sig` from soft-failing to `<0>` under `NULLFAIL`.
4. Executes `OP_CHECKSIGVERIFY` on `(secp_sig || ht, secp_pk)`, asserts `len(mid) == 32`, executes `OP_CHECKDATASIGVERIFY` on `(secp_sig, mid, secp_pk)`, computes `M = SHA256(mid)`, and returns `[pq_sig, M, pq_pk]` with the altstack restored to its exact pre-call state.

### Full-Transaction Migration Escape Builder (`escape_builder`, 118B, `'HYB-MIG\x02'`)

`escape_builder` (`SHA256 = 0x6c7e005a...31ba`) is a pure `(0 -> 1)` function with zero altstack usage that computes a custom rolling-hash full-transaction commitment analogous to `SIGHASH_ALL | SIGHASH_UTXOS` (not BIP143 wire-compatible) without any `OP_CHECKSIG` calls. Integer encodings use BCH `OP_NUM2BIN` sign-magnitude little-endian: `LE4` (4 bytes) for transaction-local counts and indices (`inIdx`, `inCnt`, `outCnt`), `LE5` (5 bytes) for 32-bit wire fields (`ver`, `locktime`, `vout`, `seq`—5 bytes are required because 4-byte sign-magnitude only covers `[-(2^31 - 1), 2^31 - 1]`, excluding unsigned 32-bit values `>= 2^31` and two's-complement `int32` `-2^31`; `LE5` is identical to unsigned 5-byte LE on `[0, 2^32 - 1]` and equals sign-magnitude `LE4(|nVersion|) || 0x80` for negative `int32` `nVersion`, e.g., `-1` -> `0100000080`), and `LE8` (8 bytes) for satoshi values and fungible token amounts.

```text
1. Input rolling hash (in_hash, 32B):
   acc = "" (0B); for i = inCnt - 1 down to 0:
   acc = SHA256(
     acc || txhash[i] || LE5(vout[i]) || LE8(val[i]) || LE5(seq[i]) || LE8(tamt[i]) ||
     SHA256(bc[i]) || SHA256(cat[i]) || SHA256(comm[i])
   )

2. Output rolling hash (out_hash, 32B):
   acc = "" (0B); for j = outCnt - 1 down to 0:
   acc = SHA256(
     acc || LE8(val[j]) || LE8(tamt[j]) ||
     SHA256(bc[j]) || SHA256(cat[j]) || SHA256(comm[j])
   )

3. Final digest (hyb_mig_digest, 32B over a 131B preimage):
   SHA256(
     'HYB-MIG\x02' || LE5(ver) || LE5(locktime) || LE4(inIdx) || LE4(inCnt) || LE4(outCnt) ||
     curr_txhash || LE5(curr_vout) || in_hash || out_hash
   )
```

Explicitly placing `curr_txhash || LE5(curr_vout)` in the top-level 131-byte preimage enables O(1) post-quantum escape Double-Spend Proofs regardless of transaction input or output count, while `in_hash` already commits to `OP_UTXOBYTECODE` (the full `scriptPubKey`) and every CashTokens field of every input.

**Escape CashTokens introspection rule (applies to the escape path only):** Under `CHIP-2022-02: CashTokens`[\[13\]](https://cashtokens.org/docs/spec/chip), an output carrying fungible tokens (`FT > 0`) with no NFT and an output carrying `FT > 0` plus an immutable NFT with an empty 0-byte commitment yield identical `(OUTPUTTOKENAMOUNT, OUTPUTTOKENCATEGORY, OUTPUTTOKENCOMMITMENT)` tuples (and likewise for UTXO introspection). Because this affects the whole transaction, an escape signer must split any ambiguous `FT + empty-commitment immutable NFT` across separate outputs, and must refuse to participate in any escape transaction where the escape UTXO or *any* co-spent input carries an ambiguous combo, supplies a minting NFT of category `C`, intentionally burns a mutable or empty-commitment immutable NFT of category `C`, or performs token genesis for category `C` (an input with `outpoint.vout == 0` and `outpoint.txhash == C`) alongside an FT-only (or ambiguous) output of category `C`. The primary hybrid path has no such caveat (see [CoinJoin, CashFusion, and Multi-Input Contract Composability](#coinjoin-cashfusion-and-multi-input-contract-composability)).

### SLH-DSA-SHA2-128s Plug-In (`slhdsa_init` + `slhdsa_cds_core`)

The SLH-DSA plug-in implements FIPS 205 Pure SLH-DSA-SHA2-128s[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) (Algorithm 24, `ctx = ""`, `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `w = 16`, `m = 30`) with `slhdsa_pk = PK.seed (16B) || PK.root (16B)` and `slhdsa_sig = R (16B) || SIG_FORS (2,912B) || SIG_HT (4,928B)`. `slhdsa_cds_body` (613B) is factored into two independently auditable pieces:

- **`slhdsa_init` (`294B`, `(0 -> 0)` stack-neutral):** Registers the 18 internal `'SLH'`-namespaced helper functions (`0x534c4800..0x534c480f` WOTS+ chains `d = 0..15` via dynamic meta-programming, `0x534c4810` `fn_merkle` 66B, and `0x534c4811` `fn_wots_pk` 143B).
- **`slhdsa_cds_core` (`319B`, `(3 -> 1)` reusable):** Matches native `OP_CHECKDATASIG` stack arity `[slhdsa_sig, msg (<= 9,950B), slhdsa_pk] -> [valid]` with strict `NULLFAIL` (`"" -> <0>`, valid -> `<1>`, any non-empty invalid signature -> abort via `*VERIFY`). Runs `H_msg`, 14-tree height-12 FORS verification, 7-layer height-9 XMSS hypertree verification (with hoisted `0x000000` ADRS padding, step-14 `prefix` consumption, and backward `OP_RSHIFTBIN` WOTS+ checksumming), and exact altstack cleanup.

### Plug-In Contract and Function Registry

Any custom PQ `CheckDataSig` body plugged into `plugin_main_pq_cds_body` or `plugin_esc_pq_cds_body` must satisfy five invariants:

1. **Stack interface:** `(3 -> 1)` taking `[pq_sig, msg_32B, pq_pk]` and returning `[valid (bool)]`, leaving all deeper stack items untouched.
2. **Strict `NULLFAIL` (empty check first):** Check `len(pq_sig) == 0` *before* validating `pq_pk` length, returning `<0>` if and only if `len(pq_sig) == 0` and aborting on any non-empty invalid signature, key, or length mismatch. (On an empty `compound_sig`, `hybrid_prefix` forwards `['', mid, compound_pk]` with the unparsed `compound_pk` in the `pq_pk` slot; checking `pq_sig` emptiness first guarantees a clean `<0>` soft-fail.)
3. **Length validation:** Validate `pq_sig` and `pq_pk` lengths internally on the non-empty branch (supporting fixed-length or variable-length PQ schemes).
4. **Altstack hygiene:** Restore the altstack to its exact pre-call state on every non-aborting return path.
5. **Namespace isolation:** Never define or collide with the wrapper's reserved 7-byte function IDs (`'HYB-CDS'`, `'ESC-BLD'`, `'ESC-CDS'`).

| Function ID | Name | Registration | Stack Input (Bottom to Top) | Stack Output | Behavior |
| --- | --- | --- | --- | --- | --- |
| 0x4859422d434453 ('HYB-CDS') | Main PQ CDS body | prevout_0 (OP_IF) | [pq_sig, M, pq_pk] | [valid (bool)] | Lazy-loaded main PQ CheckDataSig plug-in |
| 0x4553432d424c44 ('ESC-BLD') | escape_builder | prevout_0 (OP_ELSE) | [] | [hyb_mig_digest] | Lazy-loaded 118B 'HYB-MIG\x02' TX commitment builder |
| 0x4553432d434453 ('ESC-CDS') | Escape PQ CDS body | prevout_0 (OP_ELSE) | [esc_sig, esc_msg_hash, esc_pk] | [valid (bool)] | Lazy-loaded escape PQ CheckDataSig plug-in |
| 0x534c4800 | wots_chain_0 | slhdsa_init | [prefix, x] | [x_15] | Steps 0..14 (15 hashes); step 0 uses 0x780100, step 14 consumes prefix |
| 0x534c4801..0x534c480d | wots_chain_d | slhdsa_init | [prefix, x] | [x_15] | Steps d..14 (15 - d hashes); steps d..13 use OP_OVER OP_k |
| 0x534c480e | wots_chain_14 | slhdsa_init | [prefix, x] | [x_15] | Step 14 (1 hash) using OP_SWAP OP_14 (0x7c5e) to consume prefix |
| 0x534c480f | wots_chain_15 | slhdsa_init | [prefix, x] | [x] | Body <0x77> (OP_NIP); 0 hashes, consumes prefix for digit d = 15 |
| 0x534c4810 | fn_merkle | slhdsa_init | [adrs_prefix, auth_path, leaf_idx, leaf_node, tree_height] | [root_node] | Walks tree_height Merkle levels (adrs_prefix ends in 0x000000) |
| 0x534c4811 | fn_wots_pk | slhdsa_init | [layer_tree_prefix, kp_be4, wots_sig, msg_16B] | [wots_pk_16B] | Computes WOTS+ checksum, invokes 'SLH'\|\|byte(d) on 35 chains, hashes WOTS_PK |

## CoinJoin, CashFusion, and Multi-Input Contract Composability

- **All current and future sighash flags (hybrid branch):** Because `hybrid_prefix` forwards the trailing `ht` byte directly to `OP_CHECKSIGVERIFY` without masking, the hybrid path natively supports every current BCH sighash combination (`ALL`, `NONE`, `SINGLE`, `ANYONECANPAY`, `UTXOS`) as well as any future double-SHA256 BCH sighash flag (e.g., a future `NOINPUT`/`ANYPREVOUT` flag) with zero contract changes.
- **CoinJoin and CashFusion compatibility:** Receiving into a `P2SH32` vault is a standard 35-byte output with zero size overhead. On the spending side, hybrid verification scales `O(1)` in transaction size (constant `615` fixed SHA-256 iterations even in a 100-input CoinJoin), making it directly compatible with CoinJoin protocols—and with CashFusion once coordinators support non-P2PKH unlocking scripts and variable input-size fee accounting (subject to `MAX_STANDARD_TX_SIZE = 100 KB`, i.e., `<= 10` SLH-DSA inputs per transaction, and ~0.6 s C signing time).
- **Position- and shape-agnostic multi-input composability:** Neither `prevout_0` (`OP_INPUTINDEX` dynamic self-pinning), `hybrid_prefix`, `slhdsa_cds_body`, nor `escape_builder` imposes any requirement on input index placement or transaction shape—the spender decides at signing time, allowing wrapped UTXOs to compose seamlessly with multi-input covenants, atomic swaps, and DeFi contracts.
- **Unambiguous CashTokens commitments on the hybrid branch:** Under `CHIP-2022-02: CashTokens`, `OP_CHECKSIG` commits to the spent input's own raw serialized token prefix under *every* sighash flag, and `SIGHASH_SINGLE` / `SIGHASH_ALL` commit unambiguously to raw serialized outputs—so `OP_CHECKSIG`-based DEX/orderbook contracts get exact token and NFT commitments even under `SIGHASH_SINGLE` without `SIGHASH_UTXOS`. Adding `SIGHASH_UTXOS` (`0x20`) additionally pins every co-spent input's raw UTXO whenever the signer needs to prevent unexpected DeFi inputs from attaching to the transaction. Only the rarely-used migration escape path carries the introspection CashTokens refusal rule stated under [`escape_builder`](#full-transaction-migration-escape-builder-escape_builder-118b-hyb-migx02).

## Double-Spend Proofs (`dsproof-beta` and Post-Quantum DSPs)

In Bitcoin Cash's sighash algorithm, `OP_CHECKSIG` commits to `scriptCode` (`redeemScript`) rather than `scriptPubKey` unless `SIGHASH_UTXOS` (`0x20`) is set. Placing segment `[0]` (`<0xaa20> OP_ACTIVEBYTECODE OP_HASH256 <0x87> OP_CAT OP_CAT OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY`) as the first instruction of `prevout_0` enforces consensus-level `scriptCode`-to-`scriptPubKey` pinning for both branches (including on CashTokens-bearing UTXOs, since `OP_UTXOBYTECODE` strips any token prefix).

Mapping the wrapper onto `dsproof-beta`[\[15\]](https://upgradespecs.bitcoincashnode.org/dsproof/) yields a phased upgrade path across all conflict types—keeping proofs compact pre-quantum and extending cleanly to PQ signatures once required:

| Conflict Type | Wire Payload | Validator Checks |
| --- | --- | --- |
| Hybrid vs Hybrid (pre-quantum, no SIGHASH_UTXOS) | Exact dsproof-beta format (0 extra bytes: 108B spender header + 65B secp_sig \|\| ht sliced from compound_sig) | Fetch 317B redeemScript and 66B compound_pk from mempool tx; verify P2SH32(HASH256(redeemScript)) == txOut.scriptPubKey (or P2SH20(HASH160(redeemScript))), canonical wrapper template, HASH256(compound_pk) == param_compound_pk_hash, both Schnorr sigs over scriptCode = redeemScript, and secp_sig_1 != secp_sig_2 |
| Hybrid vs Hybrid (post-quantum or SIGHASH_UTXOS) | DSP v2 extension: add hashUtxos (32B when ht & 0x20) + pq_sig (7,856B) per spender | Verify both Schnorr and PQ legs and require pq_sig_1 != pq_sig_2 (or M_1 != M_2 for non-SUF-CMA PQ plug-ins) |
| Escape vs Escape (O(1) post-quantum) | DSP v2 escape spender: 84B wire header (4B ver, 4B locktime, 4B inIdx, 4B inCnt, 4B outCnt + 32B in_hash + 32B out_hash; ver encoded as sign-magnitude LE5, locktime and TxInPrevIndex as unsigned LE5) + esc_sig (7,856B), plus esc_pk (32B) if absent from mempool | Validate 1 <= inCnt < 2^31, 1 <= outCnt < 2^31, and inIdx < inCnt; substitute UTXO (TxInPrevHash, LE5(TxInPrevIndex)) into the 131B 'HYB-MIG\x02' preimage, verify HASH256(esc_pk) == param_esc_pk_hash and both esc_sigs, and require esc_sig_1 != esc_sig_2 (sorting by out_hash, then in_hash, then esc_sig) |
| Hybrid vs Escape (cross-branch) | DSP v2 carrying one hybrid spender (including pq_sig in post-quantum mode) + one escape spender (plus whichever key is absent from mempool) | Both key hashes are committed in the same pinned 317B redeemScript and both digests bind the same UTXO outpoint; requiring pq_sig on the hybrid leg prevents quantum adversaries from forging cross-branch alarms against an escape spend using only secp_sk |

Two subtleties from `dsproof-beta` are worth highlighting:

- **Post-quantum forgery resistance with same-message TXID alerts:** In DSP v2, requiring differing PQ signatures (`pq_sig_1 != pq_sig_2` or `esc_sig_1 != esc_sig_2`, using signature bytes as the canonical-sort tie-breaker when headers tie) prevents quantum bystanders from forging double-spend alarms via `secp_sig`-only malleation, while preserving same-message (`M_1 == M_2`) child-invalidation alerts whenever the key holder re-signs under a strongly unforgeable (SUF-CMA) scheme like SLH-DSA. Because both spenders' headers are present, wallets and RPCs can distinguish `M_1 != M_2` (true double-spend) from `M_1 == M_2` (TXID malleation threatening only dependent unconfirmed children); non-SUF-CMA PQ plug-ins must require differing digests (`M_1 != M_2` / `digest_1 != digest_2`).
- **Stateless `redeemScript` reconstruction:** In `dsproof-beta`, the validating node fetches `redeemScript` and the spent key from one conflicting transaction in `mempool.mapNextTx`. A future mempool-free DSP wire format reconstructing the canonical 317B `redeemScript` (for fixed SLH-DSA-128s module hashes and `F = 800`) needs only the two per-UTXO 32-byte key commitments (`compound_pk` + `esc_pk_hash` on a hybrid conflict, or `compound_pk_hash` + `esc_pk` on an escape conflict).

## Operational Boundaries and VM Resource Budgets

Under `BCH_2026_05` consensus and standard relay rules, every spending input is bounded by a 10,000-byte unlocking bytecode cap, a 10,000-byte stack element cap, and length-scaled budgets driven by `L = len(unlockingBytecode)`.

### VM Budget Profile (`BCH_2026_05` Standard Relay)

| Resource | Standard Limit Formula | Hybrid (L = 9,765) | Escape (L = 9,785) | Mainnet Measured (Hybrid / Escape) |
| --- | --- | --- | --- | --- |
| unlockingBytecode | 10,000B | 9,765B | 9,785B | 9,765B / 9,785B |
| Max stack element | 10,000B | 7,922B | 7,856B | Safe |
| sigChecks | floor((L + 41) / 43) | 2 / 228 | 0 / 228 | 2 / 0 |
| opCost | (L + 41) * 800 | ~7.00M avg / 7,844,800 | ~6.98M avg / 7,860,800 | 7,175,860 / 7,013,188 |
| hashDigestIterations | floor((L + 41) / 2) | ~4,355 avg / 4,903 | ~4,364 avg / 4,913 | 4,575 / 4,466 |

*(Under `CHIP-2021-05: Targeted Virtual Machine Limits`, `floor((L + 41) / 2)` and `192` `opCost` per hash iteration are the **standard relay** limits; block consensus relaxes these to `floor((L + 41) * 7 / 2)` hash iterations and `64` `opCost` per hash iteration, while keeping the `(L + 41) * 800` `opCost` ceiling.)*

### Hash-Iteration Accounting and the 800-Byte Filler

Under `CHIP-2021-05: Targeted Virtual Machine Limits`[\[4\]](https://github.com/bitjson/bch-vm-limits/), a single-round SHA-256 call over `b` bytes consumes `1 + floor((b + 8) / 64)` compression iterations; double-hash operations (`OP_HASH256` and `OP_CHECKSIGVERIFY`) add `+1` for the final 32-byte pass. Keeping `prevout_0` at 317B keeps `P2SH32` + `[0]` to **14 iterations** and `OP_CHECKSIGVERIFY` to **10 iterations** (with `SIGHASH_UTXOS`), easily offsetting MAST lazy-load hashing (`10` for `slhdsa_cds_body`, `3` for `compound_pk`):

- **Hybrid fixed work (`615` iterations with `SIGHASH_UTXOS`, `614` without):**
    - `P2SH32` + `[0]` self-pinning (`317B` double-hashed twice): **14**
    - `OP_SHA256(slhdsa_cds_body)` (`613B`) + `OP_HASH256(compound_pk)` (`66B`): `10 + 3` = **13**
    - `OP_CHECKSIGVERIFY` (`508B` with `SIGHASH_UTXOS` -> **10**, or `476B` without -> **9**; `+1` on token-bearing UTXOs with a large CashTokens prefix) + `OP_CHECKDATASIGVERIFY` (`32B`, 1) + `OP_SHA256(mid)` (`32B`, 1) + `H_msg` (4): **16** (`15` without `SIGHASH_UTXOS`)
    - FORS (`k = 14, a = 12`): `14 * 2 + 14 * 12 * 2 + 5` = **369**
    - XMSS fixed (`d = 7, h' = 9`): `7 * 9 * 2 + 7 * 11` = **203**
- **Escape fixed work (`618` for 1-in/1-out; `624` for 1-in/2-out standard `<= 55B` outputs):**
    - `P2SH32` + `[0]` self-pinning: **14**
    - `OP_SHA256(escape_builder)` (`118B`, 1 byte below the 2-block ceiling): **2**
    - `escape_builder` (`'HYB-MIG\x02'`): **6** for the first processed input (`+7` per additional standard input), **5** for the first processed output (`+6` per additional standard output), plus **3** for the 131-byte final digest = **14** (1-in/1-out) or **20** (1-in/2-out)
    - `OP_SHA256(slhdsa_cds_body)` (`613B`) + `OP_HASH256(esc_pk)` (`32B`): `10 + 2` = **12**
    - `H_msg` (4) + FORS (369) + XMSS fixed (203): **576**
- **Variable WOTS+ work (both branches):** Across `7` layers x `35` chains (`245` chains), each nibble `d_i` in `{0..15}` runs `15 - d_i` steps at 2 iterations per step, averaging `W ~= 1,870` steps (`~3,740` iterations, standard deviation `~159` iterations).

Against standard budgets of `4,903` (hybrid) and `4,913` (escape), both branches leave **at least 4,288 iterations** for WOTS+ (`4,288` hybrid, `4,295` 1-in/1-out escape, `4,289` 1-in/2-out escape; `W_max >= 2,144` steps, `~548` iterations or `~3.45` sigma margin, **>99.95% first-try pass rate**). Even a 10-input escape consolidation adds only `9 * 7 = 63` iterations, keeping `> 3` sigma first-try margin. In the rare upper tail (<0.05%), the signer re-signs with FIPS 205 hedged signing (fresh `opt_rand` rerolls `R` without modifying the transaction) or increments `nLockTime`.

## Extending, Customizing, and Composing the Modules

Every module is audited once and reused without editing its internals.

### Pattern 1: Plugging in Alternative PQ Schemes (Wrapper Customization)

Start from [templates/hybrid-schnorr-pq-wrapper.template.json](templates/hybrid-schnorr-pq-wrapper.template.json) (`305B` blank `prevout_0`):

1. Set `param_pq_scheme_tag_1b` to the CHIP-2026-06 1-byte scheme ID.
2. Drop any `(3 -> 1)` strict-`NULLFAIL` PQ verifier into `plugin_main_pq_cds_body` and `plugin_esc_pq_cds_body` (identical or independent PQ families—e.g., SLH-DSA-SHA2-128s on the primary path and LMS/XMSS or a future lattice verifier on the escape path).
3. Uncomment `main_filler_*` / `esc_filler_*` only for branches whose PQ verifier exceeds `hashDigestIterations` or `opCost` without padding; leave them commented out for lighter PQ schemes to save 6 bytes per branch in `prevout_0` and zero unlocking bloat.
4. *(Optional, sole-owner vaults only)* If compatibility with older software supporting only legacy `P2PKH`/`P2SH` addresses is required, switch `prevout_0.lockingType` to `"p2sh20"` and swap `param_p2sh_self_pin` to the `OP_HASH160` preamble.

### Pattern 2: Prepending Guards and Sighash Gating

In custom contracts wrapping the router or standalone `verifier_body`, place timelocks, CashTokens covenants, or sighash-flag policies right after the filler check (before `OP_DUP OP_SHA256 param_main_cds_hash`), right after `<'HYB-CDS'> OP_DEFINE`, or right before pushing `compound_pk` in an inline `verifier_body` contract. To pin the trailing `ht` byte without editing `hybrid_prefix`, copy `compound_sig` from its current stack index and check its final byte:

```text
// Copy compound_sig to top using the index for the insertion point:
//   - Inline verifier_body before compound_pk ([compound_sig, mid]):                      OP_OVER     (8B total)
//   - Inside prevout_0 after <'HYB-CDS'> OP_DEFINE ([compound_sig, mid, compound_pk]):    <2> OP_PICK (9B total)
//   - Inside prevout_0 after main_filler_check ([..., compound_pk, main_cds_body]):       <3> OP_PICK (9B total)
OP_OVER                           // Or <2> OP_PICK / <3> OP_PICK per stack depth above
OP_SIZE OP_1SUB OP_SPLIT OP_NIP   // Extract final byte (ht); aborts on empty compound_sig
<0x61> OP_EQUALVERIFY             // Or `<0x20> OP_AND <0x20> OP_EQUALVERIFY` for SIGHASH_UTXOS bit
```

*(Because `OP_SIZE OP_1SUB OP_SPLIT` aborts when `compound_sig == ""`, place this guard unconditionally only on paths that do not rely on `NULLFAIL` empty-sig `<0>` soft-fail.)*

Inside custom SLH-DSA-128s contracts that add `B_code` bytes of P2SH `redeemScript` logic, `B_args` bytes of extra unlocking pushes, and `H_extra` extra SHA-256 iterations (including `redeemScript` block-boundary crossings in `P2SH32`, `[0]`, and `OP_CHECKSIGVERIFY`), shrink filler length `F` via the 1-for-1 replacement rule:

```text
Hash budget:   F >= max(0, 800 - B_code - B_args + 2 * H_extra)
opCost budget: F >= max(0, 800 - B_code - B_args + ceil(max(0, C_extra - 400_000) / 798))
Size ceiling:  B_code + B_args + F <= 1,035  (hybrid)  or  <= 1,015  (escape)
```

*(Here `C_extra` includes `192 * H_extra`; `B_code` applies only inside a P2SH `redeemScript`, where it expands `unlockingBytecode` length `L`—for raw P2S `lockingBytecode`, set `B_code = 0` in the formulas. From the `317B` base, `redeemScript` has `58B` of headroom before `P2SH32`/`[0]` crosses its next SHA-256 block boundary (`376B`) and `59B` before `OP_CHECKSIGVERIFY` crosses with `SIGHASH_UTXOS` on non-token UTXOs (`377B`; `27B` / `345B` without `SIGHASH_UTXOS`), so small guards like Pattern 2's 8–9B sighash check incur `H_extra = 0`. The base SLH-DSA instantiation carries ~420k spare `opCost` at the hash ceiling and nets `798` `opCost` per byte of `F`. Omitting `F = 0` recovers 9 bytes, and omitting `[0]` recovers 12 bytes and 9 SHA-256 iterations on the hybrid path with `SIGHASH_UTXOS`, or 8 iterations on the escape path / hybrid without `SIGHASH_UTXOS`.)*

### Pattern 3: Standalone Inline `verifier_body` and Multi-Call `slhdsa_init` + `slhdsa_cds_core`

Contracts that do not need the two-branch wrapper can compose the building blocks directly:

- **Inline 1-shot hybrid verifier (`verifier_body`, 670B, `SHA256 = 0x2f90d80d...1b24`):** `<0x08> || hybrid_prefix || slhdsa_cds_body`, taking `[compound_sig, mid, compound_pk] -> [valid]` with strict `NULLFAIL`. Keep `hybrid_prefix` / `verifier_body` **inline** (outside `OP_INVOKE`) whenever the host contract relies on `OP_CHECKSIGVERIFY` committing to the outer `redeemScript` as `scriptCode` (under `CHIP-2025-05: Function Definition and Invocation Operations`, `OP_CHECKSIGVERIFY` inside `OP_INVOKE` commits to the invoked function body as `activeBytecode`).
- **Standalone pure SLH-DSA `OP_CHECKDATASIG` (`slhdsa_cds_body`, 613B, `SHA256 = 0x8ecc835c...5b37`):** Zero `secp256k1`, `OP_CHECKSIG`, or introspection opcodes; verifies arbitrary stack messages up to 9,950 bytes (bounded by unlocking size if pushed from `input_0`) for post-quantum oracles and pure-PQ covenants.
- **Zero-init empty-sig soft-fail and multi-call contracts:** Because 1-shot `slhdsa_cds_body` runs `slhdsa_init` (294B) before `slhdsa_cds_core` (319B) checks `OP_SIZE`, passing `""` into 1-shot `slhdsa_cds_body` (or `verifier_body`) still pays table-init `opCost` and registers `0x534c4800..0x534c4811`—causing any second 1-shot call in the same input evaluation to abort on duplicate `OP_DEFINE` even after an empty-sig `<0>` soft-fail. Contracts wanting cheap `""` soft-fail or multiple SLH-DSA invocations per input (including `OP_NOTIF` fallback checks or future multi-signature inputs if a later upgrade raises the 10,000-byte ceiling) should either branch on a selector first (as `prevout_0` does) or invoke `slhdsa_init` (`0x76894a2a...0ee7`) once and call `slhdsa_cds_core` (`0xd4236ef4...1663`) repeatedly.

## Role in Post-Quantum Migration (CHIP-2026-12)

Draft `CHIP-2026-12: Quantum-Resistant Bitcoin Cash: A Challenge-Based Transition Protocol`[\[14\]](https://gitlab.com/0353F40E/pqcm) explores a future deprecation of standalone `secp256k1` `OP_CHECKSIG` calls across P2S/P2SH scripts once native CHIP-2026-06 compound keys are active. This wrapper needs no consensus carve-out under such a transition:

- **Deprecation-proof proactive vaults today:** During an escape spend (`<0>`), `hybrid_prefix` sits inside the unexecuted `OP_IF` branch and **zero `OP_CHECKSIG` opcodes execute** (`sigChecks = 0`), keeping funds unconditionally spendable even after execution-time deprecation of standalone `secp256k1` `OP_CHECKSIG`.
- **Cryptanalysis fallback:** Because the escape branch commits to an independent `param_esc_pk_hash` and `param_esc_cds_hash`, cold vaults can pair SLH-DSA-SHA2-128s on the hybrid path with a distinct secret key or independent PQ family on the escape path.
- **Note on draft CHIP-2026-12 Path B Transaction Appendix:** Proactive vaults using this wrapper do not need Path B. Users separately authoring Path B Transaction Appendix targets—which currently forbid `OP_INPUTINDEX`—can wrap the audited `slhdsa_cds_body` (613B, zero `OP_CHECKSIG` and zero `OP_INPUTINDEX`) in an index-pinned covenant if needed.

## Security Analysis

The formal cryptographic proof of CS + CDS binding appears in [Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding).

| Vector | Bound |
| --- | --- |
| Classical break of primary PQ scheme (hybrid path) | OP_CHECKSIGVERIFY enforces secp256k1 Schnorr EUF-CMA |
| Quantum break of secp256k1 (Shor's algorithm) | FIPS 205 Pure SLH-DSA-SHA2-128s + Theorem 1 (128-bit PQ binding) |
| Quantum ECDSA sign-flip forgery (R_1 = -R_2) | Strict <0x40> prefix forces 64B BCH Schnorr (unique R'.y via Jacobi) |
| Bind SLH-DSA sig on M to different tx sighash m_1 | Requires SHA256(r \|\| P \|\| m_1) == SHA256(r \|\| P \|\| M) mod n (2^128 QROM) |
| Substitute mid with second preimage mid' | Both CDS and PQ plug-in verify the identical M = SHA256(mid) |
| Non-empty invalid sig or 0-byte pq_sig soft-failing (NULLFAIL) | hybrid_prefix enforces len(pq_sig) >= 1; slhdsa_cds_core enforces OP_EQUALVERIFY <1> |
| Branch-selector malleability (non-MINIMALIF) | OP_DUP OP_SIZE OP_EQUALVERIFY strictly admits only "" (0) and 0x01 (1) |
| Swap key, lazy CDS body, escape_builder, filler, or redeemScript | 32B P2SH32 / OP_HASH256 / OP_SHA256 commitments + exact filler OP_EQUALVERIFY |
| Escape spend transaction / token / outpoint tampering | 'HYB-MIG\x02' rolling hash commits to all inputs, outputs, UTXO scripts, tokens, and curr outpoint |
| scriptCode vs. scriptPubKey ambiguity (DSProofs) | 12B self-pinning preamble [0] binds OP_ACTIVEBYTECODE to OP_UTXOBYTECODE |
| Third-party unlocking malleability | Every byte of sig, msg, pk, lazy bodies, filler, selector, and redeemScript is pinned |
| Quantum / key-holder TXID malleability | Holder of secp_sk (hybrid) can re-sign same M; transaction effects remain invariant |

### Malleability Boundaries

Because every push on both paths is hash-committed, byte-pinned, or cryptographically verified (see table above), both unlocking scripts are non-malleable against any classical third party without `secp_sk` or `esc_sk` (provided escape signers follow the CashTokens refusal rule under [`escape_builder`](#full-transaction-migration-escape-builder-escape_builder-118b-hyb-migx02) to prevent third-party empty-NFT attachment).

A party possessing `secp_sk`—including a quantum adversary that derives `d` from a revealed `secp_pk` while a hybrid spend sits in the mempool—can substitute another valid 64-byte Schnorr signature on the *exact same* digest `M`, mutating TXID without altering any transaction effect (identical to CHIP-2026-06 v0.2). Protocols chaining unconfirmed children off a quantum-exposed spend should account for TXID malleability or wait for confirmation.

## Limitations

- **Per-input spend size (9,765B hybrid / 9,785B escape with SLH-DSA-128s).** Each spending input consumes nearly the entire 10,000-byte unlocking budget. Standard BCH transactions (`MAX_STANDARD_TX_SIZE = 100 KB`) carry at most 10 SLH-DSA inputs per consolidation transaction under the universal wrapper. Single-address high-fan-in receivers (e.g., donation/merchant/cold-storage sweep vaults) can overcome this ceiling with the standalone aggregating vault in [Appendix C](#appendix-c--standalone-high-fan-in-aggregating-receiver-vault-hyb-aggx01), consolidating ~75–90+ same-address inputs per transaction (~276B per follower input) under explicit zero-`OP_CHECKSIG` trade-offs.
- **Tail VM-limit retry probability (<0.05%).** Wallets must evaluate completed spends locally against `BCH_2026_05` VM limits and re-sign with fresh `opt_rand` in the rare case a signature exceeds `hashDigestIterations` (or `opCost` in heavy custom covenants).
- **DSProof relay requires node policy adoption.** Segment `[0]` and `escape_builder`'s explicit current outpoint provide consensus-level binding, but mainnet nodes only generate and relay DSPs for P2PKH outputs until node policy recognizes the canonical `P2SH32` (or `P2SH20`) wrapper template.
- **Escape CashTokens introspection ambiguity.** Applies only to the rarely-used escape path (`escape_builder`); escape signers must enforce the transaction-wide CashTokens refusal rule under [`escape_builder`](#full-transaction-migration-escape-builder-escape_builder-118b-hyb-migx02).
- **Signing latency.** FIPS 205 SLH-DSA-SHA2-128s signing takes ~0.6 s in portable C (multi-second on mobile/hardware signers), best suited to vaults, cold storage, and high-value covenants.

## Conclusion

This specification provides a universal, deprecation-proof post-quantum custody wrapper deployable on `BCH_2026_05` today with no consensus changes. By combining a compact self-pinning `P2SH32` router, MAST lazy loading, a scheme-agnostic hybrid Schnorr adapter, a hidden zero-`OP_CHECKSIG` migration escape, and a factored FIPS 205 Pure SLH-DSA-SHA2-128s plug-in, it delivers exact CHIP-2026-06 v0.2 hybrid wire parity, broad sighash and multi-input contract composability, O(1) post-quantum escape DSProof readiness, and provable 128-bit QROM binding soundness—verified live on mainnet across both spend paths.

## Appendix A — Cryptographic Soundness Proof for CS + CDS Binding

We analyze the security of binding `OP_CHECKSIGVERIFY` (CS) and `OP_CHECKDATASIGVERIFY` (CDS) through a shared 64-byte BCH Schnorr signature in `hybrid_prefix`.

### Adversarial Model

Let `P = dG` be the compressed secp256k1 public key on curve `E(F_p)` (prime subgroup order `n`, field prime `p = 3 mod 4`) and `pq_pk` be the PQ public key, committed inside the `P2SH32` locking script via `param_compound_pk_hash` (or via a host contract's key commitment). Consider two adversaries attempting to obtain a `true` (`<1>`) return on the hybrid path for an unauthorized transaction with sighash `m_1`:

- **Classical Adversary (`A_class`):** A PPT adversary that may possess a total break of the PQ scheme, attempting to forge against secp256k1 Schnorr.
- **Quantum Adversary (`A_quant`):** A QPT adversary capable of running Shor's algorithm to recover `d = log_G(P)` and arbitrary curve discrete logarithms, and observing valid PQ signatures under `pq_pk` on one or more authorized digests `M_1, ..., M_q` (e.g., from an unconfirmed mempool spend or reused key), attempting to spend with a different transaction sighash `m_1` not in `{M_1, ..., M_q}` without forging the PQ scheme.

### Lemma 1 (Strict BCH Schnorr Dispatch and Unique Nonce Point)

In any execution where `hybrid_prefix` followed by a strict-`NULLFAIL` PQ plug-in returns `true` (`<1>`), `compound_sig` is non-empty, both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` execute BCH Schnorr verification (never ECDSA), and both reconstruct the identical secp256k1 curve point `R' != O`.

**Proof.** If `compound_sig` is empty (`""`), `hybrid_prefix` forwards `""` to the PQ plug-in, which returns `false` (`<0>`). For any non-empty `compound_sig`, `hybrid_prefix` enforces `len(secp_sig) = 64` (via `<1> OP_SPLIT`, `<0x40> OP_EQUALVERIFY`, `<64> OP_SPLIT`), `len(pq_sig) >= 1` (via `OP_SIZE OP_1SUB OP_DUP OP_VERIFY OP_SPLIT`), and `len(ht) = 1`. Hence `OP_CHECKSIGVERIFY` always receives a 65-byte argument `secp_sig || ht`, and `OP_CHECKDATASIGVERIFY` always receives the identical 64-byte `secp_sig = (r, s)` alongside the same 33-byte `secp_pk = P`. Under Bitcoin Cash consensus rules[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html), 65-byte `OP_CHECKSIG` signatures and 64-byte `OP_CHECKDATASIG` signatures are unconditionally parsed as BCH Schnorr—ECDSA is never invoked.

BCH Schnorr verification checks that `P` is a valid non-infinity point on secp256k1, `0 <= r < p`, and `0 <= s < n`; computes the challenge `e = SHA256(r || P || m) mod n` (interpreting the 32-byte digest as a big-endian unsigned integer); computes `R' = sG - eP`; and requires:

$$
R' \neq \mathcal{O}, \qquad R'.x = r, \qquad \left(\frac{R'.y}{p}\right) = +1
$$

where the fraction denotes the Jacobi/Legendre symbol modulo `p`. For any `x`-coordinate `r`, the curve equation `y^2 = r^3 + 7 (mod p)` admits at most two solutions `+y` and `-y` modulo `p`. Because `p = 3 (mod 4)`, `-1` is a quadratic non-residue modulo `p`, so:

$$
\left(\frac{-y}{p}\right) = \left(\frac{-1}{p}\right)\left(\frac{y}{p}\right) = -\left(\frac{y}{p}\right)
$$

Thus at most one curve point `R'` satisfies both `R'.x = r` and `Jacobi(R'.y, p) = +1`. Since both verifiers share the same `r`, passing both checks forces them to reconstruct the exact same point `R'`. Q.E.D.

*(Why ECDSA fails here: ECDSA verifies only `R'.x = r (mod n)` without pinning the sign of `R'.y`. That 1-bit sign ambiguity allows a quantum adversary knowing `d` to set `R_1 = -R_2` and construct a single ECDSA signature validating against two distinct digests `m_1 != M`, completely defeating post-quantum binding. Strict `<0x40>` Schnorr enforcement eliminates this 1-bit gap.)*

### Theorem 1 (Quantum Binding of Transaction Sighash `m_1` to PQ Message `M`)

Let `m_1 = Sighash(tx, in, ht)` be the 256-bit transaction sighash checked by `OP_CHECKSIGVERIFY`, and let `M = SHA256(mid)` be the 256-bit digest verified by both `OP_CHECKDATASIGVERIFY` and the PQ plug-in. Any adversary—classical or quantum, even knowing `d`—that obtains `true` on the hybrid branch with `m_1 != M` must produce `(r, m_1)` satisfying:

$$
\mathrm{SHA256}(r \parallel P \parallel m_1) \equiv \mathrm{SHA256}(r \parallel P \parallel M) \pmod n
$$

**Proof.** By Lemma 1, passing both `OP_CHECKSIGVERIFY` (digest `m_1`) and `OP_CHECKDATASIGVERIFY` (digest `M = SHA256(mid)`) with the same `(r, s, P)` reconstructs the identical point `R'`:

$$
sG - e_1 P = R' = sG - e_2 P \iff (e_1 - e_2) P = \mathcal{O} \iff e_1 \equiv e_2 \pmod n
$$

where `e_1 = SHA256(r || P || m_1) mod n` and `e_2 = SHA256(r || P || M) mod n`, and the final equivalence holds because secp256k1 has prime order `n` and `P != O`. Because `OP_CHECKDATASIGVERIFY` hashes `mid` internally with SHA-256 and `hybrid_prefix` immediately executes `OP_SHA256` on the exact same 32-byte `mid` to feed the PQ plug-in, the CDS digest and the PQ message are identically `M`; substituting any second preimage `mid' != mid` with `SHA256(mid') = M` leaves `M` unchanged. Q.E.D.

### QROM Hardness Bounds Against `A_quant`

Modeling SHA-256 as a quantum random oracle:

1. **Mod-`n` wraparound is negligible.** Congruence modulo `n` occurs either via exact 256-bit hash equality (probability `2^-256` per trial) or via two distinct digests differing by `+-n`. Since `2^256 - n ~= 2^128.35`, a random 256-bit digest falls in `[n, 2^256)` with probability `~= 2^-127.65`, adding only `~= 2 * 2^-127.65 * 2^-256 ~= 2^-382.65` per trial—negligible relative to `2^-256`. (Even if the adversary first searches over `r` to force `SHA256(r || P || M)` into the two-representative band `[0, 2^256 - n) U [n, 2^256)`—costing `~= 2^126.65` classical or `~= 2^63.3` quantum queries—having two congruent target digests instead of one speeds up the subsequent `m_1` search by at most `2x` classically or `sqrt(2)x` quantumly, leaving the asymptotic bounds unchanged.)
2. **No birthday shortcut.** Because the *same* `r` must appear as the prefix of both `SHA256(r || P || m_1)` and `SHA256(r || P || M)`, an adversary cannot build independent tables over distinct `r_a != r_b` and collide them. Evaluating `T` distinct values of `r` with `q_t <= q` target challenges and `K_t` candidate challenges for each `r_t` satisfies:

$$
Q = \sum_{t=1}^{T}(q_t + K_t), \qquad \sum_{t=1}^{T} q_t K_t \le q \sum_{t=1}^{T} K_t \le Qq
$$

   testing at most `Qq` same-`r` pairs (strictly linear in `Q`, with no `Q^2` birthday gain). The same obstruction blocks quantum collision/claw-finding shortcuts, since even an adversary handed the full target set `{SHA256(r || P || M_i)}` for every `r` at zero query cost still hits a match (or mod-`n` twin) on each fresh `(r, m_1)` query with probability at most `O(q / 2^256)`, reducing directly to multi-target preimage search. For each fixed `r`, `r || P[0..31]` fills SHA-256 block 1, allowing midstate reuse for at most a `2x` constant-factor speedup per candidate `m_1`, which does not affect the asymptotic bounds.
3. **Single- and multi-target query bounds.** Across `q >= 1` observed PQ signatures on distinct messages `M_1, ..., M_q` under the same key, the multi-target second-preimage query complexity is:

$$
\text{Classical: } \Omega(2^{256}/q), \qquad \text{Quantum: } \Omega(2^{128}/\sqrt{q})
$$

   For a single observed PQ signature (`q = 1`), breaking binding requires `Omega(2^256)` classical or `Omega(2^128)` quantum queries (Grover bound). Even at `q = 2^20` reused signatures, quantum query complexity remains `>= 118` bits—far above NIST Level 1 security (`~2^64` Grover queries for AES-128).

### Theorem 2 (Unforgeability of the Wrapper)

Spending a `P2SH32` output locked to the wrapper on an unauthorized transaction implies at least one of:

1. **Hash-commitment preimage / second-preimage break:** Breaking 256-bit preimage or second-preimage resistance of `P2SH32`, `OP_HASH256` (`compound_pk_hash` / `esc_pk_hash`), or `OP_SHA256` (`main_cds_hash` / `esc_cds_hash` / `esc_builder_hash`), requiring `Omega(2^256)` classical or `Omega(2^128)` quantum queries. *(With optional `P2SH20` for legacy software compatibility, outer script-hash security drops to `~80`-bit quantum preimage—still practical for sole-owner vaults due to poor Grover parallelization—and `~80`-bit classical collision, so multi-party scripts where an untrusted party influences `redeemScript` must use `P2SH32`.)*
2. **Hybrid branch classical forgery (`A_class`):** Forging a valid BCH Schnorr signature under `P` on `m_1` (holds even under a total break of the primary PQ scheme).
3. **Hybrid branch post-quantum forgery or binding break (`A_quant`):** Either forging a primary PQ signature on `m_1` under `pq_pk` (128-bit PQ EUF-CMA for SLH-DSA-SHA2-128s) or breaking Theorem 1's SHA-256 second-preimage binding between `m_1` and a previously signed `M` (128-bit PQ).
4. **Escape branch forgery or collision:** Either forging an escape PQ signature under `esc_pk` on `hyb_mig_digest` (128-bit PQ EUF-CMA for SLH-DSA-SHA2-128s) or finding a SHA-256 collision / second preimage in `'HYB-MIG\x02'`'s rolling transaction commitment (`Omega(2^128)` classical / `Omega(2^85)` BHT quantum collision, `Omega(2^128)` quantum second-preimage).

## Appendix B — Signer and Integrator Obligations

- **Key derivation and seed hygiene.** Derive `secp_sk`, the primary PQ seed, and the independent escape PQ seed from a single master seed with distinct domain separators so backups share one recovery domain while keeping `esc_pk` strictly private until an escape spend. Expand each 48-byte FIPS 205 `SLH-DSA-SHA2-128s` seed (`SK.seed(16) || SK.prf(16) || PK.seed(16)`) via a KDF/XOF (never zero-pad `PK.seed`).
- **Hybrid signing pipeline (branch `<1>`):**
    1. Compute the BIP143/BCH sighash preimage for the chosen `ht` using the full 317B `prevout_0` as `scriptCode`.
    2. Compute `mid = SHA256(preimage)` and `M = SHA256(mid)` (raw internal byte order).
    3. Produce a 64-byte BCH Schnorr signature `secp_sig` over `M` (never DER ECDSA).
    4. Produce a 7,856-byte FIPS 205 Pure SLH-DSA-SHA2-128s signature `slhdsa_sig` over `M` (`ctx = ""`).
    5. Pack `compound_sig = 0x40 || secp_sig || slhdsa_sig || ht` and push `[compound_sig, mid, compound_pk, slhdsa_cds_body, filler(800 zero bytes), <1>]` in `input_0`.
- **Escape signing pipeline (branch `<0>`):**
    1. Enforce the transaction-wide CashTokens refusal rule under [`escape_builder`](#full-transaction-migration-escape-builder-escape_builder-118b-hyb-migx02).
    2. Compute `esc_msg_hash` using the `'HYB-MIG\x02'` rolling-hash specification (`LE4` for `inIdx`, `inCnt`, `outCnt`; sign-magnitude `LE5` for `ver`, `locktime`, `vout`, `seq`—with negative `int32` `nVersion` encoded as `LE4(|nVersion|) || 0x80`; `LE8` for satoshi and FT values).
    3. Produce `esc_sig` over `esc_msg_hash` using the escape PQ secret key (`ctx = ""` for Pure SLH-DSA-SHA2-128s).
    4. Push `[esc_sig, esc_msg_hash, esc_pk, esc_cds_body, escape_builder, filler(800 zero bytes), <0>]` in `input_0_escape`.
- **Local VM evaluation and tail retry.** Evaluate the completed unlocking script locally against `BCH_2026_05` standard relay limits before broadcasting. If `hashDigestIterations` exceeds `floor((L + 41) / 2)` or `opCost` exceeds `(L + 41) * 800` (<0.05% of SLH-DSA spends at `F = 800`), re-sign the PQ leg with fresh `opt_rand` (hedged signing) without modifying the transaction.
- **Watch-only and published hybrid vectors.** When exporting watch-only templates or publishing hybrid spend vectors, replace `param_esc_pk_hash` with a literal 32-byte hash push so `param_esc_pq_pk` remains hidden.
- **Sighash discipline.** Because the unmodified hybrid branch accepts all valid BCH sighash flags, wallets must enforce their own signing policy (normally `SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS`, `0x61`, to pin co-spent inputs; note that unmodified pre-quantum `dsproof-beta` payloads require `0x41` without `SIGHASH_UTXOS`, whereas `0x61` uses DSP v2's `hashUtxos` extension), and covenants requiring a pinned flag should prepend Pattern 2's sighash guard.

## Appendix C — Standalone High-Fan-In Aggregating Receiver Vault (`HYB-AGG\x01`)

Under the universal `317B` wrapper, each SLH-DSA-128s input requires a full ~9.8 KB signature, capping standard 100 KB transactions at 10 inputs. Receivers that accumulate many UTXOs at a single vault address (cold-storage sweeps, merchant/donation receivers, mining payouts) can instead deploy the standalone **Aggregating Hybrid PQ Receiver Vault** ([templates/hybrid-schnorr-slhdsa-128s-agg.template.json](templates/hybrid-schnorr-slhdsa-128s-agg.template.json)).

Rather than verifying one hybrid signature per input, a single **leader** input authenticates the entire transaction via a `317B` 3-stream `SHA256-S16` commitment (`'HYB-AGG\x01'`), while every co-spent **follower** UTXO locked to the exact same `scriptPubKey` unlocks in `235B` (`276B` on wire)—reducing amortized spend size by ~25x and consolidating **~75–90+ SLH-DSA-128s inputs in ~30–35 KB** within `BCH_2026_05` standard relay limits.

### Trade-Offs vs. the Universal `317B` Wrapper

| Property | Universal Wrapper (317B, Main Spec) | Aggregating Vault (231B, Appendix C) |
| --- | --- | --- |
| Scope & composability | Composable; embeddable in custom contracts | Standalone vault only (not embeddable in composite scripts) |
| OP_CHECKSIG usage | Hybrid uses OP_CHECKSIGVERIFY; escape uses 0 | Zero OP_CHECKSIG across all 3 paths (native deprecation-proof) |
| Sighash flexibility | All current & future BCH flags (hybrid) | Fixed ALL \| UTXOS-equivalent ('HYB-AGG\x01') only |
| Future consensus UTXO/TX fields | Automatically covered via OP_CHECKSIG (hybrid) | Not automatically covered (explicit introspection only) |
| CashTokens introspection refusal rule | Escape path only | Both hybrid and escape paths |
| DSProof support | Pre-quantum dsproof-beta (hybrid); DSP v2 (escape) | DSP v2 required even pre-quantum: O(1) leader, O(N) follower |
| Max SLH-DSA-128s inputs per standard TX | 10 (~98 KB) | ~75 safe avg (~30.5 KB) / ~90 near opCost ceiling (~34.7 KB) |
| Amortized follower input wire size | ~9,808B | 276B (leader_idx <= 16; 277B up to 127) |
| Standalone P2SH20 sole-owner option | Swap 12B self-pin preamble + lockingType | Change lockingType = "p2sh20" only (zero script change) |

Because zero `OP_CHECKSIG` executes on any path, no 12-byte self-pinning preamble is needed (`prevout_hash` already commits to `OP_UTXOBYTECODE` for every input), and no CS + CDS binding proof is required (both `OP_CHECKDATASIGVERIFY` and the PQ plug-in independently authenticate the on-chain `hyb_agg_digest`). However, any future consensus upgrade adding a new transaction or UTXO field will not be covered automatically by `'HYB-AGG\x01'`, and **every spend (both Hybrid and Escape)** must enforce the transaction-wide CashTokens introspection refusal rule from [`escape_builder`](#full-transaction-migration-escape-builder-escape_builder-118b-hyb-migx02).

### Architecture: `231B` 3-Way `P2SH32` Router and Unlocking Stacks

Factoring the shared MAST, `tx_builder`, and `P2PKH32` authentication outside the branch selector shrinks `prevout_0` to `231` bytes (`219` bytes without filler checks):

```text
//   Hybrid   (sel <1>): [flag_msg (33B), compound_sig, compound_pk, tx_builder, verifier_body, (filler), <1>]
//   Escape   (sel <0>): [flag_msg (33B), esc_sig,      esc_pk,      tx_builder, esc_cds_body,  (filler), <0>]
//   Follower (sel <2>): [leader_idx, <2>]
OP_DUP <2> OP_EQUAL OP_IF
  OP_DROP
  OP_DUP OP_UTXOBYTECODE OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY
  OP_INPUTBYTECODE <2> OP_SPLIT OP_DROP <0x2101> OP_EQUAL
OP_ELSE
  OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF
    <0> <F_main> OP_NUM2BIN OP_EQUALVERIFY                 // F_main = 759 (L = 10,000B exact)
    <compound_pk_hash>
    <main_cds_hash>
  OP_ELSE
    <0> <F_esc> OP_NUM2BIN OP_EQUALVERIFY                  // F_esc = 901 (L = 10,000B exact)
    <esc_pk_hash>
    <esc_cds_hash>
  OP_ENDIF
  OP_ROT OP_DUP OP_SHA256 OP_ROT OP_EQUALVERIFY
  <1> OP_DEFINE
  OP_TOALTSTACK
  OP_DUP OP_SHA256 <tx_builder_hash> OP_EQUALVERIFY
  <2> OP_DEFINE
  OP_DUP OP_HASH256 OP_FROMALTSTACK OP_EQUALVERIFY
  OP_ROT <1> OP_SPLIT OP_SWAP                              // [[ sig, pk, msg_hash, tx_flags ]]
  <2> OP_INVOKE                                            // [[ sig, pk, msg_hash, computed_digest ]]
  OP_TUCK OP_EQUALVERIFY OP_SWAP                           // Pins len(flag_msg) == 33 [[ sig, digest, pk ]]
  <1> OP_INVOKE
OP_ENDIF
```

| Stack Slot | Hybrid Leader (`<1>`) | Escape Leader (`<0>`) | Follower (`<2>`) |
| --- | --- | --- | --- |
| Slot 0 | flag_msg (34B: 0x21 \|\| tx_flags \|\| digest) | flag_msg (34B: 0x21 \|\| tx_flags \|\| digest) | leader_idx (1B for 0..16; 2B up to 127) |
| Slot 1 | compound_sig (7,924B: 0x40 \|\| secp \|\| slhdsa) | esc_sig (7,859B: pure FIPS 205 slhdsa_sig) | selector <2> (1B: 0x52) |
| Slot 2 | compound_pk (67B: 0x42 + 66B) | esc_pk (33B: 0x20 + 32B) | redeemScript (233B: 0x4c 0xe7 + 231B) |
| Slot 3 | tx_builder (320B: OP_PUSHDATA2 + 317B) | tx_builder (320B: OP_PUSHDATA2 + 317B) | — |
| Slot 4 | verifier_body (659B: OP_PUSHDATA2 + 656B) | slhdsa_cds_body (616B: OP_PUSHDATA2 + 613B) | — |
| Slot 5 | main_filler (762B: OP_PUSHDATA2 + 759B) | esc_filler (904B: OP_PUSHDATA2 + 901B) | — |
| Slot 6 | selector <1> (1B: 0x51) | selector <0> (1B: 0x00) | — |
| Slot 7 | redeemScript (233B: 0x4c 0xe7 + 231B) | redeemScript (233B: 0x4c 0xe7 + 231B) | — |
| Total unlockingBytecode L | 10,000B exact (max opCost ceiling) | 10,000B exact (max opCost ceiling) | 235B (leader_idx <= 16) |

*(Because `F_main = 759` and `F_esc = 901` hit the `10,000B` unlocking ceiling with zero spare bytes, any customization that grows `prevout_0` must decrement both `F_main` and `F_esc` by the added byte count—plus an extra `1B` if `prevout_0` crosses `255B` from `OP_PUSHDATA1` to `OP_PUSHDATA2`—while growing `verifier_body` via a 2-byte `param_pq_scheme_tag_1b` `> 0x10` decrements `F_main` only.)*

### Hybrid CDS Prefix (`hybrid_cds_prefix`, `42B`)

`hybrid_cds_prefix` (`SHA256 = 0xeaa3469a...41d2`) is a pure `(4 -> 3)` zero-`OP_CHECKSIG` adapter `[compound_sig, msg, compound_pk, pq_tag] -> [pq_sig, SHA256(msg), pq_pk]` (or `['', msg, compound_pk]` on empty signature) with strict `NULLFAIL` (`len(pq_sig) >= 1` on non-empty signatures):

- `compound_sig` uses the `OP_CHECKDATASIG` wire layout `0x40 || secp_sig (64B) || pq_sig` (omitting the trailing `ht` byte).
- `OP_CHECKDATASIGVERIFY` hashes `msg` internally with SHA-256 (verifying `secp_sig` over `M = SHA256(msg)`), and `hybrid_cds_prefix` immediately runs `OP_SHA256` on `msg` before forwarding `[pq_sig, M, pq_pk]` to the PQ plug-in. Both hybrid legs therefore sign the exact same 32-byte digest `M = SHA256(hyb_agg_digest)`, preserving `OP_CHECKSIG(preimage) == OP_CHECKDATASIG(SHA256(preimage))` equivalence (noting that final native `OP_CHECKDATASIG` pre-hashing semantics remain subject to CHIP-2026-06).
- On the Escape path (`<0>`), `slhdsa_cds_body` receives `hyb_agg_digest` directly without the extra `OP_SHA256`, matching the main wrapper's escape path.

### 3-Stream `SHA256-S16` Commitment Builder (`tx_builder`, `317B`, `'HYB-AGG\x01'`)

`tx_builder` (`SHA256 = 0x9580fcfd...d9c4`) is a `(1 -> 1)` function `[tx_flags (1B)] -> [hyb_agg_digest (32B)]` that registers three rare-path helper functions (`<3>` `s16_flush` 11B, `<4>` `tok_in_prefix` 32B, `<5>` `tok_out_prefix` 30B) to avoid paying CHIP-2021-05's 100-`opCost` skipped-branch penalty inside the input/output loops.

Instead of hashing every input and output individually (~7 SHA-256 calls per input in `escape_builder`), `tx_builder` packs fixed-width records into three **SHA256-S16** streaming accumulators (flushing at exact 16-block SHA-256 boundaries):

- **SHA256-S16 streaming rule:** Initialize `state = LE32(ivNum)` (`32B`) and `payload_len = 0` (excluding the 32B IV). After appending each record (all `<= 114B <= 982B`), if `len(state) > 1,014`, replace `state` with `SHA256(state[0..1014] || 0x00) || state[1014..]` (an exact 1,015-byte 16-block compression). Finalize with `SHA256(state || LE8(payload_len) || 0x01)`. The `0x00` / `0x01` domain tags, distinct 32B IVs, and `LE8(payload_len)` make every stream injective and extension-free.
- **Stream 1 (`in_hash`, `IV = LE32(1)`, `i = inCnt - 1` down to `0`):** Fixed `42B` wire records: `txhash (32B) || LE5(vout) || LE5(seq)`.
- **Stream 2 (`prevout_hash`, `IV = LE32(2)`, `i = inCnt - 1` down to `0`) & Stream 3 (`out_hash`, `IV = LE32(3)`, `j = outCnt - 1` down to `0`):**
    - `41B` BCH-only (`cat == ""`): `LE8(val) || 0x00 || SHA256(bc)` (encoded via `<9> OP_NUM2BIN`, exact for `0 <= val < 2^63`).
    - `114B` Token-bearing (`cat != ""`): `LE8(val) || 0x01 || LE8(tamt) || pad33(cat) || SHA256(comm) || SHA256(bc)`, where `pad33(cat) = (cat || 0x00)[0..33]` appends `0x00` to 32-byte FT/immutable categories while leaving 33-byte mutable (`0x01`) and minting (`0x02`) categories untouched.
    - When `tx_flags == 0x01` and `bc == guard_bc` (same vault `scriptPubKey`), Stream 2 reuses the precomputed `guard_bc_hash` instead of re-hashing `bc` per follower.
- **Final digest (`hyb_agg_digest`, `32B` over a `164B` preimage):**

```text
SHA256(
  'HYB-AGG\x01' || tx_flags (1B) || LE5(ver) || LE5(locktime) ||
  LE4(inIdx) || LE4(inCnt) || LE4(outCnt) ||
  curr_txhash (32B) || LE5(curr_vout) ||
  in_hash (32B) || prevout_hash (32B) || out_hash (32B)
)
```

*(Integer encodings match `escape_builder`: `LE4` for counts/indices, BCH sign-magnitude `LE5` for 32-bit wire fields including negative `int32` `nVersion`, and `LE8` for satoshi values, token amounts, and `payload_len`.)*

### Sole-Leader Uniqueness, Non-Malleability, and DSProofs

- **Opt-in aggregation (`tx_flags`):** `tx_builder` enforces `tx_flags in {0x00, 0x01}`. Setting `tx_flags = 0x00` creates a single-input spend (`flag_msg` pushes `0x21 0x00 ...`), blocking any follower from attaching to it. Setting `tx_flags = 0x01` enables aggregation (`flag_msg` pushes `0x21 0x01 ...`) and activates the single-leader guard in Stream 2: for every other input `i != OP_INPUTINDEX` sharing the identical `OP_UTXOBYTECODE`, `tx_builder` enforces `len(OP_INPUTBYTECODE(i)) < 320`.
- **Why `< 320` guarantees a unique, non-malleable follower script:** Any valid Path `<0>` or `<1>` leader pushes at least `flag_msg` (`34B`) + `sig` (`>= 1B`) + `pk` (`>= 1B`) + `tx_builder` (`320B`) + `cds_body` (`>= 1B`) + `sel` (`1B`) + `redeemScript` (`>= 221B`) = `>= 579B`, while any Path `<2>` follower is `235B`–`237B` (remaining `< 320B` for any customized `redeemScript <= 311B`). Thus at most one leader per `scriptPubKey` can exist when `tx_flags == 0x01` (blocking dual-leader `leader_idx` malleability and mixed `0x01`/`0x00` leaders). Under `SIGPUSHONLY`, `MINIMALDATA`, and `CLEANSTACK`, no follower can prepend a spoofed `0x2101` push, so every follower's `scriptSig` (`[pushNum(sole_leader_idx), 0x52, pushBytes(redeem)]`) is completely deterministic and non-malleable against classical third parties. Multiple distinct vault addresses can each aggregate their own UTXOs in the same transaction without interfering.
- **Post-quantum DSProofs (DSP v2):**
    - **O(1) leader spender proof:** For a spender whose `curr_txhash || LE5(curr_vout)` matches the disputed outpoint `U`, both `tx_flags = 0x00` and `tx_flags = 0x01` are valid; the validator checks header bounds (`1 <= inCnt < 2^31`, `1 <= outCnt < 2^31`, `0 <= inIdx < inCnt`) and verifies the `164B` top-level preimage directly with opaque `in_hash`, `prevout_hash`, and `out_hash`.
    - **O(N) follower spender proof (`curr_outpoint != U`):** The spender supplies all `inCnt` 42-byte Stream 1 wire records while keeping `prevout_hash` and `out_hash` opaque. The validator checks header bounds, **enforces `tx_flags == 0x01`**, reconstructs `in_hash` by hashing the records in reverse index order (`inCnt - 1` down to `0`) via `SHA256-S16` (`IV = LE32(1)`), verifies record `inIdx` matches `curr_txhash || LE5(curr_vout)`, and verifies that the disputed outpoint `U` (`TxInPrevHash || LE5(TxInPrevIndex)`) appears at some index `k != inIdx`. Requiring `tx_flags == 0x01` prevents same-transaction DSP forgery: two legitimate `tx_flags == 0x00` spends of the same `scriptPubKey` can coexist in one transaction (sharing `in_hash` with differing `inIdx`/`curr_outpoint`), whereas `tx_flags == 0x01` activates the `<320B` sole-leader guard so at most one leader for that `scriptPubKey` can exist per transaction.
    - **Branch digest asymmetry:** As with the signing pipeline, DSP v2 validators verify Hybrid spenders against `M = SHA256(hyb_agg_digest)` (both Schnorr and PQ legs) and Escape spenders against `hyb_agg_digest` directly.

### Multi-Input Fan-In Benchmark (`BCH_2026_05` Standard Relay)

Measured in [templates/hybrid-schnorr-slhdsa-128s-agg.template.test.mjs](templates/hybrid-schnorr-slhdsa-128s-agg.template.test.mjs) across BCH-only `P2SH32` inputs (`231B` `redeemScript`, 1 `P2SH32` output) using real `prevout_0`, `tx_builder`, `hybrid_cds_prefix`, and 64B Schnorr `OP_CHECKDATASIGVERIFY` (with exact VM-measured `verifier_body` size deltas), projecting SLH-DSA-128s averages at `L = 10,000B` (`opCostLimit = 8,032,800`, `hashLimit = 5,020`, `slhdsa_cds_body` avg `~6,960,000` `opCost` / `4,316` hash iters = `576` fixed + `3,740` avg WOTS+, WOTS+ sigma `~127k` `opCost` / `~159` hash iters):

| Inputs (N) | Wrapper opCost | Wrapper Hash Iters | Follower opCost / Hash | Est. SLH TX Size | Proj. SLH Avg opCost | opCost Headroom | Proj. SLH Avg Hash | Hash Headroom |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 105,141 | 38 | 0 / 0 | ~10.1 KB | 7,065,141 | +967,659 | 4,354 | +666 |
| 10 | 191,222 | 50 | 27,260 / 5 | ~12.6 KB | 7,151,222 | +881,578 | 4,366 | +654 |
| 23 | 332,978 | 66 | 27,260 / 5 | ~16.2 KB | 7,292,978 | +739,822 | 4,382 | +638 |
| 24 | 346,039 | 69 | 27,260 / 5 | ~16.4 KB | 7,306,039 | +726,761 | 4,385 | +635 |
| 50 | 613,207 | 104 | 27,260 / 5 | ~23.6 KB | 7,573,207 | +459,593 | 4,420 | +600 |
| 75 | 872,858 | 137 | 27,260 / 5 | ~30.5 KB | 7,832,858 | +199,942 | 4,453 | +567 |
| 90 | 1,027,898 | 157 | 27,260 / 5 | ~34.7 KB | 7,987,898 | +44,902 | 4,473 | +547 |
| 100 | 1,132,430 | 172 | 27,260 / 5 | ~37.4 KB | 8,092,430 | -59,630 | 4,488 | +532 |

With SLH-DSA-128s, `opCost` (rather than `hashDigestIterations` or 100 KB TX size) sets the fan-in ceiling: **75 inputs** consolidate comfortably on the Hybrid path with `~200k` `opCost` headroom (~94% first-try pass rate before `opt_rand` reroll), and **90–95+ inputs** succeed with hedged `opt_rand` rerolls (`1–3` tries). On the Escape path (zero `OP_CHECKDATASIGVERIFY`, no `hybrid_cds_prefix`), `wrapperOpCost` drops by `54,650` (`818,208` at `N = 75`, `+254,592` headroom), adding ~5 extra inputs of fan-in capacity. Lower-`opCost` PQ plug-ins scale linearly past 200+ inputs (~65 KB TX size).

*(Token-bearing inputs—which invoke `tok_in_prefix`, hash `comm`, and emit `114B` records that flush `SHA256-S16` ~2.8x more often—or transactions with many outputs add extra `opCost` per input/output and reduce this SLH-DSA fan-in ceiling proportionally.)*

### Canonical Aggregating Module Registry and Reserved Function IDs

PQ plug-ins plugged into `plugin_main_pq_cds_body` or `plugin_esc_pq_cds_body` must avoid the wrapper's five 1-byte reserved function IDs **`<1>..<5>`** (`0x01` branch CDS body, `0x02` `tx_builder`, `0x03` `s16_flush`, `0x04` `tok_in_prefix`, `0x05` `tok_out_prefix`) and use a dedicated multi-byte namespace (such as `'SLH' || byte`).

| Module | Size | Canonical SHA-256 | Role |
| --- | --- | --- | --- |
| hybrid_cds_prefix | 42B | 0xeaa3469ae590ac6e82f8547ce9e8157b93d4894d182b280671762c05650b41d2 | Zero-OP_CHECKSIG (4 -> 3) CDS prefix; both legs sign SHA256(msg) |
| s16_flush | 11B | 0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c | Fn <3>: SHA256-S16 1,015B block flush helper |
| tok_in_prefix | 32B | 0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f | Fn <4>: 114B token prevout prefix builder |
| tok_out_prefix | 30B | 0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e | Fn <5>: 114B token output prefix builder |
| tx_builder | 317B | 0x9580fcfdb55bd446e63cc528390b3fdb165f6051dccd61f5bdfbdd4328e2d9c4 | Fn <2>: 3-stream SHA256-S16 'HYB-AGG\x01' commitment + <320B guard |
| verifier_body (agg CDS) | 656B | 0x031db1f661fdd56d13be449fdae0375df60a11a5b937f3ba8460b6bd17453df1 | Lazy-loaded 1-shot (3 -> 1): <0x08> \|\| hybrid_cds_prefix \|\| slhdsa_cds_body |
| slhdsa_cds_body | 613B | 0x8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37 | Shared unchanged from the main Canonical Module Registry |

### Aggregating Signer Obligations

1. **Enforce the CashTokens introspection refusal rule on *both* Hybrid and Escape spends** (identical to the rule stated under [`escape_builder`](#full-transaction-migration-escape-builder-escape_builder-118b-hyb-migx02)).
2. **Choose `tx_flags`:** Use `0x00` for single-input spends; use `0x01` only when consolidating multiple UTXOs of the same `scriptPubKey` under a single designated `leader_idx`, unlocking every other same-`scriptPubKey` input with `[pushNum(leader_idx), <2>, pushBytes(redeem)]`.
3. **Sign the exact branch digest:** Compute `hyb_agg_digest` (`164B` preimage). On the **Hybrid** branch (`<1>`), compute `M = SHA256(hyb_agg_digest)`, sign `M` with both 64B BCH Schnorr (`secp_sig`) and FIPS 205 Pure SLH-DSA-SHA2-128s (`slhdsa_sig`), and pack `compound_sig = 0x40 || secp_sig || slhdsa_sig` (no `ht` byte). On the **Escape** branch (`<0>`), sign `hyb_agg_digest` directly with `esc_sk`.
4. **Local VM evaluation:** Evaluate the leader input against `BCH_2026_05` standard relay limits before broadcast; at high fan-in (`N >= 70`), re-sign with fresh `opt_rand` if WOTS+ pushes `opCost` above `8,032,800`.

## Revisions

**Revision 3.1**
- Added [Appendix C](#appendix-c--standalone-high-fan-in-aggregating-receiver-vault-hyb-aggx01): standalone `231B` 3-way `P2SH32` high-fan-in aggregating receiver vault (`'HYB-AGG\x01'`) with zero `OP_CHECKSIG` across all paths, `42B` `hybrid_cds_prefix`, `317B` 3-stream `SHA256-S16` `tx_builder`, sole-leader `<320B` uniqueness guard, opt-in `~276B` follower aggregation (~75–90+ SLH-DSA inputs per standard transaction), canonical module digests, `.check.mjs` verifier, and VM test/benchmark suite.
- Added [Production Deployments and Formal Verification](#production-deployments-and-formal-verification) referencing [PQVault](https://pqvault.cash) (`rev3.0` mainnet deployment with Lean 4, Z3 SMT, and BCHN C++20 differential verification).

**Revision 3.0** (tags: [Gitlab](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0), [Github](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0))
- Introduced the universal, scheme-agnostic `317B` `P2SH32` wrapper (`305B` without filler checks) with parameterized `P2SH32`/`P2SH20` self-pinning (`param_p2sh_self_pin`), strict `{0, 1}` branch routing (`OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF`), `P2PKH32` (`OP_HASH256`) key authentication, and MAST lazy loading (`'HYB-CDS'`, `'ESC-BLD'`, `'ESC-CDS'`) on both branches.
- Added the hidden `118B` `'HYB-MIG\x02'` full-transaction migration escape builder with zero `OP_CHECKSIG` calls (surviving standalone `secp256k1` deprecation under draft CHIP-2026-12), independent escape key/plug-in commitments (surviving primary-PQ cryptanalysis), and explicit `curr_txhash || LE5(curr_vout)` for O(1) post-quantum escape DSProofs.
- Generalized `hybrid_prefix` (`56B`) to take any 1-byte CHIP-2026-06 PQ scheme tag and enforce `len(pq_sig) >= 1` under strict `NULLFAIL` without hardcoding PQ lengths.
- Factored the SLH-DSA plug-in into stack-neutral `slhdsa_init` (`294B`) and reusable `(3 -> 1)` `slhdsa_cds_core` (`319B`), removing `v2`'s `init` boolean (`slhdsa_cds_body` = `613B`; inline `verifier_body` = `670B`; digests in [Canonical Module Registry](#canonical-module-registry)).
- Reduced filler from `1,024B` to `800B` while increasing the hybrid WOTS+ hash budget (`4,288` vs. `4,272` iterations), added a blank wrapper template, replaced `check-metrics.mjs` with per-template `.check.mjs` verifiers, and verified both spend paths on mainnet ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732) and [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)).

**Revision 2.0**
- Factored `verifier_body` (`676B`, `SHA256 = 0xf6cf2294...c8e0`) into `hybrid_prefix` (`61B`) + standalone-reusable `slhdsa_cds_body` (`615B`, `SHA256 = 0xbc31404b...b9a7`), with mainnet spend vector [`v2` TX `db797e72...4da9`](https://bchexplorer.cash/tx/db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9).
- Adopted `(4 -> 1)` strict-`NULLFAIL` interface with `init` boolean, `'SLH'` namespace (`0x534c4800..0x534c4811`), and ~233k `opCost` hot-loop optimizations.

**Revision 1.2**
- Clarified single-execution-per-input behavior of `v1`'s `verifier_body` under `OP_DEFINE`.

**Revision 1.1**
- Docs and tooling polish (BCHN DSProof alignment, MAST `scriptCode` scoping, draft CHIP-2026-12 notes, tightened Appendix A QROM bounds).

**Revision 1**
- Initial public specification of the standardized 4-part `P2SH32` hybrid `Schnorr-secp256k1 + SLH-DSA-SHA2-128s` verifier ([`v1` mainnet TX `d6566a2f...e341`](https://bchexplorer.cash/tx/d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341)), 639-byte `verifier_body` (`0x505100..0x505111`, `SHA256 = 0x9103374c...fb1a`), non-malleable `input_0` budget padding, and formal CS + CDS soundness proof.

## License

[MIT No Attribution](https://opensource.org/license/mit-0/).

## Acknowledgments

This work builds directly on `mainnet_pat`'s pioneering first mainnet SPHINCS+ verifier for Bitcoin Cash—which proved that FIPS 205 verification fits inside `BCH_2026_05` Script—and on `CHIP-2026-06: Post-Quantum and Hybrid Signatures`'s compound wire format and scheme analysis. Thanks to the Bitcoin Cash VM upgrade authors for targeted VM limits, BigInt arithmetic, bounded loops, functions, bitwise operations, and P2S standardness, without which pure-Script post-quantum verification would remain impossible.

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
14. bitcoincashautist: [CHIP-2026-12: Quantum-Resistant Bitcoin Cash: A Challenge-Based Transition Protocol](https://gitlab.com/0353F40E/pqcm) (2026)
15. Zander, T., imaginary_username: [Double Spend Proofs (`dsproof-beta`)](https://upgradespecs.bitcoincashnode.org/dsproof/) (2020)
16. mainnet_pat: [PQVault — Production Hybrid PQ Wallet and Formal Verification Guide](https://pqvault.cash/docs/formal-verification) ([Release Announcement](https://bitcoincashresearch.org/t/universal-hybrid-post-quantum-wrapper-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) (2026)
