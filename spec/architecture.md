# Universal Post-Quantum Vault v7.0 — Architecture Specification

Status: Specification Freeze (v7.0, pending external verification)
Target VM: BCH_2026_05 (Bitcoin Cash May 2025 & May 2026 Upgrades)
Canonical Manifest: ../templates/v7-bytecode-manifest.json

## 1. Scope and Design Separation

Universal Post-Quantum Vault v7.0 decomposes custody into three strictly separated script layers so that dormant UTXOs commit to authorization policy at funding time while deferring transaction-binding mechanics to spend time:

| Layer | Module Family | Commitment Time | Responsibility |
| --- | --- | --- | --- |
| Layer 1 | prevout_a / b / c / ms | Funding time | 62-byte P2SH redeem-script template, router hash verification, and cross-input follower aggregation |
| Layer 2 | router_a / b / c / ms | Funding time | Policy topology, public-key and verifier commitments, and 69-byte outpoint-pinned message authentication |
| Layer 3 | spend_script | Spend time | Transaction sighash binding (Mode 1 or Mode 2), VM budget filler sizing, and optional witness pins |

## 2. Virtual Machine Prerequisites (BCH_2026_05)

All v7.0 scripts execute under standard `BCH_2026_05` relay and consensus rules without additional protocol changes:

- `CHIP-2021-05` (Targeted VM Limits, 2025): 10,000-byte stack element cap; input-length-scaled budgets `opCostLimit = (L + 41) * 800`, `hashLimit = floor((L + 41) / 2)`, and `sigChecksLimit = floor((L + 41) / 43)` where `L = len(unlockingBytecode)`.
- `CHIP-2024-07` (High-Precision Arithmetic, 2025): BigInt ScriptNums for 168-bit FORS and 140-bit WOTS+ integer packing.
- `CHIP-2021-05` (Bounded Loops, 2026): `OP_BEGIN ... OP_UNTIL` for Layer 1 follower checks, SHA256-S16 streaming, SLH-DSA verification, and MMR walks.
- `CHIP-2025-05` (Functions, 2026): `OP_DEFINE` and `OP_INVOKE` for lazy-loaded routers, verifiers, spend scripts, and SLH-DSA dispatch.
- `CHIP-2025-05` (Bitwise Operations, 2026): `OP_RSHIFTBIN`, `OP_LSHIFTNUM`, and `OP_RSHIFTNUM` alongside `OP_AND`.
- `CHIP-2024-12` (Pay to Script / Standardness, 2026): 10,000-byte standard unlocking bytecode limit.

## 3. Layer 1 — Outer Redeem-Script Template (`prevout_*`, 62 Bytes)

Every v7.0 profile (Profiles A, B, C, and MMR Multisig) uses the identical 62-byte redeem-script structure parameterized solely by a 32-byte `leader_router_hash`:

```text
// Follower entry (depth == 1): [leader_idx]
// Leader entry   (depth > 1):  [...router_args..., leader_router]
OP_DEPTH OP_1SUB OP_IF
  OP_DUP OP_SHA256 <leader_router_hash (32B)> OP_EQUALVERIFY
  <0> OP_DEFINE <0> OP_INVOKE
OP_ELSE
  OP_INPUTINDEX
  OP_BEGIN
    OP_DUP OP_UTXOBYTECODE OP_TOALTSTACK
    OP_INPUTSEQUENCENUMBER <24> OP_RSHIFTNUM <16> OP_MOD <10> OP_NUMEQUAL
  OP_UNTIL
  OP_FROMALTSTACK OP_FROMALTSTACK OP_EQUAL
OP_ENDIF
```

### 3.1. Exact Byte Layout and Locking Types

- Fixed 6-byte prefix: `0x748c6376a820` (`OP_DEPTH OP_1SUB OP_IF OP_DUP OP_SHA256 OP_PUSHBYTES_32`).
- Parameterized 32-byte router commitment: `SHA256(leader_router)`.
- Fixed 24-byte suffix: `0x880089008a67c06576c76bcb01188e60975a9c666c6c8768`.
- Default locking script: `P2SH32` (`0xaa20 || SHA256(SHA256(prevout_*)) || 0x87`, 35 bytes).
- Legacy sole-owner option: `P2SH20` (`0xa914 || RIPEMD160(SHA256(prevout_*)) || 0x87`, 23 bytes) with zero redeem-script changes. Multi-party deployments MUST use `P2SH32` unless created via an interactive commit-reveal ceremony.

### 3.2. `nSequence` Nibble-6 Follower Semantics

1. Structural eligibility: Layer 1 treats input `k` as an aggregation-enabled leader iff bits `27..24` (nibble 6) of `k`'s `nSequence` equal `0xA` (`(nSequence >> 24) & 0x0f == 0x0a`).
2. Acyclicity (max delegation depth = 1): On `OP_ELSE` (`depth == 1`, stack `[leader_idx]`), Iteration 1 inspects `OP_INPUTINDEX` (`self`), pushes `UTXOBYTECODE(self)` to the altstack, and repeats iff `self` does NOT carry nibble `0xA`. Iteration 2 inspects `leader_idx`, pushes `UTXOBYTECODE(leader_idx)` to the altstack, and exits iff `leader_idx` DOES carry nibble `0xA`. `OP_FROMALTSTACK OP_FROMALTSTACK OP_EQUAL` then enforces identical `lockingBytecode` and leaves an empty altstack.
    - Self-delegation (`leader_idx == self`) and follower-to-follower chains are impossible because no input can satisfy both `== 0xA` and `!= 0xA`.
    - If `self` carries `0xA` on the follower branch, Iteration 1 exits with only one altstack item and the second `OP_FROMALTSTACK` aborts immediately.
    - If `leader_idx` lacks `0xA`, Iteration 3 underflows `OP_DUP` and aborts.
3. Authenticated intent: Layer 1 enforces structural eligibility; Layer 2/Layer 3 transaction commitments authenticate `nSequence` so an attacker cannot flip a non-aggregating spend into an aggregating leader.
4. BIP 68 / `OP_CSV` compatibility: Bits `30..23` of `nSequence` are unmasked under BIP 68 and BIP 112 (`(1 << 22) | 0x0000ffff`). Canonical aggregating sequence values are `0xfaffffff` (relative locktime disabled), `0x0a00xxxx` (block-based BIP 68), and `0x0a40xxxx` (time-based BIP 68). Setting any input's `nSequence != 0xffffffff` activates consensus `nLockTime` enforcement on the transaction. Under `CHIP-2025-03` (Faster Blocks), bits `27..24` remain unmasked and unaffected, while the lower 16 bits of `0x0a00xxxx` represent 600-tick relative spans (`xxxx * 600` ticks) rather than raw block counts.
5. Execution cost: Every follower unlock `[pushNum(leader_idx), pushBytes(prevout_*)]` is 64 bytes for `0 <= leader_idx <= 16` (105 bytes serialized wire input) and executes in a constant `5,376` `opCost` and `3` hash digest iterations.

## 4. Layer 2 — Authorization Routers (`Fn <0>`)

Single-owner routers execute at zero net altstack usage, commit to verifier/key pairs via the two-component leaf hash

```text
bh = SHA256(SHA256(cds_body) || SHA256(pk))
```

and authenticate the fixed 69-byte outpoint-pinned message

```text
msg_69B = SHA256(spend_script) (32B) || curr_txhash (32B) || LE5(curr_vout) (5B)
```

where `curr_txhash` is the byte order returned by `OP_OUTPOINTTXHASH` (internal little-endian wire order) and `LE5(curr_vout)` is `<5> OP_NUM2BIN` over `OP_OUTPOINTINDEX`. Verification `<1> OP_INVOKE OP_VERIFY` MUST complete strictly before `<2> OP_INVOKE` executes `spend_script`. All single-owner routers push a trailing `<1>` so consensus `CLEANSTACK` requires `spend_script` to exit with an empty main stack `[]`.

### 4.1. Profile A (`router_a`, 105 Bytes) — `secp0 OR scheme1`

- Classical main branch (`sel = <1>`): `[secp_sig_ht, secp_pk, <1>]`. Enforces `{0, 1}` selector via `OP_DUP OP_SIZE OP_EQUALVERIFY`, checks `SHA256(secp_pk) == param_secp_pk_hash`, and runs `OP_CHECKSIGVERIFY` with `scriptCode = router_a`.
- Concealed PQ escape branch (`sel = <0>`): `[...spend_args..., esc_sig, esc_pk, spend_script, esc_cds_body, <0>]`. Verifies `SHA256(SHA256(esc_cds_body) || SHA256(esc_pk)) == param_esc_branch_hash` without revealing `secp_pk`, authenticates `msg_69B` via `esc_cds_body`, and invokes `spend_script`.

### 4.2. Profile B (`router_b`, 69 Bytes) — Branchless `scheme0 OR scheme1`

- Entry stack: `[...spend_args..., sig, pk, spend_script, sel, sibling_hash, cds_body]`.
- Uses `OP_ROT OP_DUP OP_SIZE OP_EQUALVERIFY OP_ROLL` to restrict `sel` to `{0, 1}` and conditionally order `(main_bh, esc_bh)` without `OP_IF`:
    - Primary branch (`sel = <1>`): `sibling_hash = esc_bh`, verifying `SHA256(computed_bh || esc_bh) == param_b_root`.
    - Escape branch (`sel = <0>`): `sibling_hash = main_bh`, verifying `SHA256(main_bh || computed_bh) == param_b_root`.

### 4.3. Profile C (`router_c`, 62 Bytes) — Single-Branch `scheme0`

- Entry stack: `[...spend_args..., sig, pk, spend_script, cds_body]`.
- Verifies `SHA256(SHA256(cds_body) || SHA256(pk)) == param_c_branch_hash`, authenticates `msg_69B`, and invokes `spend_script`. Router size is constant (62 bytes) for any `pk` and `cds_body` within VM element and witness size limits.

### 4.4. Profile MMR (`router_ms`, 144–146 Bytes)

Specified normatively in `spec/mmr-multisig.md`.

## 5. Layer 3 — Spend-Time Transaction Binding (`spend_script`, `Fn <2>`)

### 5.1. Mode 1 — Shared-Signature Native Sighash Gadget (`cs_cds_sighash`, 12 Bytes, `Fn <3>`)

```text
// Stack entry: [secp_tx_sig (64B), mid (32B), ht (1B), secp_pk (33B)] -> []
<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY
<2> OP_ROLL OP_CAT
OP_OVER OP_CHECKSIGVERIFY
OP_CHECKDATASIGVERIFY
```

`spend_script_cs_cds` verifies non-malleable VM budget filler `<0> <F> OP_NUM2BIN OP_EQUALVERIFY` (when `F > 0`), pushes `<mid (32B)>`, `<ht (1B)>`, and `<secp_pk (33B)>` (a fresh throwaway ephemeral public key `P_eph` across all profiles—including Profile B Hybrid, where persistent `secp_pk` is already verified in Layer 2—locking Mode 1 target count to `q = 1`), defines `cs_cds_sighash` at `Fn <3>`, and invokes `<3>`.

Because `OP_CHECKSIGVERIFY` evaluates inside `Fn <3>`, `activeBytecode` (`scriptCode`) is always the constant 12-byte `cs_cds_sighash`, avoiding hash circularity and yielding constant leader Script execution cost with respect to follower count (while serialized transaction size and native sighash preimage hashing remain linear in transaction size).

### 5.2. Mode 2 — Zero-`OP_CHECKSIG` Introspection Digest (`sighash_builder`, 270 Bytes)

```text
<0> <F> OP_NUM2BIN OP_EQUALVERIFY
sighash_builder
<sighash_digest (32B)> OP_EQUALVERIFY
```

Specified normatively in `spec/sighash-v5.md`. Executes zero elliptic-curve operations and scales linearly in leader Script cost with input and output count.

### 5.3. Forward Upgrade Path

- `CHIP-2026-06_OSH` (`OP_SIGHASH`): Already-funded dormant v7.0 UTXOs can replace `cs_cds_sighash` or `sighash_builder` inside `spend_script` at spend time with native `OP_SIGHASH` opcodes once activated, requiring zero UTXO migration.
- `CHIP-2026-06_PQGS`: Newly created vaults keep the exact same Layer 1 shell, Layer 2 routers, Layer 3 `spend_script`s, and `33B`/`66B` `0x08`-tagged public-key encodings—replacing the `604B` `hybrid_cds` Script body with a 1-byte native `OP_CHECKDATASIG` (`0xba`) opcode and `F = 0` (signing `SHA256(msg_69B)` on both legs per `CHIP-2026-06_PQGS` §3, which is Pure SLH-DSA over a 32-byte digest rather than FIPS 205 HashSLH-DSA Algorithms 24/25; standalone atomic `0x08` keys adopt `0xba` once permitted by a future policy relaxation). **Lookalike-wire warning:** Because `rev7.0` Script `hybrid_cds` and proposed native `CHIP-2026-06_PQGS` `OP_CHECKDATASIG` share identical `66B` `compound_pk` and `7,921B` `compound_sig` layouts while hashing the SLH-DSA leg differently (raw `msg_69B` vs. `SHA256(msg_69B)`) and differing in empty-signature/tag error precedence, wallets MUST select signing behavior strictly from the committed verifier digest / manifest record—never from public-key or signature byte shapes alone.

## 6. Cryptographic Plug-In Interface and Function Namespace

Every `cds_body` registered at `Fn <1>` MUST satisfy five invariants:

1. Arity `(3 -> 1)`: consumes `[sig, msg, pk]` and leaves `[valid (bool)]` without disturbing deeper stack items.
2. Strict `NULLFAIL` ordering: checks `len(sig) == 0` BEFORE validating `pk` length; returns `<0>` iff `len(sig) == 0` and aborts execution on any non-empty invalid signature, malformed key, or length mismatch.
3. Internal scheme-tag and length checks: validates its own leading `CHIP-2026-06_PQGS` scheme type byte (e.g., `0x08`) and exact expected `sig` and `pk` byte lengths on the non-empty branch.
4. Altstack hygiene: leaves the altstack identical to its pre-call state on every non-aborting path.
5. Function table isolation: MUST NOT define function IDs `<0>..<5>` (`0x`, `0x01..0x05`).

### 6.1. Reserved Function Table

| Function ID | Hex | Owner | Stack Contract | Purpose |
| --- | --- | --- | --- | --- |
| <0> | 0x | prevout_* | [...args...] -> [<1>] (or [N]) | Layer 2 authorization router |
| <1> | 0x01 | router_a / b / c | [sig, msg_69B, pk] -> [valid] | Branch CheckDataSig verifier |
| <2> | 0x02 | router_a / b / c | [...spend_args...] -> [] | Authenticated Layer 3 spend_script |
| <3> | 0x03 | spend_script | Mode 1: [sig, mid, ht, pk] -> [] / Mode 2: [buf] -> [buf'] | cs_cds_sighash OR s16_flush |
| <4> | 0x04 | sighash_builder | [i, cat] -> [i, prefix_82B] | Token-bearing prevout prefix |
| <5> | 0x05 | sighash_builder | [j, cat] -> [j, prefix_82B] | Token-bearing output prefix |
| 'SLH', 'SLH'\|\|0x01..0f | 0x534c48, 0x534c4801..0f | slhdsa_init | [adrs_prefix, x] -> [x_15] | Synthesized WOTS+ hash chains (d = 0..15) |
| 'SLH'\|\|0x10 | 0x534c4810 | slhdsa_init | [adrs, auth, idx, node] -> [root] | FORS and XMSS Merkle path walker (48B) |
| 'SLH'\|\|0x11 | 0x534c4811 | slhdsa_init | [lt_adrs, kp, sig, msg] -> [pk] | WOTS+ checksum and 35-chain recovery (121B) |

### 6.2. Reference FIPS 205 SLH-DSA-SHA2-128s and Hybrid Modules

- `hybrid_cds_prefix` (29B): Scheme-agnostic `(3 -> 3)` zero-`OP_CHECKSIG` adapter `[compound_sig, msg, compound_pk] -> [pq_sig, msg, tagged_pq_pk]`. Splits `compound_pk = secp_pk (33B) || tagged_pq_pk`, requires `compound_sig = 0x40 || secp_cds_sig (64B) || pq_sig (>= 1B)`, runs `OP_CHECKDATASIGVERIFY` over `(secp_cds_sig, msg, secp_pk)`, and forwards unhashed `msg` and `tagged_pq_pk` to the PQ verifier.
- `slhdsa_cds` (575B = `slhdsa_init` 253B + `slhdsa_cds_core` 322B): Implements FIPS 205 Pure `SLH-DSA-SHA2-128s` (`ctx = ""`, `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `w = 16`, `m = 30`; `tagged_pk = 33B = 0x08 || PK.seed (16B) || PK.root (16B)`, `sig = 7,856B`). Enforces exact `33B` length and leading `0x08` registry tag after the empty-signature `NULLFAIL` check. On `msg_69B`, the inner `H_msg` preimage `R (16B) || PK.seed (16B) || PK.root (16B) || 0x0000 (2B) || msg (69B)` is 119 bytes, fitting inside two 64-byte SHA-256 blocks.
- `hybrid_cds` (604B): `hybrid_cds_prefix || slhdsa_cds`.

## 7. Canonical Module Digests and Pattern Fingerprints

All parameter-free modules are pinned by exact bytecode length and SHA-256 in `templates/v7-bytecode-manifest.json` and verified via `scripts/check-bytecode.mjs`:

| Module | Bytes | SHA-256 of Bytecode |
| --- | --- | --- |
| cs_cds_sighash | 12 | 0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097 |
| hybrid_cds_prefix | 29 | 0xe675fe641b4d57d1ea77a6b264784e8a7a735b317cf82d1afb42fbcaad9ecce9 |
| s16_flush | 11 | 0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c |
| tok_in_prefix | 32 | 0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f |
| tok_out_prefix | 30 | 0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e |
| sighash_builder | 270 | 0x248f0deb8fec9fbf8c8fac8fe5027d62eaf523ea844e74b832124c5fb653ac67 |
| slhdsa_init | 253 | 0xef8bbab580a66adcab9895077ae96d2d56347ec4681f2d07e607307b47d959b8 |
| slhdsa_cds_core | 322 | 0x218e24e26fab0e1694671da24d78643eebc0b4d788d4f4145a6c2d21beb63ce2 |
| slhdsa_cds | 575 | 0xea3ca149b65e56d90a817748c3429614ff8216a403401c1aebcbf5c8b8456d76 |
| hybrid_cds | 604 | 0x9553cd18b8b4e15302b720078451de2391e48a4b119c23e141a8bdc6ea54e5e3 |
| ms_witness_pin | 3 | 0xaea49c36e618ff805098f2a55b16bae7d6f8ff16088fe1cf31410585c250001a |

Normalized push-stripped pattern fingerprints (`src/bytecode-fingerprint.mjs`) are for indexer/RPC classification only and MUST NOT be used as consensus or double-spend-proof security checks in place of exact prefix/suffix and hash verification.
