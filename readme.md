# Universal Post-Quantum Vault Architecture and SLH-DSA-SHA2-128s Verifier in Bitcoin Cash Script

    Author: bitcoincashautist, mainnet_pat
    Last Edit Date: 2026-12-13 (revision 5.0)

**Abstract.** Post-quantum (PQ) signatures on Bitcoin-derived networks are widely assumed to require a consensus hard fork. While native proposals such as `CHIP-2026-06` offer the cleanest long-term path, Bitcoin Cash's May 2025 and May 2026 VM upgrades make a complete, high-fan-in PQ vault architecture executable in pure Script today with no consensus changes.

We specify a 3-layer vault architecture anchored by an immutable `62B` `P2SH` outer shell (`P2SH32` default for 128-bit classical/PQ commitment security, or zero-script-change `P2SH20` for sole-owner legacy compatibility). The shell hides a pluggable `leader_router` behind a single 32-byte `SHA256` commitment and enables `64B` (`105B`-wire, constant `5,376` `opCost`) cross-input followers—smaller than both `P2PKH` (`~141B` wire) and Quantumroot (`112B` wire)—opted in natively via `nSequence` nibble 6 (`bits 27..24 == 0xA`), which is automatically signed by every BIP143 sighash flag and `sighash_builder` while remaining 100% compatible with BIP68 / `OP_CHECKSEQUENCEVERIFY`. Four standardized, standalone-usable profiles share this exact shell in natural deployment order: **Profile A** (`105B`, `secp0 OR scheme1`), **Profile B** (`69B` branchless, `scheme0 OR scheme1`), **Profile C** (`62B` fixed-size, `scheme0`), and **MMR Multisig** (`135B`, scheme-agnostic `M`-of-`N` and weighted multisig, Appendix D).

Every CDS leg commits to `(cds_body, pk)` via a single-`SHA256` mini-Merkle leaf `bh = SHA256(SHA256(cds_body) || SHA256(pk))` and authenticates the fixed 69-byte message `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` (fitting FIPS 205 Pure SLH-DSA-SHA2-128s `H_msg` in 2 SHA-256 blocks for any `spend_script` up to `10,000B` and pinning every signature to one UTXO outpoint against replay) before executing `spend_script`. At spend time, wallets choose between two unified Layer 3 modes: a `12B` `cs_cds_sighash` gadget providing O(1) `SIGHASH_UTXOS` commitments with provable 128-bit QROM binding—even on Pure-PQ Profile C via a throwaway ephemeral keypair—scaling to **~855–860 SLH-DSA-128s inputs per 100 KB TX**, or a `299B` zero-`OP_CHECKSIG` `SHA256-S16` `sighash_builder` (`'PQV-SH\x05\x00'`) consolidating **~75–100+ pure-PQ inputs** if standalone `secp256k1` is ever deprecated.

**Keywords:** Blockchain, Post-Quantum Cryptography, SLH-DSA, SPHINCS+, Hybrid Signatures, Schnorr, Cross-Input Aggregation, Merkle Mountain Range, Multisig, MAST, DSProofs, Bitcoin Cash Script.

[*(link to discussion)*](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745)

## Introduction and Design Principles

Bitcoin Cash secures funds with `secp256k1`, whose discrete-logarithm assumption falls to Shor's algorithm on a fault-tolerant quantum computer[\[1\]](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf). Consensus proposals such as `CHIP-2026-06`[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) add native PQ/hybrid opcodes, but vaults and treasuries needing immediate quantum resistance require a mainnet-deployable Script construction that scales past single-input sweeps and survives future `secp256k1` deprecation.

Stateless hash-based schemes such as FIPS 205 SLH-DSA / SPHINCS+[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) require ~2,100 SHA-256 invocations per spend, and a `~9.8 KB` unlock caps naive consolidations at 10 inputs per 100 KB TX. Bitcoin Cash's May 2025 and May 2026 VM upgrades ([Dependencies](#dependencies)) lifted those barriers, our `rev3.0` `317B` wrapper proved both hybrid and pure-PQ escape paths live on mainnet and in production via [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7), and `rev4.1` proved all six single-owner aggregated paths live on mainnet.

Revision 5.0 refines that 3-layer separation so Layer 1 imposes **zero stack or ABI requirements** on Layers 2 and 3:

1. **Layer 1 (`prevout_*`, `62B` immutable aggregation wrapper) — Aggregation and Policy Hiding:** Commits to a single 32-byte `leader_router_hash` (`Fn <0>`) and handles same-`scriptPubKey` followers inline in `64B` (`105B` wire, constant `5,376` `opCost`). Aggregation is opted in via `nSequence` nibble 6 (`bits 27..24 == 0xA`), which is automatically committed by every transaction signer and remains 100% BIP68 / `OP_CHECKSEQUENCEVERIFY` compatible. Keys, PQ schemes, branch topology, and spend logic stay completely hidden at rest.
2. **Layer 2 (`router_*`, `62B`–`135B` pluggable, standalone-usable authorization) — Keys, Verifiers, and Policy Only:** Commits via single-`SHA256` mini-Merkle leaves `bh = SHA256(SHA256(cds_body) || SHA256(pk))` (Profiles A/B/C) or an MMR accumulator of `N` co-signer `scriptPubKey`s (`router_ms`). Every CDS leg authenticates fixed 69-byte `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` before executing `spend_script`, then leaves trailing `<1>` for strict `CLEANSTACK`. Every Layer 2 router also works standalone as a direct `P2SH32`/`P2SH20` `redeemScript` without Layer 1 when aggregation is not needed.
3. **Layer 3 (`spend_script`, chosen at spend time) — Offline-Upgradeable Sighash Binding:** Transaction commitments (`cs_cds_sighash` or `sighash_builder`), sighash flags, VM-budget filler length `F`, and future opcodes (such as `OP_SIGHASH` or new consensus UTXO fields) are decided at spend time without moving dormant UTXOs.

**Fixed 69-Byte CDS Message Invariant.** Every Layer 2 CDS leg signs `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` (`69B`), while `hybrid_cds_prefix` and `slhdsa_cds_body` themselves remain arbitrary-length raw-message plug-ins (up to `9,950B`). Hashing `spend_script` once inside Layer 2 gives three practical advantages: (i) `slhdsa_cds_core`'s randomized `H_msg` inner preimage is exactly `119B` (`2` SHA-256 blocks, O(1)) for any `spend_script` up to `10,000B`, never risking stack-element overflows in future PQ plug-ins; (ii) Profile B Hybrid hashes `spend_script` once instead of twice; and (iii) hardware/offline signers always sign a fixed 69-byte payload. For solo spends ($|S_1| = 1$), `SHA256(spend_script)` retains full 128-bit Grover second-preimage resistance; for interactive multi-party spends, its collision bound already matches the unkeyed SHA-256 transaction sighashes in Layer 3.

## Profile Selection, Adoption Lifecycle, and Dependencies

### Vault Profile Matrix

All four standardized profiles share the exact same `62B` outer shell ([Canonical Module Registry](#canonical-module-registry)) and `64B` (`105B`-wire) follower format, differing only in their MASTed `leader_router` (ordered by expected deployment lifecycle):

| Profile | Policy | Router Size | At-Rest Key Privacy | Typical Leader Unlock | Max Inputs / 100 KB TX | Best Fit |
| --- | --- | --- | --- | --- | --- | --- |
| Profile A | secp0 OR scheme1 | 105B | Both keys & escape scheme hashed | 271B (314B wire, classical) | ~949 (classical) / ~860 (Mode 1 eph) / ~75-100+ (Mode 2) | Cheapest daily quantum insurance until Q-Day (strict non-reuse; beats P2PKH at N >= 6) |
| Profile B | scheme0 OR scheme1 | 69B (branchless) | 2-leaf Merkle root (2 schemes, PQ-agile) | 9,778B (F=800, Hybrid cs_cds_sighash) | ~859 (Mode 1) / ~75-100+ (Mode 2) | Reusable-address & early-implementation hybrid hedge + hidden cold backup |
| Profile C | scheme0 | 62B (fixed-size) | Single branch hash (0 secp keys at rest) | 9,596B (F=800, eph cs_cds_sighash) | ~861 (Mode 1) / ~75-100+ (Mode 2) | Minimalist pure-PQ endgame (scheme-agnostic key size up to 10 KB) |
| MMR Multisig | M-of-N / weighted (Appendix D) | 135B (M <= 5) | Co-signer locks hashed in MMR | 339B (2-of-3) to 9,217B (30-of-1000) | 9-10 SLH-DSA or 30+ Profile A signers + hundreds of followers | Heterogeneous / weighted PQ treasuries |

*(All four routers also work standalone as direct `P2SH32`/`P2SH20` `redeemScript`s without Layer 1 when aggregation is unneeded—e.g. a `208B` / `249B`-wire standalone Profile A classical unlock. For byte-for-byte `CHIP-2026-06 v0.2` single-signature `OP_CHECKSIG` parity, unmodified `dsproof-beta`, or inline `OP_CHECKSIG` contract composability, see `rev3.0` in [Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b).)*

### Adoption and Migration Lifecycle

Profiles **A**, **B**, and **C** form a single progressive custody lifecycle behind one immutable `62B` shell:

1. **Profile A — Cheapest Quantum Insurance (Strict Non-Reuse):** Daily spends stay classical (`271B` leader, `105B`-wire followers, zero PQ overhead) while a stateless SLH-DSA escape (`sel = <0>`)—including both `esc_pk` and `esc_cds_body`—stays hidden behind `param_esc_branch_hash` inside `router_a`. Quantum safety holds as long as `secp_pk` is never revealed: wallets must treat any classically spent Profile A address as burned (always rotating change to fresh addresses and deriving a distinct `esc_pk` per address index so `param_esc_branch_hash` revealed during classical spends never links HD addresses). At any time—or on Q-Day—unspent Profile A UTXOs escape via `sel = <0>` without exposing `secp_pk` (using Mode 1 with ephemeral `P_eph` for ~860-input fan-in while `OP_CHECKSIG` is active, or Mode 2 `sighash_builder` if `secp256k1` is deprecated).
2. **Profile B — Reusable-Address and Early-Implementation Hedge:** For addresses that must keep receiving payments after a spend (treasuries, payouts, donation addresses) or high-value cold storage during early PQ deployment, `(Schnorr AND PQ_1) OR PQ_2` keeps reused addresses quantum-safe after `compound_pk` is public while `secp256k1` hedges against bugs in early PQ signing implementations (and vice versa). Keeping the hidden `PQ_2` escape key (`esc_pk`) cold and isolated from the hot `PQ_1` signer ensures a shared signer bug cannot defeat the hybrid hedge while preserving a zero-`secp256k1` exit.
3. **Profile C — Pure-PQ Endgame:** Once PQ signers and hardware wallets mature—or post-Q-Day when `secp256k1` no longer adds security—both Profile B vaults and unspent Profile A UTXOs sweep into the simpler atomic Profile C (`62B` fixed-size router, zero `secp256k1` keys at rest, safe address reuse, and maximum Mode 2 headroom).

Because all profiles share the exact same `62B` `P2SH` outer shell and `64B` follower format, wallets support the full **A -> B -> C** migration with one address format and one aggregation path, and unspent UTXOs across all three stages remain indistinguishable on-chain.

### Comparison With CHIP-2026-06 and Quantumroot

| Property | This Spec v5.0 (BCH_2026_05) | CHIP-2026-06 v0.2 (Native)[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) | Quantumroot Preview (Schnorr + LM-OTS)[\[17\]](https://blog.bitjson.com/quantumroot/) |
| --- | --- | --- | --- |
| Consensus change required | None (deployable today) | Hard fork (tentative 2028) | None (deployable today) |
| PQ scheme & statefulness | FIPS 205 SLH-DSA-128s (100% stateless, pluggable) | Protocol scheme registry | RFC 8554 LM-OTS (strictly one-time, stateful) |
| Authority token / setup | None (single P2SH32 or P2SH20 address) | None (P2PKH / P2SH) | Requires minting & rotating CashToken authority UTXO |
| Spend-time security | Classical OR PQ (A), Hybrid AND OR PQ (B), Pure PQ (C) | Native Hybrid AND or Pure PQ | Classical Schnorr OR Pure LM-OTS |
| Same-address follower unlock | 64B (105B wire; 5,376 opCost; smaller than P2PKH) | ~7,992B per input (no aggregation) | 71B (112B wire) |
| Cross-address aggregation | No (single-address fan-in) | No | Yes (400+ unique addresses, 177B/addr) |
| Max PQ inputs / 100 KB TX | ~860 (cs_cds_sighash) / ~100 (zero-CS sighash_builder) | ~12 (P2PKH) | 800+ same-address / 400+ unique addresses |
| Offline-upgradeable TX binding | Yes (signed spend_script) | Protocol-defined sighashes | Yes (signed verification script) |
| Survives secp256k1 deprecation | Yes (all profiles via sighash_builder) | Yes (compound keys exempt) | Yes (Token Spend path) |
| Multisig & custom policies | A/B/C + M-of-N / weighted MMR multisig (Appendix D) | Native OP_CHECKSIG / OP_CHECKDATASIG | 30+ signer quantum multisig & sweep-free upgrades |

The two pure-Script designs are also complementary: locking a Quantumroot authority CashToken inside a v5.0 vault (or MMR multisig) pairs stateless SLH-DSA custody with Quantumroot's 400-address cross-address sweeps.

### Dependencies

In addition to baseline BCH features—`OP_CHECKDATASIGVERIFY`[\[11\]](https://documentation.cash/protocol/forks/op_checkdatasig.html) (2018), BCH Schnorr signatures[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) (2019), Native Introspection[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) (2022), and CashTokens/`P2SH32`[\[13\]](https://cashtokens.org/docs/spec/chip) (2023)—`v5.0` relies on six May 2025 / May 2026 VM upgrades (`BCH_2026_05`):

| Upgrade (`BCH_2026_05`) | Since | Role |
| --- | --- | --- |
| CHIP-2021-05: Targeted Virtual Machine Limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) | 2025 | 10,000-byte element limit; length-scaled hash/opCost budgets |
| CHIP-2024-07: High-Precision Arithmetic[\[5\]](https://github.com/bitjson/bch-bigint/) | 2025 | 168-bit md and 144-bit WOTS+ nibble packing |
| CHIP-2021-05: Bounded Looping Operations[\[6\]](https://github.com/bitjson/bch-loops) | 2026 | Follower loop, SHA256-S16 streams, WOTS+, FORS (14), XMSS (7), MMR walks |
| CHIP-2025-05: Function Definition and Invocation Operations[\[7\]](https://github.com/bitjson/bch-functions) | 2026 | MAST lazy loading (<0>..<5>) and SLH-DSA dispatch ('SLH'\|\|0x00..0x11) |
| CHIP-2025-05: Re-Enable Bitwise Operations[\[8\]](https://github.com/bitjson/bch-bitwise) | 2026 | OP_RSHIFTBIN and OP_LSHIFTNUM / OP_RSHIFTNUM (with 2018's OP_AND) |
| CHIP-2024-12: Pay to Script[\[9\]](https://github.com/bitjson/bch-p2s) | 2026 | Lifts 1,650-byte unlocking standardness cap to 10,000 bytes |

## Architecture: The 3-Layer Post-Quantum Vault

### Layer 1 — Immutable `62B` Aggregation Shell (`prevout_*`) and `nSequence` Opt-In

Every v5.0 vault locks funds to the exact same `62`-byte `P2SH32` `redeemScript` (32 bytes of `leader_router_hash` + 30 bytes of opcodes, fitting in a 1-byte direct push; zero altstack on the leader path, clean altstack on the follower path):

```text
// prevout_a / prevout_b / prevout_c / prevout_ms (62B, P2SH32 default or sole-owner P2SH20)
//   Follower (depth = 1): [leader_idx]  (leader.nSeq[27:24] == 0xA, self.nSeq[27:24] != 0xA)
//   Leader   (depth > 1): [...router_args..., leader_router]
OP_DEPTH OP_1SUB OP_IF
  OP_DUP OP_SHA256 <leader_router_hash> OP_EQUALVERIFY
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

- **Zero-change `P2SH20` option:** Because `prevout_*` never runs `OP_CHECKSIG` directly, legacy `P2SH` (`3...`) deposits simply set `lockingType = "p2sh20"` with zero script changes. Multi-party vaults should default to `P2SH32` (128-bit PQ); `P2SH20` in multi-party setups requires a commit-reveal ceremony to prevent a co-signer from grinding a $2^{80}$ classical `HASH160` collision.
- **Why `nSequence` nibble 6 (`bits 27..24 == 0xA`) is signer-committed and BIP68-safe:**
    - Under BIP143/BCH, `OP_CHECKSIG` commits to `curr.nSequence` unconditionally under **every** sighash flag (even `SIGHASH_NONE | SIGHASH_ANYONECANPAY`), and `sighash_builder` commits to every input's `nSequence` in Stream 1. Aggregation opt-in is therefore bound by default with zero stack-slot conventions.
    - Under BIP68 and BIP112 (`OP_CHECKSEQUENCEVERIFY`), bits `30..23` have no consensus meaning regardless of whether bit 31 (`SEQUENCE_LOCKTIME_DISABLE_FLAG`) is set or unset. Nibble 6 (`bits 27..24`) sits strictly inside that unconstrained range (avoiding bit 22 `TYPE_FLAG` and bits `21..16` reserved for future locktime expansion), so future `OP_CSV` inheritance/delay routers plug into the exact same `62B` shell and aggregate cleanly.
    - Value `0xA` (`10`, `0b1010`, "**A**ggregate") cannot collide with any standard `nSequence` (`0xffffffff`, `0xfffffffe`, `0xfffffffd`, `0x80000000`, `0x7fffffff`, `0x0000xxxx`, or `0x0040xxxx`). Canonical values: **`0xfaffffff`** (standard aggregating leader), **`0x0a00xxxx`** / **`0x0a40xxxx`** (BIP68/`OP_CSV` aggregating leader), and **`0xffffffff`** (non-aggregating leader and all followers).
- **How the 2-iteration `OP_BEGIN ... OP_UNTIL` loop enforces strict acyclicity (max delegation depth = 1):**
    - Entry to `OP_ELSE` guarantees stack `[leader_idx]` (`depth == 1`) and empty altstack. Pushing `OP_INPUTINDEX` gives `[leader_idx, self]`.
    - Iteration 1 pops `self`, stashes `bc(self)` on altstack, and evaluates `nibble6(self) == 0xA`. It **must** yield `0` to continue to Iteration 2; if `self == 0xA`, the loop exits early with 1 item on altstack and the second `OP_FROMALTSTACK` aborts immediately on underflow.
    - Iteration 2 pops `leader_idx`, stashes `bc(leader_idx)`, and evaluates `nibble6(leader_idx) == 0xA`. It **must** yield `1` to exit; if `leader_idx != 0xA`, Iteration 3 underflows on `OP_DUP`.
    - Because every valid follower has `nibble6(self) != 0xA` while its target must have `nibble6(leader_idx) == 0xA`, self-delegation and follower-to-follower chains are mathematically impossible; `leader_idx` (sharing `bc(self)`) is forced onto the `OP_IF` (`depth > 1`) leader path.
    - Finally `OP_FROMALTSTACK OP_FROMALTSTACK OP_EQUAL` leaves `[1]` and an empty altstack—at a strictly constant **`5,376` `opCost`** independent of leader unlock size (never invoking `OP_INPUTBYTECODE`).
    - On `depth == 0`, `OP_DEPTH OP_1SUB` yields `-1` (truthy), entering `OP_IF` and aborting on `OP_DUP`.
- **Unlocking ABI:**
    - **Follower:** `[leader_idx, prevout_*]` -> **`64B`** unlock (**`105B`** on wire for `leader_idx <= 16`, `106B` for `17..127`, `107B` for `128..32,767`, max `68B` unlock up to `2^31 - 1`).
    - **Leader:** `[...router_args..., leader_router, prevout_*]`.

### Layer 2 — Pluggable, Standalone-Usable `leader_router` Profiles (Fn `<0>`)

Every single-owner router uses **zero altstack**, **single `OP_SHA256`**, and explicit `OP_EQUALVERIFY`. Every CDS leg commits to `(cds_body, pk)` via the uniform 2-leaf mini-Merkle digest:

$$
\text{bh}(\text{cds\_body}, \text{pk}) = \mathrm{SHA256}\bigl(\mathrm{SHA256}(\text{cds\_body}) \parallel \mathrm{SHA256}(\text{pk})\bigr)
$$

Hashing `cds_body` and `pk` separately prevents boundary-splitting forgeries and lets both scale independently up to the 10,000-byte stack element limit while keeping every router fixed-size. Every CDS leg defines `<1> := cds_body` and `<2> := spend_script`, hashes `spend_script`, appends the 37-byte outpoint `curr_txhash (32B) || LE5(curr_vout) (5B)` (fixed `69B` signed message, pinning against cross-UTXO replay and domain-separated from 32-byte `rev3.0` sighashes), authenticates `<1> OP_INVOKE OP_VERIFY` *before* running `<2> OP_INVOKE`, and pushes trailing `<1>` for strict `CLEANSTACK`.

**Standalone reuse:** Because Layer 1 imposes no stack markers or ABI hooks, all four routers (`router_a`, `router_b`, `router_c`, `router_ms`) also execute unchanged as standalone `P2SH32`/`P2SH20` `redeemScript`s when cross-input aggregation is not needed (note: in standalone Mode 2 `sighash_builder`, the `<80B` guard allows at most one input per address per transaction).

#### Profile A — Classical Schnorr + Stateless PQ Escape (`router_a`, `105B`, zero altstack)

Policy: `secp0 OR scheme1`. Daily spends use a compact **`271B`** (`314B` wire; `208B` / `249B` standalone) classical unlock—beating `P2PKH` at `N >= 6` inputs—while hiding both `esc_pk` and `esc_cds_body` behind `param_esc_branch_hash`. Hashing `secp_pk` behind `OP_SHA256` ensures PQ Escape spends (`sel = <0>`) **never reveal `secp_pk`**, preventing Shor mempool front-running. Because BIP143 signs `curr.nSequence` unconditionally, classical `0x61` spends can cleanly opt in (`0xfaffffff`) or opt out (`0xffffffff`, e.g. in CoinJoin) of aggregation.

```text
// Main   (sel = <1>): [secp_sig_ht, secp_pk, <1>]  (scriptCode = router_a)
// Escape (sel = <0>): [...args..., esc_sig, esc_pk, spend_script, esc_cds_body, <0>]
OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF
  OP_DUP OP_SHA256 <secp_pk_hash (32B)> OP_EQUALVERIFY
  OP_CHECKSIGVERIFY
OP_ELSE
  OP_DUP <1> OP_DEFINE OP_SHA256
  <2> OP_PICK OP_SHA256 OP_CAT OP_SHA256
  <esc_branch_hash (32B)> OP_EQUALVERIFY
  OP_DUP <2> OP_DEFINE OP_SHA256
  OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
  OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
  OP_SWAP <1> OP_INVOKE OP_VERIFY
  <2> OP_INVOKE
OP_ENDIF
<1>
```

#### Profile B — Branchless Dual-Scheme Vault (`router_b`, `69B`, zero altstack)

Policy: `scheme0 OR scheme1` (default instantiation: `(Schnorr AND PQ_1) OR PQ_2`). Commits to both branches behind a single 32-byte 2-leaf Merkle root `param_b_root = SHA256(main_bh || esc_bh)` using a branchless strict-`{0, 1}` conditional swap (`OP_ROT OP_DUP OP_SIZE OP_EQUALVERIFY OP_ROLL`). Spending `scheme0` (`sel = <1>`, `sibling_hash = esc_bh`) keeps both `esc_pk` and `esc_cds_body` hidden, and spending `scheme1` (`sel = <0>`, `sibling_hash = main_bh`) keeps `compound_pk` and `verifier_body` hidden.

```text
// Entry: [...args..., sig, pk, spend_script, sel, sibling_hash, cds_body]
//   main (scheme0): sel = <1>, sibling_hash = esc_bh
//   esc  (scheme1): sel = <0>, sibling_hash = main_bh
OP_DUP <1> OP_DEFINE OP_SHA256
<4> OP_PICK OP_SHA256 OP_CAT OP_SHA256
OP_ROT OP_DUP OP_SIZE OP_EQUALVERIFY OP_ROLL
OP_CAT OP_SHA256 <b_root (32B)> OP_EQUALVERIFY
OP_DUP <2> OP_DEFINE OP_SHA256
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
OP_SWAP <1> OP_INVOKE OP_VERIFY
<2> OP_INVOKE
<1>
```

#### Profile C — Fixed-Size Single-Scheme Pure PQ (`router_c`, `62B`, zero altstack)

Policy: `scheme0` (default: Pure SLH-DSA-128s, or any single CDS plug-in including single-leg Hybrid). Zero `secp256k1` keys at rest, completely immune to `secp256k1` deprecation across `OP_CHECKSIG` and `OP_CHECKDATASIG`, and strictly `62B` regardless of key size (32B SLH-DSA, 66B compound, 897B FN-DSA-512, or 1,312B ML-DSA-44).

```text
// Entry: [...args..., sig, pk, spend_script, cds_body]
OP_DUP <1> OP_DEFINE OP_SHA256
<2> OP_PICK OP_SHA256 OP_CAT OP_SHA256
<c_branch_hash (32B)> OP_EQUALVERIFY
OP_DUP <2> OP_DEFINE OP_SHA256
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
OP_SWAP <1> OP_INVOKE OP_VERIFY
<2> OP_INVOKE
<1>
```

### Layer 3 — Unified Spend-Time `spend_script` Modes (Fn `<2>`)

Because aggregation opt-in lives in `nSequence` (automatically committed by both BIP143 and `sighash_builder`), each Layer 3 mode collapses into a **single unified template** for both single-input and aggregating spends.

**Aggregation Safety Rule:** Set `nSequence` nibble 6 `== 0xA` (`0xfaffffff` or `0x0a00xxxx`) **strictly** when committing to all inputs and outputs (`ht = 0x61` in Mode 1, or Mode 2 `sighash_builder`) and emit **at most one** `0xA` leader per `scriptPubKey` per transaction. Leave `nSequence` nibble 6 `!= 0xA` (e.g. `0xffffffff`) for all single-input spends, partial sighashes (`ANYONECANPAY`, `SINGLE`, `NONE`), and all followers. Any future custom Layer 3 covenant written without `OP_CHECKSIG` or `sighash_builder` must introspect and pin `OP_INPUTINDEX OP_INPUTSEQUENCENUMBER`.

#### Mode 1: `cs_cds_sighash` (`12B`, Fn `<3>`) — O(1) Native Sighash Gadget (~855–860 Inputs/TX)

Running `OP_CHECKSIGVERIFY` directly inside `spend_script` alongside `<mid>` would create a circular hash dependency (under CHIP-2025-05, `OP_CHECKSIG` sets `scriptCode = activeBytecode`). Invoking a **constant `12B` sub-function (`cs_cds_sighash`, `SHA256 = 0x64d01357...d097`)** as Fn `<3>` breaks that circularity—`OP_CHECKSIGVERIFY` always signs the fixed 12-byte `cs_cds_sighash`:

```text
// cs_cds_sighash (12B constant, Fn <3>): [secp_tx_sig (64B), mid (32B), ht (1B), secp_pk (33B)] -> []
<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY     // Strict 64B BCH Schnorr (Lemma 1)
<2> OP_ROLL OP_CAT                             // secp_tx_sig || ht (65B)
OP_OVER OP_CHECKSIGVERIFY                      // Native C++ O(1) commitment to all inputs/prevouts/outputs/tokens
OP_CHECKDATASIGVERIFY                          // Binds same 64B sig to PQ-signed <mid> (Theorem 1)

// Unified spend_script_cs_cds (92B w/ F=800; args: [secp_tx_sig (64B), filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY              // Spend-time adjustable non-malleable filler
<mid (32B)>                                    // SHA256(SighashPreimage(tx, scriptCode = cs_cds_sighash, ht))
<ht (1B)>                                      // 0x61 required when aggregating (nSequence nibble 6 == 0xA); any ht otherwise
<secp_pk (33B)>                                // Real secp_pk (Profile B) or fresh ephemeral P_eph (Profiles A/B Esc & C!)
<cs_cds_sighash> <3> OP_DEFINE <3> OP_INVOKE
```

**Ephemeral `P_eph` on Pure-PQ Legs (Profile C and Profiles A/B Escape):** Theorem 1 ([Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding)) holds **even when the adversary knows $d = \log_G(P)$**. A wallet generates a fresh `(d_eph, P_eph)` per spend, pins `P_eph`, `mid`, `ht`, and `cs_cds_sighash` inside the SLH-DSA-signed `spend_script`, signs `SHA256(mid)` with `d_eph`, and discards `d_eph`. Even knowing `d_eph`, binding `secp_tx_sig'` to any $m_1 \neq \mathrm{SHA256}(\text{mid})$ requires $\Omega(2^{128})$ quantum queries with $q = 1$ (zero multi-target degradation)—giving Pure-PQ vaults **O(1) fan-in (~860 inputs/TX)**, all sighash flags, and native CashTokens today while keeping Mode 2 as a zero-`OP_CHECKSIG` fallback.

#### Mode 2: `sighash_builder` (`299B`, `'PQV-SH\x05\x00'`) — Zero-`OP_CHECKSIG` Full-TX Fallback (~75–100+ Inputs/TX)

When zero `OP_CHECKSIG` execution is required (Profile A/B Q-Day escape or Profile C after `secp256k1` deprecation), `spend_script` embeds `sighash_builder` (`SHA256 = 0x6ff75f89...3ef4`):

```text
// Unified spend_script_sighash_builder (args: [filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY
sighash_builder
<sighash_digest (32B)> OP_EQUALVERIFY
```

`sighash_builder` (`[] -> [sighash_digest (32B)]`, `(0 -> 1)`) registers three rare-path helper functions (`<3>` `s16_flush` 11B, `<4>` `tok_in_prefix` 32B, `<5>` `tok_out_prefix` 30B) to avoid CHIP-2021-05's 100-`opCost` skipped-branch penalty in hot loops, and packs fixed-width records into three **SHA256-S16** streaming accumulators flushed at exact 16-block (`1,015B`) SHA-256 boundaries:

- **SHA256-S16 streaming rule:** Initialize `state = LE32(ivNum)` (`32B`) and `payload_len = 0` (excluding the 32B IV). After appending each record (all `<= 114B <= 982B`), if `len(state) > 1,014`, replace `state` with `SHA256(state[0..1014] || 0x00) || state[1014..]`. Finalize with `SHA256(state || LE8(payload_len) || 0x01)`. Distinct 32B IVs, `0x00`/`0x01` domain tags, and `LE8(payload_len)` make every stream injective and extension-free.
- **Integer encodings (`OP_NUM2BIN` sign-magnitude LE):** `LE4` for tx-local counts/indices (`inIdx`, `inCnt`, `outCnt`); `LE5` for 32-bit wire fields (`ver`, `locktime`, `vout`, `seq`—identical to unsigned 5B LE on `[0, 2^32 - 1]`, and `LE4(|nVersion|) || 0x80` for negative `int32` `nVersion`); `LE8` for satoshi values, FT amounts, and `payload_len`.
- **Stream 1 (`in_hash`, `IV = LE32(1)`, `i = inCnt - 1` down to `0`):** Fixed `42B` wire records: `txhash (32B) || LE5(vout) || LE5(seq)`.
- **Stream 2 (`prevout_hash`, `IV = LE32(2)`, `i = inCnt - 1` down to `0`) & Stream 3 (`out_hash`, `IV = LE32(3)`, `j = outCnt - 1` down to `0`):**
    - `41B` BCH-only (`cat == ""`): `LE8(val) || 0x00 || SHA256(bc)` (computed via `<9> OP_NUM2BIN`, exact for $0 \le \text{val} < 2^{63}$).
    - `114B` Token-bearing (`cat != ""`): `LE8(val) || 0x01 || LE8(tamt) || pad33(cat) || SHA256(comm) || SHA256(bc)`, where `pad33(cat) = (cat || 0x00)[0..33]` appends `0x00` to 32-byte FT/immutable categories while preserving 33-byte mutable (`0x01`) and minting (`0x02`) categories.
    - **Always-on `<80B` sole-leader uniqueness guard:** Whenever `bc == guard_bc` (same vault `scriptPubKey`), Stream 2 reuses the precomputed `guard_bc_hash` and enforces `len(OP_INPUTBYTECODE(i)) < 80` on every other same-`scriptPubKey` input `i != OP_INPUTINDEX`. Because every v5.0 follower is `64B`–`68B` (up to `leader_idx = 2^31 - 1`) while every v5.0 leader across Profiles A, B, C, and MS is `>= 271B`, at most one leader per vault address can coexist in the transaction (blocking dual-leader malleability and mixed Profile A classical + escape leaders; on single-input spends `i != OP_INPUTINDEX` never triggers).
- **Final digest (`sighash_digest`, `32B` over a `163B` preimage):**

```text
SHA256(
  'PQV-SH\x05\x00' || LE5(ver) || LE5(locktime) ||
  LE4(inIdx) || LE4(inCnt) || LE4(outCnt) ||
  curr_txhash (32B) || LE5(curr_vout) ||
  in_hash (32B) || prevout_hash (32B) || out_hash (32B)
)
```

**CashTokens introspection refusal rule (Mode 2 `sighash_builder` only):** Under `CHIP-2022-02`[\[13\]](https://cashtokens.org/docs/spec/chip), an FT-only output (`FT > 0`, no NFT) and an `FT > 0` + empty-commitment immutable NFT output produce identical introspection tuples (and likewise for UTXOs). Mode 2 signers **must** split any intended `FT + empty-commitment immutable NFT` across separate outputs, and for every category `C` with at least one FT-only output **must** refuse the transaction if any of the following hold:

1. Token genesis for `C` occurs (`vout == 0` and `txhash == C`).
2. Any input supplies a minting NFT of `C`.
3. More empty-commitment immutable NFTs of `C` enter than leave ($I_{\text{in}}(\text{""}) > I_{\text{out}}(\text{""})$, including unsplit ambiguous inputs whose NFT is not preserved in an NFT-only output).
4. Inputs have spare mutable-NFT capacity ($M_{\text{in}} - M_{\text{out}} > \sum_X \max(0, I_{\text{out}}(X) - I_{\text{in}}(X))$, or conservatively any $M_{\text{in}} > M_{\text{out}}$—blocking burned mutable NFTs and mutable-downgrade + burned-immutable substitutions).

*(Mode 1 `cs_cds_sighash` has no such caveat because native `SIGHASH_UTXOS` commits to raw serialized token prefixes.)*

#### Future Offline-Upgradeable Modes

Because `spend_script` is chosen at spend time, dormant v5.0 vaults can adopt future consensus opcodes (e.g., `OP_SIGHASH`, new UTXO/TX fields, or compact covenants) offline without ever migrating funds.

## Cryptographic Plug-Ins, Canonical Registry, and Reference Artifacts

### Plug-In Contract and Reserved Function Registry

Any custom PQ `CheckDataSig` body plugged into `plugin_main_pq_cds_body` or `plugin_esc_pq_cds_body` must satisfy five invariants:

1. **Stack interface:** `(3 -> 1)` taking `[pq_sig, msg, pq_pk]` and returning `[valid (bool)]`, leaving all deeper stack items untouched.
2. **Strict `NULLFAIL` (empty check first):** Check `len(pq_sig) == 0` *before* validating `pq_pk` length, returning `<0>` iff `len(pq_sig) == 0` and aborting on any non-empty invalid signature, key, or length mismatch.
3. **Length validation:** Validate `pq_sig` and `pq_pk` lengths internally on the non-empty branch.
4. **Altstack hygiene:** Restore the altstack to its exact pre-call state on every non-aborting return path.
5. **Namespace isolation:** Never define or collide with the vault's six contiguous reserved function IDs `<0>..<5>` (`0x`, `0x01..0x05`); use a dedicated multi-byte namespace such as `'SLH' || byte`.

| Function ID | Name | Registration | Stack Input (Bottom to Top) | Stack Output | Role |
| --- | --- | --- | --- | --- | --- |
| 0x (<0>) | leader_router | prevout_* | [...router_args...] | [<1>] | MASTed profile authorization router (Layer 1 -> 2) |
| 0x01 (<1>) | Branch CDS body | router_a / b / c | [sig, msg_69B, pk] | [valid (bool)] | Lazy-loaded verifier_body or PQ CDS plug-in |
| 0x02 (<2>) | spend_script | router_a / b / c | [...args...] | [] | Signed spend-time verification script (Layer 2 -> 3) |
| 0x03 (<3>) | cs_cds_sighash / s16_flush | spend_script / sighash_builder | Mode 1: [sig64, mid, ht, pk33]; Mode 2: [state\|\|data] | Mode 1: []; Mode 2: [sha(1014\|\|0x00)\|\|rem] | Mode 1 constant 12B scriptCode OR Mode 2 SHA256-S16 flush |
| 0x04 (<4>) | tok_in_prefix | sighash_builder | [i, cat] | [i, 82B token prevout prefix] | Token-bearing prevout record builder |
| 0x05 (<5>) | tok_out_prefix | sighash_builder | [j, cat] | [j, 82B token output prefix] | Token-bearing output record builder |
| 0x534c4800..0x534c480f | wots_chain_0..15 | slhdsa_init | [prefix, x] | [x_15] | Dynamic WOTS+ hash chains (d = 0..15) |
| 0x534c4810 | fn_merkle | slhdsa_init | [adrs_prefix, auth, idx, node, h] | [root_node] | Shared FORS & XMSS Merkle path walker |
| 0x534c4811 | fn_wots_pk | slhdsa_init | [layer_tree, kp_be4, wots_sig, msg] | [wots_pk_16B] | WOTS+ checksum, 35-chain dispatch, WOTS_PK |

### Zero-`OP_CHECKSIG` Hybrid CDS Prefix (`hybrid_cds_prefix`, `41B`)

Unchanged byte-for-byte from `rev4.1`: `hybrid_cds_prefix` (`SHA256 = 0x5da887c5...a643`) is a pure `(4 -> 3)` adapter `[compound_sig, msg, compound_pk, pq_tag] -> [pq_sig, msg, pq_pk]` (or `['', msg, compound_pk]` when empty) with zero `OP_CHECKSIG` calls:

1. Parses `compound_pk = secp_pk (33B) || dispatch (1B) || pq_pk` and asserts `dispatch == pq_tag`.
2. Parses `compound_sig = 0x40 || secp_cds_sig (64B) || pq_sig (>= 1B)` (omitting `ht`; `OP_SIZE OP_VERIFY` rejects 0-byte `pq_sig` under strict `NULLFAIL`).
3. Executes `OP_CHECKDATASIGVERIFY` on `(secp_cds_sig, msg, secp_pk)` (internally hashing `msg` with SHA-256 for `secp256k1`) and forwards `msg` unchanged to the Pure PQ CDS plug-in.

### FIPS 205 Pure SLH-DSA-SHA2-128s Plug-In (`slhdsa_init` + `slhdsa_cds_core`, `613B`)

Unchanged byte-for-byte from `rev3.0`, implementing FIPS 205 Pure SLH-DSA-SHA2-128s[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) (Algorithm 24, `ctx = ""`, `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `w = 16`, `m = 30`) with `slhdsa_pk = PK.seed (16B) || PK.root (16B)` and `slhdsa_sig = R (16B) || SIG_FORS (2,912B) || SIG_HT (4,928B)`:

- **`slhdsa_init` (`294B`, `(0 -> 0)` stack-neutral):** Dynamically synthesizes and registers the 18 `'SLH'`-namespaced helpers (`0x534c4800..0x534c4811`, embedding `wots_step_suffix` 7B, `fn_merkle` 66B, and `fn_wots_pk` 143B).
- **`slhdsa_cds_core` (`319B`, `(3 -> 1)` reusable):** Matches native `OP_CHECKDATASIG` arity `[slhdsa_sig, msg (<= 9,950B), slhdsa_pk] -> [valid]` with strict `NULLFAIL`, randomized `H_msg`, 14-tree height-12 FORS, 7-layer height-9 XMSS hypertree, and exact altstack cleanup.

### Canonical Module Registry

Every parameter-free v5.0 module has a universal constant **SHA-256 of bytecode** across all vaults (cryptographically pinning every opcode and constant):

| Module | Size | SHA-256 of Bytecode | Role |
| --- | --- | --- | --- |
| cs_cds_sighash | 12B | 0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097 | Fn <3> (Mode 1): constant 12B scriptCode for O(1) CS+CDS |
| hybrid_cds_prefix | 41B | 0x5da887c5d173d7d373eac3d8d29cc1e968495ab299066b0723626c183350a643 | Zero-CS (4 -> 3) raw-msg hybrid CDS adapter |
| s16_flush | 11B | 0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c | Fn <3> (Mode 2): SHA256-S16 1,015B block flush helper |
| tok_in_prefix | 32B | 0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f | Fn <4>: 114B token prevout prefix builder |
| tok_out_prefix | 30B | 0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e | Fn <5>: 114B token output prefix builder |
| sighash_builder | 299B | 0x6ff75f8933317c29828af17713d1bbf13726fbcbd2cb6166a0a67b23c7f43ef4 | Zero-CS (0 -> 1) 3-stream SHA256-S16 'PQV-SH\x05\x00' (<80B guard) |
| slhdsa_init | 294B | 0x76894a2a1b554bc360ed5c1a100cd988e52538217196af13b5775f6fbe6f0ee7 | Stack-neutral (0 -> 0) registrar for 'SLH'\|\|0x00..0x11 |
| slhdsa_cds_core | 319B | 0xd4236ef48ad5dd6694202fe5dbbc0b330607b11dbc5e8915a7aef8bb46071663 | Reusable (3 -> 1) strict-NULLFAIL SLH-DSA core |
| slhdsa_cds_body | 613B | 0x8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37 | 1-shot (3 -> 1) plug-in: slhdsa_init \|\| slhdsa_cds_core |
| verifier_body | 655B | 0x31be7c7935d6a6d7d3fb859499b264b20d1622f4c2a0e508036b0496064bc7d3 | 1-shot (3 -> 1): <0x08> \|\| hybrid_cds_prefix \|\| slhdsa_cds_body |
| ms_witness_pin | 35B | 0x4dd4a108340052ae70ba9776c074d76ebc0d697def645cd5cdf42e98792039ff | Layer 3 (2 -> 0) generalized multisig witness pin (<80B guard, Appendix D) |

**Parameterized shell & router invariants:** All `62B` v5.0 outer shells (`prevout_*`) share exact fixed prefix `0x748c6376a820` (`6B`) and suffix `0x880089008a67c06576c76bcb01188e60975a9c666c6c8768` (`24B`) around the 32-byte `leader_router_hash`. For node-RPC/indexer pattern recognition only (push-stripped pattern fingerprints, never used for security validation): `prevout_*` `0x7afae434...5ad6`, `router_a` `0x59a292a3...7a69`, `router_b` `0xa70c16ab...f5a8`, `router_c` `0x52b69c83...8283`, `router_ms` `0xc7e6cf55...1a3a`.

### Reference Templates and Production Deployments

- **Unified `v5.0` Vault (Profiles A, B, C, SLH-DSA-128s):** [template](templates/pq-vault-v5-slhdsa-128s.template.json) · [digest verifier](templates/pq-vault-v5-slhdsa-128s.template.check.mjs) · [`BCH_2026_05` VM tests & benchmarks](templates/pq-vault-v5-slhdsa-128s.template.test.mjs)
- **Standalone MMR `M`-of-`N` Multisig (`router_ms`, [Appendix D](#appendix-d--scheme-agnostic-mmr-m-of-n-multisig-profile-router_ms)):** [template](templates/pq-vault-v5-mmr-multisig.template.json) · [verifier](templates/pq-vault-v5-mmr-multisig.template.check.mjs) · [VM tests & `(M, N)` benchmark](templates/pq-vault-v5-mmr-multisig.template.test.mjs)
- **Production Deployment & Formal Verification (`rev3.0`):** **[PQVault](https://pqvault.cash)** ([Overview](https://about.pqvault.cash) · [GitHub](https://github.com/mainnet-pat/pq-vault) · [Formal Verification](https://pqvault.cash/docs/formal-verification)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) by `mainnet_pat` — non-custodial, RAM-only Web Worker wallet deploying [`rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0)'s `317B` wrapper (`P2SH20`/`P2SH32`, BCH + CashTokens), formally verified across Lean 4 (143 theorems, 0 `sorry`, 0 custom axioms), Z3 SMT (38,347/38,347 BCHN vectors, 56/56 contract proofs), and a BCHN C++20 differential oracle (212/212 vectors). *(All six earlier `rev4.1` single-owner aggregated spend paths were verified live on BCH mainnet—preserved under [Revisions](#revisions); all `v5.0` paths, BIP68/`OP_CSV` aggregation, CashTokens, `P2SH20`, and MMR multisig vectors pass the `BCH_2026_05` VM suite above.)*

## Operational Boundaries, VM Budgets, and Fan-In Benchmarks

Under `BCH_2026_05` standard relay rules, each input with `L = len(unlockingBytecode) <= 10,000` receives `opCostLimit = (L + 41) * 800`, `hashLimit = floor((L + 41) / 2)`, and `sigChecksLimit = floor((L + 41) / 43)`. Across `7 * 35 = 245` WOTS+ chains, `slhdsa_cds_body` averages `~6,960,000` `opCost` and `4,316` hash iterations (`576` fixed + `3,740` avg WOTS+, standard deviation `~159` iters / `~127k` `opCost`), with **zero extra `H_msg` blocks** on the fixed 69-byte message (`119B` inner preimage = exact `2` SHA-256 blocks).

### Unlocking Size Breakdown (SLH-DSA-128s)

| Input Type | Unlocking Size L | Wire Input Size | Spend-Time Filler F | Notes |
| --- | --- | --- | --- | --- |
| Follower (Profiles A, B, C, MS) | 64B (leader_idx <= 16) | 105B (106B <= 127; 107B <= 32,767) | 0B | Constant 5,376 opCost / 3 hash iters (vs 84,000 / 52 limits) |
| Profile A Classical Leader | 271B (208B standalone) | 314B (249B standalone) | 0B | 36,711 opCost; beats P2PKH at N >= 6 inputs |
| Profile B Hybrid Leader (cs_cds_sighash) | 9,778B | 9,821B | 800B | Constant O(1) cost; +561 hash / +761k opCost headroom (~3.53 sigma) |
| Profile C Pure-PQ Leader (cs_cds_sighash) | 9,596B | 9,639B | 800B (or 950B) | Constant O(1) cost; +476 hash / +671k opCost (+551 hash at F=950, >99.95%) |
| Profile A Escape Leader (sighash_builder) | 10,000B exact | 10,043B | 976B | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |
| Profile B Escape Leader (sighash_builder) | 10,000B exact | 10,043B | 980B | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |
| Profile C Pure-PQ Leader (sighash_builder) | 10,000B exact | 10,043B | 1,021B | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |

*(If pairing Profile B Hybrid with Mode 2 `sighash_builder`, cap spend-time filler at `F <= 839B` to stay within `L <= 10,000B`.)*

### Table 1 — O(1) `cs_cds_sighash` and Profile A Classical Fan-In (`BCH_2026_05` Standard Relay)

Measured in [templates/pq-vault-v5-slhdsa-128s.template.test.mjs](templates/pq-vault-v5-slhdsa-128s.template.test.mjs) (BCH-only `P2SH32` inputs, 1 `P2SH32` output, `F = 800`, `leader_idx = 0`). Because both `OP_CHECKSIGVERIFY` and `spend_script` are O(1) and unified across single/aggregating spends, leader sizes and VM headroom are strictly constant for all `N >= 1` (**Profile A Classical:** `271B`, `36,711` `opCost`; **Profile B Hybrid:** `9,778B`, `+760,642` `opCost` / `+561` hash headroom; **Profile C Pure-PQ:** `9,596B`, `+671,338` `opCost` / `+476` hash headroom, or `+551` hash at `F = 950`):

| Inputs (N) | Profile A Classical TX Size | Profile B Hybrid TX Size | Profile C Pure-PQ TX Size | Follower opCost / Hash |
| --- | --- | --- | --- | --- |
| 1 | 368B | 9,875B | 9,693B | 0 / 0 |
| 10 | 1,313B | 10,820B | 10,638B | 5,376 / 3 |
| 50 | 5,513B | 15,020B | 14,838B | 5,376 / 3 |
| 100 | 10,763B | 20,270B | 20,088B | 5,376 / 3 |
| 500 | 52,765B | 62,272B | 62,090B | 5,376 / 3 |
| 840 | 88,465B | 97,972B | 97,790B | 5,376 / 3 |

Both **Profile B and Profile C scale to ~855–860 SLH-DSA-128s inputs per 100 KB TX** with zero VM-budget degradation, and **Profile A Classical** sweeps up to **~949 inputs**.

### Table 2 — O(N) Zero-`OP_CHECKSIG` `sighash_builder` Fan-In (`L = 10,000B` Exact)

Measured for Profile B Escape (`F = 980`, `opCostLimit = 8,032,800`, `hashLimit = 5,020`, BCH-only `P2SH32` inputs, 1 `P2SH32` output; Profile A Escape and Profile C match within `< 2k` `opCost`):

| Inputs (N) | Est. TX Size | Wrapper opCost | Wrapper Hash Iters | Proj. SLH Avg opCost | opCost Headroom | Proj. SLH Avg Hash | Hash Headroom |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10,097B | 51,083 | 37 | 7,011,083 | +1,021,717 | 4,353 | +667 |
| 10 | 11,042B | 135,470 | 49 | 7,095,470 | +937,330 | 4,365 | +655 |
| 24 | 12,512B | 287,865 | 68 | 7,247,865 | +784,935 | 4,384 | +636 |
| 50 | 15,242B | 550,535 | 103 | 7,510,535 | +522,265 | 4,419 | +601 |
| 75 | 17,867B | 805,861 | 136 | 7,765,861 | +266,939 | 4,452 | +568 |
| 95 | 19,967B | 1,013,462 | 163 | 7,973,462 | +59,338 | 4,479 | +541 |
| 100 | 20,492B | 1,061,108 | 171 | 8,021,108 | +11,692 | 4,487 | +533 |

Even under complete `secp256k1` deprecation, **75 pure-PQ inputs** consolidate in `~17.9 KB` with `+267k` `opCost` headroom (~98% first-try pass rate), and **100–110+ inputs** succeed in `~20.5 KB` with hedged `opt_rand` rerolls. *(Token-bearing inputs—which invoke `tok_in_prefix`, hash `comm`, and emit `114B` records flushing `SHA256-S16` ~2.8x more often—or many outputs add extra `opCost` per input/output and reduce Mode 2's ceiling proportionally; Mode 1 `cs_cds_sighash` remains O(1) regardless of tokens or outputs.)*

## Security Analysis

The formal cryptographic proof of CS + CDS binding appears in [Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding).

| Vector | Defense & Bound |
| --- | --- |
| Classical break of PQ_1 (Profile B Hybrid) | hybrid_cds_prefix OP_CHECKDATASIGVERIFY enforces secp256k1 Schnorr EUF-CMA over fixed 69B CDS msg |
| Quantum break of secp256k1 (Profiles B & C) | FIPS 205 Pure SLH-DSA-128s + Theorem 1 (128-bit QROM binding in cs_cds_sighash) |
| Boundary-splitting forgery on (cds_body, pk) | Mini-Merkle leaf bh = SHA256(SHA256(cds_body) \|\| SHA256(pk)) hashes both items separately first |
| Untrusted spend_script mutating stack before sig check | All routers verify sig via <1> OP_INVOKE OP_VERIFY strictly before executing <2> OP_INVOKE |
| Dangling or injected stack items | All routers push trailing <1>; CLEANSTACK aborts unless spend_script leaves empty stack [] |
| Self-delegating or chained follower bypass | Mutual exclusion loop: leader.nSeq[27:24] == 0xA AND self.nSeq[27:24] != 0xA (strict max depth 1) |
| Unauthorized follower attachment on partial sighash | BIP143 signs curr.nSequence unconditionally under every sighash flag; wallets leave nibble 6 != 0xA |
| Dual-leader / mixed-leader follower malleability | Mode 2 sighash_builder always enforces <80B on other same-scriptPubKey inputs; Mode 1 puts <= 1 0xA leader |
| Quantum ECDSA sign-flip forgery (R_1 = -R_2) | Strict 64B Schnorr enforcement in hybrid_cds_prefix (<0x40>) and cs_cds_sighash (<64> OP_NUMEQUALVERIFY) |
| Branch-selector malleability (non-MINIMALIF) | OP_DUP OP_SIZE OP_EQUALVERIFY admits only "" (0) and 0x01 (1) in router_a and router_b |
| Swapping router, key, PQ CDS body, or filler | 32B P2SH32 / OP_SHA256 commitments + exact filler OP_EQUALVERIFY inside signed spend_script |
| Quantum / key-holder TXID malleability | Holder of secp_sk (or ephemeral d_eph in Mode 1) can re-sign same M; transaction effects remain invariant |
| Replay of bugged or loose spend_script across UTXOs | All routers unconditionally append curr_txhash \|\| LE5(curr_vout) (37B) to SHA256(spend_script) |

### Malleability Boundaries

- **Against classical third parties:** Every push in Profiles A, B, and C—including fillers, `spend_script`, router, and follower `[leader_idx, prevout_*]`—is cryptographically bound or hash-pinned (assuming Mode 2 signers enforce the CashTokens refusal rule and Mode 1 wallets place at most one `0xA` leader per `scriptPubKey` per transaction).
- **Under quantum exposure:** On Mode 1 (`cs_cds_sighash`), a quantum attacker recovering `d` (or `d_eph`) in the mempool can re-sign the *exact same* `M = SHA256(mid)`, mutating TXID without altering any input, output, or token (workflows requiring unconfirmed child transactions or CPFP under live Q-Day conditions should use Mode 2). On Mode 2 (`sighash_builder` on Escape / Profile C), even TXID is post-quantum non-malleable.

## Ecosystem Integration and Limitations

### CoinJoin, CashFusion, and Multi-Address Batching

- **Multi-address batching:** Distinct v5.0 vault addresses (mixing Profiles A, B, C, or MMR multisig) aggregate independently in the same transaction.
- **CoinJoin / CashFusion:** Receiving is a standard `35B` `P2SH32` (or `23B` `P2SH20`) output. Mode 1 (`cs_cds_sighash`) scales O(1), supports every BCH sighash flag, and even Profile A Classical `0x61` spends can opt out of aggregation cleanly by leaving `nSequence = 0xffffffff`; because SLH-DSA is stateless, aborted or retried interactive rounds carry zero key-reuse risk.

### Post-Quantum Migration Readiness (`CHIP-2026-12`)

Draft `CHIP-2026-12`[\[14\]](https://gitlab.com/0353F40E/pqcm) explores deprecating standalone `secp256k1` opcodes after native PQ activation. Every v5.0 profile survives without a consensus carve-out: **Profiles A & B** switch to the hidden Escape branch (`<0>`) with Mode 2 `sighash_builder`, and **Profile C** simply switches `spend_script` from Mode 1 to Mode 2 at spend time (zero key rotation).

### Double-Spend Proofs (DSP v2)

Because `prevout_*` does not execute `OP_CHECKSIG` at top level, v5.0 uses a DSP v2 extension matching the exact fixed prefix/suffix bytes of the `62B` shell (never a push-stripped pattern fingerprint), canonical routers (`router_a`/`b`/`c`), and canonical `spend_script` templates:

- **Universal O(1) CDS-leg leader proof (any `spend_script`):** Two valid branch-CDS authentications (full `verifier_body` on Profile B `sel = <1>`, or `esc_cds_body`/`pq_cds_body` on pure-PQ legs) over `(SHA256(spend_script_1) || U)` and `(SHA256(spend_script_2) || U)` for the same outpoint `U` with `pq_sig_1 != pq_sig_2` (or `sel_1 != sel_2`). Works for any future custom `spend_script`, fires on key-holder re-signs, and blocks both classical `PQ_1`-break forgeries and quantum `secp_tx_sig`-only bystander alarms.
- **Profile A Classical leader proof (`sel = <1>`):** Verify `OP_SHA256(secp_pk) == param_secp_pk_hash` inside `router_a` and check the `OP_CHECKSIG` signature with `scriptCode = router_a` (paired with either a second `sel = <1>` BIP143 pushdata proof or a conflicting `sel = <0>` Escape branch-CDS proof).
- **Mode 1 (`cs_cds_sighash`) O(N) follower proof (`curr_outpoint != U`):**
    1. Verify disputed outpoint `U`'s locking bytecode matches the `P2SH32`/`P2SH20` lock of `prevout_*`.
    2. Verify the leader's full branch-CDS authentication over `SHA256(spend_script) || curr_outpoint` and confirm `spend_script` matches the canonical `cs_cds_sighash` template (`ht in {0x41, 0x61}`).
    3. Supply all `inCnt` 36-byte outpoints (`hashPrevouts`) with opaque `hashUtxos`/`hashSequence`/`hashOutputs`, verify `SHA256(preimage) == mid`, verify the leader's signed `curr.nSequence` satisfies `(curr.nSequence >> 24) % 16 == 10` (`0xA`), and verify `U` appears at index `k != leader_idx`.
- **Mode 2 (`sighash_builder`, `'PQV-SH\x05\x00'`) O(N) follower proof (`curr_outpoint != U`):**
    1. Verify `U`'s locking bytecode matches `prevout_*` (blocking unrelated CoinJoin co-participants from being cited).
    2. Verify the leader's full branch-CDS authentication over `SHA256(spend_script) || curr_outpoint` and confirm `spend_script` commits to `<sighash_digest> OP_EQUALVERIFY`.
    3. Check header bounds (`1 <= inCnt < 2^31`, `1 <= outCnt < 2^31`, `0 <= inIdx < inCnt`).
    4. Supply all `inCnt` 42-byte Stream 1 records (keeping `prevout_hash` and `out_hash` opaque), reconstruct `in_hash` in reverse order via `SHA256-S16` (`IV = LE32(1)`), verify `SHA256('PQV-SH\x05\x00' || ...) == sighash_digest`, verify record `inIdx` matches `curr_outpoint` **and** has `(seq >> 24) % 16 == 10` (`0xA`), and verify `U` appears at index `k != inIdx` with `(seq_k >> 24) % 16 != 10`.

### Limitations

- **Single-address aggregation only:** Followers must share the exact same `scriptPubKey` as their leader (cross-address aggregation requires a CashToken delegation tier such as Quantumroot).
- **Standalone vault scope:** Layer 1 (`prevout_*`) is not intended for embedding inside composite scripts (relies on `OP_DEPTH`, `nSequence` nibble 6, and `<80B` follower sizing); use `rev3.0` ([Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b)) for inline `OP_CHECKSIG` composability.
- **Mode 2 CashTokens caveat:** Applies only to zero-`OP_CHECKSIG` `sighash_builder`; Mode 1 has full native CashTokens commitments.
- **Tail VM-limit retry (<0.05%) & signing latency (~0.6 s in C):** Wallets must evaluate leaders locally against `BCH_2026_05` limits and re-sign with fresh `opt_rand` on rare WOTS+ tail outliers.

## Conclusion

Revision 5.0 delivers stateless, deprecation-proof post-quantum custody on Bitcoin Cash today with zero consensus changes: one immutable `62B` `P2SH` shell with signer-committed, BIP68/`OP_CSV`-compatible `nSequence` aggregation (`105B`-wire, constant `5,376`-`opCost` followers), four standalone-usable single-owner and MMR multisig profiles following a natural **A -> B -> C** custody lifecycle, and two unified spend-time sighash modes scaling to ~855–860 SLH-DSA inputs/TX (~75–100+ without `OP_CHECKSIG`).

## Appendix A — Cryptographic Soundness Proof for CS + CDS Binding

We prove the 128-bit QROM soundness of binding `OP_CHECKSIGVERIFY` (CS) and `OP_CHECKDATASIGVERIFY` (CDS) through a shared 64-byte BCH Schnorr signature in `cs_cds_sighash` (as well as in `rev3.0`'s `hybrid_prefix`). Crucially, the quantum binding theorem requires **no secrecy** of the `secp256k1` private key $d$, establishing identical 128-bit PQ soundness for **both** Profile B (persistent `secp_pk`) and Pure-PQ legs (Profile C / Profiles A & B Escape via throwaway ephemeral `P_eph`).

### Adversarial Model

Let $P = dG$ be a compressed `secp256k1` public key on curve $E(\mathbb{F}_p)$ (prime subgroup order $n$, field prime $p \equiv 3 \pmod 4$) pinned inside an authenticated `spend_script` alongside 32-byte `mid`, 1-byte `ht`, and constant `cs_cds_sighash`. Consider:

- **Classical Adversary ($\mathcal{A}_{\text{class}}$):** On Profile B Hybrid, a PPT adversary possessing a total break of `PQ_1` attempting to authorize a spend without `secp_sk`. Blocked directly by `hybrid_cds_prefix`'s `OP_CHECKDATASIGVERIFY` over the 69-byte CDS payload (and `cs_cds_sighash`'s `OP_CHECKSIGVERIFY`), reducing to `secp256k1` Schnorr EUF-CMA.
- **Quantum Adversary ($\mathcal{A}_{\text{quant}}$):** A QPT adversary knowing $d = \log_G(P)$ (either via Shor's algorithm on Profile B or even if $d_{\text{eph}}$ were published on Profile C) and observing valid PQ signatures on $q \ge 1$ authorized `spend_script`s committing to digests $M_1, \dots, M_q$, attempting to spend a transaction whose sighash $m_1 = \text{Sighash}(\text{tx}, \text{in}, \text{ht}, \text{cs\_cds\_sighash})$ satisfies $m_1 \notin \{M_1, \dots, M_q\}$ without forging the PQ scheme.

### Lemma 1 (Strict BCH Schnorr Dispatch and Unique Nonce Point)

In any execution where `cs_cds_sighash` completes without aborting, both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` execute BCH Schnorr verification (never ECDSA) and reconstruct the identical curve point $R' \neq \mathcal{O}$.

**Proof.** `cs_cds_sighash` enforces `len(secp_tx_sig) = 64` via `<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY`, appends the 1-byte `ht` (`65B` total) for `OP_CHECKSIGVERIFY`, and passes the identical 64-byte `secp_tx_sig = (r, s)` alongside the same 33-byte `P` to `OP_CHECKDATASIGVERIFY`. Under Bitcoin Cash consensus rules[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html), 65-byte `OP_CHECKSIG` and 64-byte `OP_CHECKDATASIG` signatures are unconditionally parsed as BCH Schnorr.

BCH Schnorr verification validates $P \neq \mathcal{O}$, $0 \le r < p$, $0 \le s < n$; computes $e = \mathrm{SHA256}(r \parallel P \parallel m) \bmod n$ (big-endian unsigned); computes $R' = sG - eP$; and requires:

$$
R' \neq \mathcal{O}, \qquad R'.x = r, \qquad \left(\frac{R'.y}{p}\right) = +1
$$

where the fraction denotes the Jacobi/Legendre symbol modulo $p$. For any $r$, $y^2 \equiv r^3 + 7 \pmod p$ has at most two solutions $\pm y$. Since $p \equiv 3 \pmod 4$, $-1$ is a quadratic non-residue modulo $p$:

$$
\left(\frac{-y}{p}\right) = \left(\frac{-1}{p}\right)\left(\frac{y}{p}\right) = -\left(\frac{y}{p}\right)
$$

Hence at most one curve point $R'$ satisfies both $R'.x = r$ and $\mathrm{Jacobi}(R'.y, p) = +1$. Sharing $r$ forces both checks to reconstruct the exact same point $R'$. Q.E.D.

*(Why ECDSA fails here: ECDSA checks only $R'.x \equiv r \pmod n$ without pinning the sign of $R'.y$, allowing a quantum adversary knowing $d$ to set $R_1 = -R_2$ and forge one ECDSA signature valid for two distinct digests $m_1 \neq M$.)*

### Theorem 1 (Quantum Binding of Sighash $m_1$ to Pinned Digest $M$)

Let $m_1 = \mathrm{Sighash}(\text{tx}, \text{in}, \text{ht}, \text{cs\_cds\_sighash})$ be the 256-bit sighash checked by `OP_CHECKSIGVERIFY`, and let $M = \mathrm{SHA256}(\text{mid})$ be the 256-bit digest checked by `OP_CHECKDATASIGVERIFY`. Any adversary—classical or quantum, **even knowing $d$**—that passes `cs_cds_sighash` with $m_1 \neq M$ must produce $(r, m_1)$ satisfying:

$$
\mathrm{SHA256}(r \parallel P \parallel m_1) \equiv \mathrm{SHA256}(r \parallel P \parallel M) \pmod n
$$

**Proof.** By Lemma 1, passing both `OP_CHECKSIGVERIFY` ($m_1$) and `OP_CHECKDATASIGVERIFY` ($M = \mathrm{SHA256}(\text{mid})$) with the same $(r, s, P)$ reconstructs the identical point $R'$:

$$
sG - e_1 P = R' = sG - e_2 P \iff (e_1 - e_2) P = \mathcal{O} \iff e_1 \equiv e_2 \pmod n
$$

where $e_1 = \mathrm{SHA256}(r \parallel P \parallel m_1) \bmod n$ and $e_2 = \mathrm{SHA256}(r \parallel P \parallel M) \bmod n$, because `secp256k1` has prime order $n$ and $P \neq \mathcal{O}$. Because `mid`, `ht`, `P`, and `cs_cds_sighash` are authenticated inside `spend_script` by the PQ signature before `cs_cds_sighash` runs, $M$ and $P$ are fixed. Q.E.D.

### QROM Hardness Bounds Against $\mathcal{A}_{\text{quant}}$

Modeling SHA-256 as a quantum random oracle:

1. **Mod-$n$ wraparound is negligible:** Since $2^{256} - n \approx 2^{128.35}$, a random 256-bit digest falls in $[n, 2^{256})$ with probability $\approx 2^{-127.65}$, adding $\approx 2^{-382.65}$ per trial. Pre-searching $r$ to place $\mathrm{SHA256}(r \parallel P \parallel M)$ into the two-representative band speeds up the subsequent $m_1$ search by at most $2\times$ classically or $\sqrt{2}\times$ quantumly.
2. **No birthday or claw-finding shortcut:** Because the *same* $r$ prefixes both $\mathrm{SHA256}(r \parallel P \parallel m_1)$ and $\mathrm{SHA256}(r \parallel P \parallel M)$, evaluating $T$ values of $r$ with $q_t \le q$ target challenges and $K_t$ candidates satisfies:

$$
Q = \sum_{t=1}^{T}(q_t + K_t), \qquad \sum_{t=1}^{T} q_t K_t \le q \sum_{t=1}^{T} K_t \le Qq
$$

    testing strictly linear $Qq$ same-$r$ pairs (with at most a $2\times$ SHA-256 block-1 midstate constant).
3. **Single- and multi-target query bounds:** Across $q \ge 1$ observed signatures sharing the same $P$:

$$
\text{Classical: } \Omega(2^{256}/q), \qquad \text{Quantum: } \Omega(2^{128}/\sqrt{q})
$$

    With a fresh ephemeral $P_{\text{eph}}$ per spend (Profile C / Escape legs—or even optionally in Profile B's `cs_cds_sighash`), **$q = 1$ strictly**, achieving the full $\Omega(2^{256})$ classical / $\Omega(2^{128})$ quantum Grover bound with zero multi-target degradation.

### Theorem 2 (End-to-End Unforgeability)

Spending any v5.0 `P2SH32` vault (leader or follower) on an unauthorized transaction implies at least one of:

1. **Hash-commitment break:** Breaking 256-bit preimage/second-preimage resistance of `P2SH32`, `router_*_hash`, mini-Merkle `bh` / `param_b_root` commitments, or `OP_SHA256` key commitments ($\Omega(2^{128})$ quantum queries; sole-owner `P2SH20` retains practical $\sim 80$-bit quantum preimage security due to poor Grover parallelization).
2. **Profile B classical break ($\mathcal{A}_{\text{class}}$):** Forging BCH Schnorr under `secp_pk` on the 69-byte CDS message (holds even under a total break of `PQ_1`).
3. **Post-quantum forgery or binding break ($\mathcal{A}_{\text{quant}}$ on Profiles B/C or Profile A Escape):** Either forging FIPS 205 Pure SLH-DSA-SHA2-128s over `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` (128-bit PQ EUF-CMA), finding a SHA-256 second-preimage on `spend_script` ($\Omega(2^{128})$ quantum for solo spends; $\Omega(2^{85})$ BHT in interactive chosen-TX protocols), breaking Theorem 1's SHA-256 binding in `cs_cds_sighash` ($\Omega(2^{128}/\sqrt{q})$ quantum for $m_1 \neq M$), finding a BIP143 double-SHA-256 sighash second-preimage/collision for $m_1 = M$ ($\Omega(2^{128})$ / $\Omega(2^{85})$), or finding a SHA-256 second-preimage/collision in `'PQV-SH\x05\x00'` ($\Omega(2^{128})$ / $\Omega(2^{85})$).
4. **Profile A classical spend ($\mathcal{A}_{\text{class}}$ only):** Forging BCH Schnorr under `secp_pk` (by design, Profile A trades spend-time PQ safety for classical daily UX and Q-Day escape readiness, requiring strict non-reuse of spent addresses).

## Appendix B — Signer, Wallet, and Custom Plug-In Obligations

- **Key derivation:** Derive `secp_sk`, primary PQ seed, and independent escape PQ seed from one master seed with distinct domain separators; expand every 48-byte FIPS 205 seed (`SK.seed(16) || SK.prf(16) || PK.seed(16)`) via a KDF/XOF (never zero-pad `PK.seed`). For HD Profile A wallets, derive a distinct `esc_pk` per address index so `param_esc_branch_hash` revealed on classical spends never links addresses.
- **Aggregation `nSequence` rule (all profiles):**
    - Aggregating leader (`N > 1`, full-TX commitment only): set `nSequence = 0xfaffffff` (or `0x0a00xxxx` / `0x0a40xxxx` when using BIP68 / `OP_CSV`); emit **at most one** `0xA` leader per `scriptPubKey` per transaction.
    - Non-aggregating leaders (including all partial sighashes) and all followers: set `nSequence = 0xffffffff` (or any normal `nSequence` with nibble 6 `!= 0xA`).
- **Signing pipeline — Mode 1 (`cs_cds_sighash`, Profile B Hybrid & Pure-PQ legs):**
    1. Set `nSequence` per the rule above (`ht = 0x61` mandatory when aggregating).
    2. Compute `mid = SHA256(SighashPreimage(tx, leader_idx, scriptCode = cs_cds_sighash, ht))` and sign `SHA256(mid)` with 64B BCH Schnorr (`secp_sk` on Profile B Hybrid, or fresh `d_eph` on Profile C / Escape, discarding `d_eph` immediately).
    3. Assemble `spend_script` (`filler_check || <mid> || <ht> || <secp_pk> || <cs_cds_sighash> <3> OP_DEFINE <3> OP_INVOKE`) and form fixed 69-byte `signed_msg = SHA256(spend_script) || curr_txhash (32B) || LE5(curr_vout) (5B)`.
    4. Sign `signed_msg`: on Profile B Hybrid, pack `0x40 || secp_cds_sig (64B over SHA256(signed_msg)) || slhdsa_sig (ctx = "")`; on Pure-PQ legs, produce `slhdsa_sig` directly.
    5. Unlock every other same-`scriptPubKey` input as `[pushNum(leader_idx), pushBytes(prevout_*)]`.
- **Signing pipeline — Mode 2 (`sighash_builder`, 0-CS):**
    1. Enforce the CashTokens refusal checklist in [Mode 2](#mode-2-sighash_builder-299b-pqv-shx05x00--zero-op_checksig-full-tx-fallback-75100-inputstx).
    2. Set `nSequence` (`0xfaffffff` when aggregating, `0xffffffff` for single-input), compute the `'PQV-SH\x05\x00'` `sighash_digest`, assemble `spend_script`, and set `F` for `L = 10,000B` exact (`976` A Escape, `980` B Escape, `1,021` C).
    3. Sign fixed 69-byte `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` with Pure SLH-DSA (`ctx = ""`).
- **Signing pipeline — Profile A Classical (`sel = <1>`):** Sign BIP143 with `scriptCode = router_a` (64B BCH Schnorr or `LOW_S` + `STRICTENC` DER ECDSA `|| ht`; default to `ht = 0x61` `SIGHASH_UTXOS` so offline signers commit to follower values and tokens, treating `0x41` as a legacy fallback), push `secp_pk` (`33B`), `<1>`, and `<router_a>`. Treat any classically spent Profile A address as burned.
- **Local VM check & tail retry:** Evaluate the leader locally against `BCH_2026_05` limits before broadcast; re-sign SLH-DSA with fresh `opt_rand` on rare WOTS+ tail outliers (<0.05% in Mode 1; high-fan-in `N >= 75` in Mode 2).
- **Watch-only & multi-call composition:** Replace unused branch hashes (`param_esc_branch_hash`, `param_main_branch_hash`, `param_secp_pk_hash`) with literal 32B pushes to keep dormant keys hidden. Custom contracts needing multiple SLH-DSA checks per input should call `slhdsa_init` (`0x76894a2a...0ee7`) once and invoke `slhdsa_cds_core` (`0xd4236ef4...1663`) repeatedly.

## Appendix C — Legacy Inline `OP_CHECKSIG` Wrapper (`rev3.0`, `317B`)

Revision 3.0 ([GitLab `rev3.0`](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0) · [GitHub `rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0)), deployed in production on BCH mainnet by [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7), remains the recommended specification for three specific use cases:

1. **Byte-for-byte `CHIP-2026-06 v0.2` single-signature wire parity** (`compound_sig = 0x40 || secp_sig (64B) || pq_sig || ht (1B)`, `2` sigChecks instead of `3`, single Schnorr signature).
2. **Unmodified pre-quantum `dsproof-beta` relay** (via its 12-byte `OP_ACTIVEBYTECODE` self-pinning preamble `[0]`, requiring 0 extra DSP wire bytes for non-`SIGHASH_UTXOS` conflicts).
3. **Inline `OP_CHECKSIG` contract composability** (embedding `hybrid_prefix` + `slhdsa_cds_body` directly inside multi-input covenants where `OP_CHECKSIGVERIFY` must sign the outer `redeemScript` as `scriptCode`).

`rev3.0` locks UTXOs to a `317B` `P2SH32`/`P2SH20` router (`9,765B` hybrid / `9,785B` escape with `F = 800`, capped at 10 inputs per 100 KB TX) using the unchanged `slhdsa_cds_body` (`613B`, `0x8ecc835c...5b37`) alongside `hybrid_prefix` (`56B`, `0x17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a`) and `escape_builder` (`118B`, `'HYB-MIG\x02'`, `0x6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba`). Full templates, `.check.mjs` verifiers, and mainnet vectors ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732), [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)) are preserved under the `rev3.0` release tag.

## Appendix D — Scheme-Agnostic MMR `M`-of-`N` Multisig Profile (`router_ms`)

Because Layer 1 (`prevout_*`, `62B`) decouples aggregation from authorization, arbitrary `M`-of-`N`—and **weighted**—PQ multisig vaults plug straight into the **exact same `62B` shell** and `64B` (`105B`-wire) follower format with zero Layer 1 changes (and `router_ms` also works standalone without Layer 1).

Instead of verifying `M` PQ signatures inline, `router_ms` (`135B` for `M <= 5`, `136B` for `6 <= M <= 42`; pattern fingerprint `0xc7e6cf553fad9e9fa61dd07d110ab19d00fc97190d28254b0f7429eaa93d1a3a`) delegates authorization to co-spent signer UTXOs in the same transaction, enforces exact entry stack depth `3 * M + 1`, commits to the `N` co-signer `scriptPubKey`s via `SHA256(LE4(N_count) || peaks)` over a **Merkle Mountain Range (MMR)**, and verifies `M` proof-to-peak inclusion proofs.

### Why MMR Proof-to-Peak

- **Deterministic and CVE-2012-2459 immune:** An MMR decomposes `N` leaves into `popcount(N)` perfect binary trees ("mountains") ordered from tallest to smallest (one peak per set bit of `N`). Because the accumulator `(N_count, peaks)` maps 1-to-1 to the leaf sequence, proof-to-peak verification has zero duplicate-subtree ambiguity.
- **Explicit domain separation (CVE-2017-12842 immune):** Leaves are hashed as `leaf(bc) = SHA256(0x00 || bc)` and internal merges as `merge(L, R) = SHA256(0x01 || L || R)`—preventing 64-byte `P2S` scripts from colliding with internal nodes at zero extra SHA-256 block cost.
- **Zero-`OP_XOR` CashVM peak walk:** Shifting both `leaf_idx` and `N_count` right at each level stops at the exact mountain height where `(leaf_idx >> (h + 1)) == (N_count >> (h + 1))`, leaving `upper = N_count >> (h + 1)` on the stack so `peak_index = popcount(upper)`.
- **Heterogeneous & weighted co-signers:** Each leaf is an arbitrary locking bytecode (`P2SH32`, `P2SH20`, `P2S`, or `P2PKH`), allowing mixed **Profile A, B, and C** co-signers—or nested multisigs—and cross-vault authorization (one set of `M` co-signer inputs can unlock multiple multisig vaults in the same transaction). Unique leaves yield standard unweighted `M`-of-`N`; intentionally placing a co-signer's `scriptPubKey` at `w` leaf positions yields **weighted** `M`-of-`N` (a single co-signer input can satisfy all `w` proofs by repeating its `sib_idx`).

### Unlocking ABI and `router_ms` Structure (`135B`, Fn `<0>`)

Push `M` interleaved triplets in strictly ascending `leaf_idx` order (`0 <= idx_0 < idx_1 < ... < idx_{M-1} < N_count`, with `idx_0` closest to the top of the stack so each loop iteration pops in O(1)):

```text
// Multisig Leader (depth > 1; set nSequence nibble 6 == 0xA to aggregate):
//   [sib_{M-1}, proof_{M-1}, idx_{M-1}, ..., sib_0, proof_0, idx_0, mmr_blob, router_ms, prevout_ms]
// Multisig Follower (depth = 1, 64B unlock / 105B wire; nSequence nibble 6 != 0xA):
//   [leader_idx, prevout_ms]
//
// Accumulator: mmr_blob = LE4(N_count) || peak_0 || ... || peak_{popcount(N)-1} (1 <= N_count < 2^31)
// Router commits to: param_entry_depth = 3 * M + 1 (1 <= M <= N) and param_mmr_hash = SHA256(mmr_blob)
```

Because co-signers commit to every input's `nSequence` (`hashSequence` or Stream 1), the leader vs. follower slot assignment is automatically bound even before adding `ms_witness_pin`.

### Zero-Malleability Co-Signer Witness Pin (`ms_witness_pin`, `35B`)

Because `SIGHASH_ALL | SIGHASH_UTXOS` and `sighash_builder` do not sign sibling `unlockingBytecode`s, `router_ms` alone locks transaction effects while leaving the multisig witness malleable (duplicate leaders on follower slots or `sib_idx` permutations). Spend-script-capable co-signers (Profiles A Escape, B, and C) eliminate this deterministically—with zero `OP_RETURN` outputs and full Mode 1 compatibility—by embedding the parameter-free `35B` `ms_witness_pin` module (`SHA256 = 0x4dd4a108...39ff`, zero altstack/Fn IDs, `(2 -> 0)`) in their `spend_script`:

```text
// Usage inside co-signer spend_script (Mode 1 cs_cds_sighash or Mode 2 sighash_builder):
//   <sha256(leader_ss)> <leader_idx> ms_witness_pin   (repeat per multisig vault in TX)
OP_DUP OP_INPUTBYTECODE OP_SHA256
OP_ROT OP_EQUALVERIFY
OP_DUP OP_UTXOBYTECODE OP_TXINPUTCOUNT
OP_BEGIN
  OP_1SUB
  OP_DUP <3> OP_PICK OP_NUMNOTEQUAL OP_IF
    OP_DUP OP_UTXOBYTECODE <2> OP_PICK OP_EQUAL OP_IF
      OP_DUP OP_INPUTBYTECODE OP_SIZE OP_NIP <80> OP_LESSTHAN OP_VERIFY
    OP_ENDIF
  OP_ENDIF
  OP_IFDUP OP_NOT
OP_UNTIL
OP_2DROP
```

- **How it locks every byte:** Pinning `SHA256(OP_INPUTBYTECODE(leader_idx))` fixes the leader's proofs, `sib_idx` values, and slot; requiring `<80B` on all other inputs matching `OP_UTXOBYTECODE(leader_idx)` forces every sibling onto the unique `MINIMALDATA` follower push `[pushNum(leader_idx), prevout_ms]`.
- **Cost & composability:** Adds `69B` (`leader_idx <= 16`) to `spend_script` (fits `L <= 10,000B` at `F = 800` in Mode 1; trim `F` by `69B` in Mode 2) and costs `~2.5k` `opCost` / `0` hashes per follower (supporting **~300–350 followers** in Mode 1 headroom). Multi-vault and nested spends repeat `<h_v> <idx_v> ms_witness_pin`; single-input multisig spends with zero followers can optionally emit `<leader_idx> OP_INPUTBYTECODE OP_SHA256 <h> OP_EQUALVERIFY` in O(1).
- **Non-`spend_script` co-signers:** One pinning co-signer suffices for TX-wide non-malleability, though having all spend-script co-signers include it avoids trusting peers. If all `M` signers use bare `OP_CHECKSIG` (e.g. Profile A Classical / `P2PKH`), transaction effects stay bound by `SIGHASH_ALL | SIGHASH_UTXOS` while the multisig witness remains TXID-malleable.

### Security Obligations

1. **Mandatory full-TX co-signer sighash & dedicated signing addresses:** Every co-signer UTXO committed in the MMR **must** commit to all transaction inputs and outputs (`SIGHASH_ALL | SIGHASH_UTXOS`, `0x61`, or Mode 2 `sighash_builder`). Never enroll a signing address that signs partial sighashes (`ANYONECANPAY`, `SINGLE`, `NONE`)—otherwise an attacker collecting `M` partial signatures could bundle them into an unauthorized sweep of the multisig vault. Wallets should dedicate a separate signing address exclusively to MMR co-signing (replenished via a small change output on each spend).
2. **No self-inclusion or cyclic delegation:** Never include `prevout_ms` in its own MMR and never form delegation cycles across nested multisigs (e.g., Vault X enrolling Vault Y while Vault Y enrolls Vault X, which would allow mutual zero-signature unlocks).
3. **Deduplication for unweighted policies:** Vault creation software must deduplicate all `N` co-signer `scriptPubKey`s unless weighted voting is explicitly intended.
4. **`P2SH32` default (or commit-reveal for `P2SH20`):** Multi-party vaults should default to `P2SH32` (128-bit classical and PQ security); if legacy `P2SH20` is required, co-signers must run a commit-reveal setup ceremony before exchanging `scriptPubKey`s (preventing a malicious participant from grinding a $2^{80}$ classical `HASH160` collision on `prevout_ms`).
5. **0-conf / DSP caveat:** Because `router_ms` delegates authorization to co-signer addresses rather than specific outpoints, a quorum can double-spend a multisig UTXO using disjoint co-signer UTXOs without triggering a co-signer double-spend proof; receivers accepting `router_ms` spends should wait for confirmation unless a multisig-level DSP rule is deployed.

### VM Limit Boundary Benchmark (`BCH_2026_05` Standard Relay)

Measured in [templates/pq-vault-v5-mmr-multisig.template.test.mjs](templates/pq-vault-v5-mmr-multisig.template.test.mjs) across worst-case proofs in the tallest mountain (`0B` filler—every `32B` sibling self-funds `+16` hash budget and `+25.6k` `opCost` while consuming only `2` hashes and `~1.0k` `opCost`):

| Policy | Peaks | Router Size | Leader Unlock L | Leader opCost | opCost % of Limit | Leader Hash Iters | Hash % of Limit | Follower opCost / Hash |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2-of-3 | 2 | 135B | 339B | 34,425 | 11.3% | 14 | 7.4% | 5,376 / 3 |
| 3-of-5 | 2 | 135B | 470B | 60,769 | 14.9% | 23 | 9.0% | 5,376 / 3 |
| 5-of-9 | 2 | 135B | 769B | 118,065 | 18.2% | 43 | 10.6% | 5,376 / 3 |
| 7-of-10 | 2 | 136B | 970B | 162,335 | 20.1% | 57 | 11.3% | 5,376 / 3 |
| 10-of-15 | 4 | 136B | 1,269B | 223,007 | 21.3% | 75 | 11.5% | 5,376 / 3 |
| 20-of-31 | 5 | 136B | 2,887B | 528,851 | 22.6% | 181 | 12.4% | 5,376 / 3 |
| 30-of-63 | 6 | 136B | 5,347B | 954,345 | 22.1% | 340 | 12.6% | 5,376 / 3 |
| 30-of-1000 | 6 | 136B | 9,217B | 1,510,546 | 20.4% | 580 | 12.5% | 5,376 / 3 |

In a 100 KB standard transaction, `router_ms` supports up to **9–10 simultaneous SLH-DSA-128s co-signers** (Profiles B or C) or **30+ Profile A classical co-signers** (upgrading smoothly to PQ Q-Day escapes without moving vault UTXOs), alongside hundreds of `105B`-wire multisig followers.

## Revisions

**Revision 5.0**
- **Layer 1 (`62B`, `0x7afae434...5ad6`):** Moved aggregation opt-in from `scriptSig` `0x4f` (`<-1>`) to `nSequence` nibble 6 (`bits 27..24 == 0xA`, BIP68/`OP_CSV` compatible, auto-committed by every BIP143 sighash and `sighash_builder`), using a 2-iteration `OP_BEGIN ... OP_UNTIL` mutual-exclusion loop (`64B` / `105B`-wire followers, constant `5,376` `opCost`, clean altstack) and `<0> OP_DEFINE <0> OP_INVOKE`.
- **Layer 2 (reordered in deployment lifecycle A -> B -> C, standalone-usable, single-`SHA256`, zero altstack):** Unified every CDS branch on mini-Merkle leaf `bh = SHA256(SHA256(cds_body) || SHA256(pk))` and fixed 69-byte CDS payload `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` (2-block O(1) `H_msg`): **Profile A** (`105B`, `secp0 OR scheme1`, `271B` classical leader beating `P2PKH` at `N >= 6`), **Profile B** (`69B` branchless 2-leaf Merkle `scheme0 OR scheme1`), **Profile C** (`62B` fixed-size `scheme0`), and compacted **MMR Multisig** (`135B` for `M <= 5`, `OP_DEPTH` entry check, ~15% lower `opCost`).
- **Layer 3 (tight `<0>..<5>` Fn table, unified single/agg templates):** Renamed `cs_cds_tail` -> `cs_cds_sighash` (`12B`, Fn `<3>`), renamed `tx_builder` -> `(0 -> 1)` `sighash_builder` (`299B`, `'PQV-SH\x05\x00'`, `0x6ff75f89...3ef4`, always-on `<80B` sole-leader guard, dropping `tx_flags`), and updated `ms_witness_pin` (`35B`, `0x4dd4a108...39ff`, `<80B` guard).

**Revision 4.1**
- Introduced the 3-layer Universal Post-Quantum Vault Architecture (`57B` `0x4f`-sentinel shell, `59B` / `100B`-wire followers, `169B`/`153B`/`89B` routers, `169B` MMR multisig, `12B` `cs_cds_tail`, `316B` `'HYB-AGG\x01'` `tx_builder`, `35B` `ms_witness_pin`).
- Verified all 6 single-owner aggregated BCH + CashTokens spend paths live on BCH mainnet (`P2SH20`):
    - Hybrid Mode 1: [`192260fc...6664`](https://bchexplorer.cash/tx/192260fc8e2460757bec0833d7019cb38e04233e9c008da6b8629db745326664) (`10,167B`) · Escape Mode 2: [`726fd6c0...71b4`](https://bchexplorer.cash/tx/726fd6c010a79284460e58df71272d5bc58301f7281fb91754f36d9df67b71b4) (`10,327B`)
    - Classical `0x61`: [`59277f6e...2b57`](https://bchexplorer.cash/tx/59277f6e5e1f16617a62fa8d7ce11a7682edea22dc98f2e04a9f6be74ef32b57) (`619B`) · Classical Escape Mode 2: [`2adeff27...6d2f`](https://bchexplorer.cash/tx/2adeff27125602aade9f31a1dcfc3ec85c925256efccfe375fa05a0a74536d2f) (`10,304B`)
    - Pure-PQ Mode 1 (eph): [`62c91f73...faf8`](https://bchexplorer.cash/tx/62c91f7319d2f34c16daea1784165d4a930d2c3b8dcff78644f7350a7591faf8) (`9,917B`) · Pure-PQ Mode 2: [`d02e4919...315e`](https://bchexplorer.cash/tx/d02e4919060edf2b3c892ad756c50360ba44e89902bf9ac0e528ae3e938e315e) (`10,328B`)

**Revision 3.0** (tags: [GitLab](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0), [GitHub](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0))
- Introduced the universal, scheme-agnostic `317B` `P2SH32`/`P2SH20` wrapper with parameterized self-pinning, strict `{0, 1}` routing, `P2PKH32` key authentication, MAST lazy loading, hidden `118B` `'HYB-MIG\x02'` zero-`OP_CHECKSIG` escape, `56B` `hybrid_prefix`, and factored `slhdsa_init` (`294B`) + `slhdsa_cds_core` (`319B`), verified live on mainnet ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732) · [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)).

**Revision 2.0**
- Factored `verifier_body` (`676B`) into `hybrid_prefix` (`61B`) + standalone-reusable `slhdsa_cds_body` (`615B`), with mainnet vector [`v2` TX `db797e72...4da9`](https://bchexplorer.cash/tx/db797e723472476bbc642efdba088bb3d2039f4f84f9aba79d67e363f2474da9).

**Revision 1.2 / 1.1 / 1**
- Initial public specification of the `P2SH32` hybrid `Schnorr-secp256k1 + SLH-DSA-SHA2-128s` verifier ([`v1` mainnet TX `d6566a2f...e341`](https://bchexplorer.cash/tx/d6566a2f474e904833aac4991c4c8423701a32aeb65dc8c022eb17e102ede341)), non-malleable VM budget padding, and formal CS + CDS QROM soundness proof.

## License

[MIT No Attribution](https://opensource.org/license/mit-0/).

## Acknowledgments

This work builds directly on `mainnet_pat`'s pioneering first mainnet SPHINCS+ verifier for Bitcoin Cash and production [PQVault](https://pqvault.cash) formal verification effort, on `CHIP-2026-06: Post-Quantum and Hybrid Signatures`'s compound wire format, and on `bitjson`'s CashVM introspection aggregation and signed-script insights in [Quantumroot](https://blog.bitjson.com/quantumroot/). Thanks to the Bitcoin Cash VM upgrade authors for targeted VM limits, BigInt arithmetic, bounded loops, functions, bitwise operations, and P2S standardness, without which pure-Script post-quantum vaults would remain impossible.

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
16. mainnet_pat: [PQVault — Production Hybrid PQ Wallet and Formal Verification Guide](https://pqvault.cash/docs/formal-verification) ([Release Announcement](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) (2026)
17. Dreyzehner, J.: [Quantumroot: Quantum-Secure Vaults for Bitcoin Cash](https://blog.bitjson.com/quantumroot/) (2025)
