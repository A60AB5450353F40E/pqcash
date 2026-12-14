# Universal Post-Quantum Vault Architecture and SLH-DSA-SHA2-128s Verifier in Bitcoin Cash Script

    Author: bitcoincashautist, mainnet_pat
    Last Edit Date: 2026-12-14 (revision 5.0)

**Abstract.** Post-quantum (PQ) signatures on Bitcoin-derived networks are widely assumed to require a consensus hard fork. While native proposals such as `CHIP-2026-06` and `OP_SIGHASH` offer the cleanest long-term path, Bitcoin Cash's May 2025 and May 2026 VM upgrades make a complete, high-fan-in PQ vault architecture executable in pure Script today with no consensus changes—and with a seamless wallet upgrade path once native opcodes activate.

We specify a 3-layer vault architecture anchored by an immutable `62B` `P2SH` outer shell (`P2SH32` default for 128-bit classical/PQ commitment security, or zero-script-change `P2SH20` for sole-owner legacy compatibility). The shell hides a pluggable `leader_router` behind a single 32-byte `SHA256` commitment and enables `64B` (`105B`-wire) cross-input followers opted in via `nSequence` nibble 6 (`bits 27..24 == 0xA`, BIP 68 / `OP_CSV` compatible and automatically signed by both BIP143 and `sighash_builder`)—smaller than both `P2PKH` (`~141B` wire) and Quantumroot (`112B` wire), at a constant `5,376` `opCost` per follower. Four standardized profiles share this exact shell in natural deployment order: **Profile A** (`105B`, `secp0 OR scheme1`), **Profile B** (`69B`, branchless `scheme0 OR scheme1`), **Profile C** (`62B`, fixed-size `scheme0`), and **MMR Multisig** (`135B`/`136B`, scheme-agnostic `M`-of-`N` and weighted multisig, Appendix D).

Every CDS leg commits to a single mini-Merkle leaf `bh = SHA256(SHA256(cds_body) || SHA256(pk))` and authenticates the fixed `69B` outpoint-pinned message `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` via an optimized `570B` FIPS 205 Pure SLH-DSA-SHA2-128s verifier (`slhdsa_cds`, averaging `~5.99M` `opCost`) before executing `spend_script`. At spend time, wallets choose between two unified Layer 3 modes: a `12B` `cs_cds_sighash` gadget providing O(1) `SIGHASH_UTXOS` commitments with provable 128-bit QROM binding—even on Pure-PQ Profile C via a throwaway ephemeral keypair—scaling to **~855–860 SLH-DSA-128s inputs per 100 KB TX**, or a `270B` zero-`OP_CHECKSIG` `SHA256-S16` `sighash_builder` (`'PQV-SH\x05\x00'`) consolidating **~150–247+ pure-PQ inputs** if standalone `secp256k1` is ever deprecated.

**Keywords:** Blockchain, Post-Quantum Cryptography, SLH-DSA, SPHINCS+, Hybrid Signatures, Schnorr, Cross-Input Aggregation, Merkle Mountain Range, Multisig, MAST, DSProofs, Bitcoin Cash Script.

[*(link to discussion)*](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745)

## Introduction and Design Principles

Bitcoin Cash secures funds with `secp256k1`, whose discrete-logarithm assumption falls to Shor's algorithm on a fault-tolerant quantum computer[\[1\]](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf). Consensus proposals such as `CHIP-2026-06`[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) and `OP_SIGHASH`[\[18\]](https://gitlab.com/0353F40E/sighash) add native PQ/hybrid opcodes and compact sighashes, but vaults and treasuries needing immediate quantum resistance require a mainnet-deployable Script construction that scales past single-input sweeps and survives future `secp256k1` deprecation.

Stateless hash-based schemes such as FIPS 205 SLH-DSA / SPHINCS+[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) require ~2,100 SHA-256 invocations per spend, and a `~9.8 KB` unlock caps naive consolidations at 10 inputs per 100 KB TX. Bitcoin Cash's May 2025 and May 2026 VM upgrades ([Dependencies](#dependencies)) lifted those barriers, and our earlier `rev3.0` `317B` wrapper proved both hybrid and pure-PQ escape paths live on mainnet and in production via [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7).

Revision 5.0 hardens that work into a clean **3-layer separation** where Layer 1 places minimal requirements on Layers 2 and 3:

1. **Layer 1 (`prevout_*`, `62B` immutable aggregation wrapper):** Commits to a single 32-byte `leader_router_hash` (`Fn <0>`) and handles same-`scriptPubKey` followers inline in `64B` (`105B` on wire) via `nSequence` nibble 6 (`bits 27..24 == 0xA`). Because `nSequence` is signed natively by BIP143 (under every sighash flag) and by `sighash_builder`, Layer 1 imposes zero stack-ABI rules on Layers 2 and 3 while keeping keys, schemes, branch topology, and spend logic hidden at rest.
2. **Layer 2 (`router_*`, `62B`–`136B` pluggable authorization):** Commits strictly to keys, `CheckDataSig` verifiers, and policy logic (`secp0 OR scheme1`, `scheme0 OR scheme1`, `scheme0`, or `M`-of-`N` / weighted MMR multisig). Every CDS leg packs `(cds_body, pk)` into a single mini-Merkle hash `bh = SHA256(SHA256(cds_body) || SHA256(pk))`—keeping routers fixed-size regardless of PQ key length—and authenticates the fixed `69B` outpoint-pinned payload `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` before executing `spend_script`.
3. **Layer 3 (`spend_script`, chosen at spend time):** Decides transaction commitments (`cs_cds_sighash`, `sighash_builder`, or future `OP_SIGHASH`), sighash flags, VM-budget filler length `F`, and multisig witness pins at spend time without moving dormant UTXOs.

**Fixed 69-Byte CDS Message & Pure SLH-DSA.** Every Layer 2 CDS leg hashes `spend_script` once and appends the 37-byte outpoint reference (`SHA256(spend_script) (32B) || curr_txhash (32B) || LE5(curr_vout) (5B)` = `69B`). Passing this fixed `69B` message directly into `hybrid_cds_prefix` and `slhdsa_cds` gives three engineering wins with no practical security loss over raw `spend_script`:
- Inside FIPS 205 Pure SLH-DSA, the `H_msg` inner preimage is `R (16B) || PK.seed (16B) || PK.root (16B) || 0x0000 (2B) || msg (69B) = 119B`—fitting in an exact **2-block (`128B`) SHA-256 evaluation** regardless of `spend_script` size.
- `spend_script` retains full 10,000-byte element headroom across any future PQ plug-in, Hybrid spends avoid hashing `spend_script` twice, and hardware signers receive a fixed 69-byte message.
- On solo spends, an attacker has zero degrees of freedom in the benign `spend_script`, so breaking `SHA256(spend_script)` requires a 128-bit Grover second preimage; on interactive multi-party spends, BIP143 (`hashOutputs`) and `sighash_builder` (`out_hash`) already rely on unkeyed SHA-256 commitments of identical strength.

## Profile Selection, Adoption Lifecycle, and Dependencies

### Vault Profile Matrix

All four standardized profiles share the exact same `62B` outer shell ([Canonical Module Registry](#canonical-module-registry)) and `64B` (`105B`-wire) follower format, ordered by expected deployment lifecycle:

| Profile | Policy | Router Size | At-Rest Privacy | Typical Leader Unlock | Max Inputs / 100 KB TX | Best Fit |
| --- | --- | --- | --- | --- | --- | --- |
| Profile A | secp0 OR scheme1 | 105B | Both keys & escape scheme hashed (SHA256) | 271B (314B wire, classical) | ~945 (classical) / ~855 (Mode 1 eph) / ~150-247+ (Mode 2) | Cheapest daily classical UX (beats P2PKH at N >= 6) + mempool-safe Q-Day escape |
| Profile B | scheme0 OR scheme1 (default: (Schnorr AND PQ_1) OR PQ_2) | 69B (branchless) | 2-leaf Merkle root SHA256(main_bh \|\| esc_bh) | 9,780B (F=850, cs_cds_sighash) | ~855 (Mode 1) / ~150-247+ (Mode 2) | Reusable addresses & early-implementation hybrid hedge + cold backup |
| Profile C | scheme0 (default: Pure PQ) | 62B (fixed-size) | Single bh = SHA256(SHA256(cds) \|\| SHA256(pk)) | 9,603B (F=850, eph cs_cds_sighash) | ~855 (Mode 1) / ~150-247+ (Mode 2) | Minimalist pure-PQ endgame once scheme/tooling matures or post-Q-Day |
| MMR Multisig | M-of-N / weighted (Appendix D) | 135B (M <= 5) / 136B (M <= 42) | Co-signer locks hashed in MMR | 339B (2-of-3) to 9,217B (30-of-1000) | 9-10 SLH-DSA or 30+ Profile A signers + hundreds of followers | Heterogeneous / weighted PQ treasuries |

*(For byte-for-byte `CHIP-2026-06 v0.2` single-signature `OP_CHECKSIG` parity, unmodified `dsproof-beta`, or inline `OP_CHECKSIG` contract composability, see `rev3.0` in [Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b).)*

### Adoption and Migration Lifecycle

Profiles **A**, **B**, and **C** form a single progressive custody lifecycle behind one immutable `62B` shell:

1. **Profile A — Cheapest Quantum Insurance (Strict Non-Reuse):** Daily spends stay classical (`271B` leader, `105B`-wire followers, zero PQ overhead) while a stateless SLH-DSA escape (`sel = <0>`) stays hidden behind `param_esc_branch_hash` inside `router_a`. Quantum safety holds as long as `secp_pk` is never revealed: wallets must treat any classically spent Profile A address as burned (always rotating change to fresh addresses and deriving a distinct `esc_pk` per address index so `esc_branch_hash` revealed during classical spends never links HD addresses). At any time—or on Q-Day—unspent Profile A UTXOs escape via `sel = <0>` without exposing `secp_pk` (using Mode 1 with ephemeral `P_eph` for ~855-input fan-in while `OP_CHECKSIG` is active, or Mode 2 `sighash_builder` if `secp256k1` is deprecated).
2. **Profile B — Reusable-Address and Early-Implementation Hedge:** For addresses that must keep receiving payments after a spend (treasuries, payouts, donation addresses) or high-value cold storage during early PQ deployment, `Schnorr AND PQ_1` keeps reused addresses quantum-safe after `compound_pk` is public while `secp256k1` hedges against bugs in early PQ signing implementations (and vice versa). Keeping the hidden `PQ_2` escape key (`esc_pk`) cold and isolated from the hot `PQ_1` signer ensures a shared signer bug cannot defeat the hybrid hedge while preserving a zero-`secp256k1` exit.
3. **Profile C — Pure-PQ Endgame:** Once PQ signers and hardware wallets mature—or post-Q-Day when `secp256k1` no longer adds security—both Profile B vaults and unspent Profile A UTXOs sweep into the simpler atomic Profile C (`62B` fixed-size router, zero `secp256k1` keys at rest, safe address reuse, and maximum Mode 2 headroom).

Because all profiles share the exact same `62B` `P2SH` outer shell and `64B` follower format, wallets support the full **A -> B -> C** migration with one address format and one aggregation path, and unspent UTXOs across all three stages remain indistinguishable on-chain.

### Comparison With CHIP-2026-06 and Quantumroot

| Property | This Spec v5.0 (BCH_2026_05) | CHIP-2026-06 v0.2 (Native)[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) | Quantumroot Preview (Schnorr + LM-OTS)[\[17\]](https://blog.bitjson.com/quantumroot/) |
| --- | --- | --- | --- |
| Consensus change required | None (deployable today) | Hard fork (tentative 2028) | None (deployable today) |
| PQ scheme & statefulness | FIPS 205 SLH-DSA-128s (100% stateless, pluggable) | Protocol scheme registry | RFC 8554 LM-OTS (strictly one-time, stateful) |
| Authority token / setup | None (single P2SH32 or P2SH20 address) | None (P2PKH / P2SH) | Requires minting & rotating CashToken authority UTXO |
| Spend-time security | Classical OR PQ (A), Hybrid AND OR Backup (B), Pure PQ (C) | Native Hybrid AND or Pure PQ | Classical Schnorr OR Pure LM-OTS |
| Same-address follower unlock | 64B (105B wire; smaller than P2PKH & Quantumroot) | ~7,992B per input (no aggregation) | 71B (112B wire) |
| Cross-address aggregation | No (single-address fan-in) | No | Yes (400+ unique addresses, 177B/addr) |
| Max PQ inputs / 100 KB TX | ~855 (cs_cds_sighash) / ~247+ (zero-CS sighash_builder) | ~12 (P2PKH) | 800+ same-address / 400+ unique addresses |
| Offline-upgradeable TX binding | Yes (signed spend_script -> OP_SIGHASH ready) | Protocol-defined sighashes | Yes (signed verification script) |
| Survives secp256k1 deprecation | Yes (all profiles via sighash_builder) | Yes (compound keys exempt) | Yes (Token Spend path) |
| Multisig & custom policies | A/B/C + M-of-N / weighted MMR multisig (Appendix D) | Native OP_CHECKSIG / OP_CHECKDATASIG | 30+ signer quantum multisig & sweep-free upgrades |

The two pure-Script designs are also complementary: locking a Quantumroot authority CashToken inside a v5.0 vault (or MMR multisig) pairs stateless SLH-DSA custody with Quantumroot's 400-address cross-address sweeps.

### Dependencies

In addition to baseline BCH features—`OP_CHECKDATASIGVERIFY`[\[11\]](https://documentation.cash/protocol/forks/op_checkdatasig.html) (2018), BCH Schnorr signatures[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) (2019), Native Introspection[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) (2022), and CashTokens/`P2SH32`[\[13\]](https://cashtokens.org/docs/spec/chip) (2023)—`v5.0` relies on six May 2025 / May 2026 VM upgrades (`BCH_2026_05`):

| Upgrade (`BCH_2026_05`) | Since | Role |
| --- | --- | --- |
| CHIP-2021-05: Targeted Virtual Machine Limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) | 2025 | 10,000-byte element limit; length-scaled hash/opCost budgets |
| CHIP-2024-07: High-Precision Arithmetic[\[5\]](https://github.com/bitjson/bch-bigint/) | 2025 | 168-bit md and 140-bit WOTS+ nibble packing |
| CHIP-2021-05: Bounded Looping Operations[\[6\]](https://github.com/bitjson/bch-loops) | 2026 | Layer 1 follower loop, SHA256-S16 streams, WOTS+ synthesis, FORS, XMSS, MMR |
| CHIP-2025-05: Function Definition and Invocation Operations[\[7\]](https://github.com/bitjson/bch-functions) | 2026 | MAST lazy loading (<0>..<5>) and SLH-DSA dispatch ('SLH' & 'SLH'\|\|0x01..0x11) |
| CHIP-2025-05: Re-Enable Bitwise Operations[\[8\]](https://github.com/bitjson/bch-bitwise) | 2026 | OP_RSHIFTBIN and OP_LSHIFTNUM / OP_RSHIFTNUM (with 2018's OP_AND) |
| CHIP-2024-12: Pay to Script[\[9\]](https://github.com/bitjson/bch-p2s) | 2026 | Lifts 1,650-byte unlocking standardness cap to 10,000 bytes |

## Architecture: The 3-Layer Post-Quantum Vault

### Layer 1 — Immutable `62B` Outer Shell (`prevout_*`) and `nSequence` Aggregation

Every v5.0 vault locks funds to the exact same `62`-byte `P2SH32` `redeemScript` (32 bytes of `leader_router_hash` + 30 bytes of opcodes, fitting in a 1-byte direct push; zero altstack on the leader path, clean altstack on the follower path):

```text
// prevout_a / prevout_b / prevout_c / prevout_ms (62B, P2SH32 default or sole-owner P2SH20)
//   Follower (depth = 1): [leader_idx]  (leader nSeq[27:24] == 0xA, self nSeq[27:24] != 0xA)
//   Leader   (depth > 1): [...args..., <router trailer>, leader_router]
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

- **Why `nSequence` nibble 6 (`bits 27..24 == 0xA`) is signer-safe and BIP 68 / `OP_CSV` compatible:**
    - Under BIP 68 / BIP 112, bits `30..23` have no consensus meaning whether relative locktimes are disabled (`bit 31 = 1`) or active (`bit 31 = 0`, where `OP_CHECKSEQUENCEVERIFY` masks only `(1 << 22) | 0x0000ffff`). Standard defaults (`0xffffffff`, `0xfffffffe`, `0xfffffffd`, `0x80000000`, `0x7fffffff`, `0x0000xxxx`, `0x0040xxxx`) all have nibble 6 in `{0x0, 0x7, 0x8, 0xf}` and can never collide with `0xA` (`1010`).
    - Canonical `nSequence` values: **`0xfaffffff`** for standard aggregating leaders, **`0x0a00xxxx`** (blocks) or **`0x0a40xxxx`** (512s time) for BIP 68 / `OP_CSV` aggregating leaders, and **`0xffffffff`** (or any nibble 6 `!= 0xA`) for non-aggregating leaders and all followers. *(Note: because `0xfaffffff != 0xffffffff`, setting a leader's `nSequence` to `0xA` activates consensus `nLockTime` enforcement on the transaction; standard wallets using `nLockTime = 0` or `<= tip` are unaffected.)*
    - BIP143 commits to `curr.nSequence` under **every** sighash flag (even `SIGHASH_NONE | SIGHASH_ANYONECANPAY`), and `sighash_builder` commits to every input's `nSequence` in Stream 1—eliminating unsigned aggregation markers and slot-0 ABI footguns across all routers and `spend_script`s.
- **How the 2-iteration `OP_BEGIN ... OP_UNTIL` loop guarantees strict acyclicity (max depth = 1):**
    - Entry to `OP_ELSE` has exact stack `[L]` (`depth == 1`). Iteration 1 evaluates `self` (`OP_INPUTINDEX`), pushing `bc(self)` to altstack and continuing **iff** `self.nSeq[27:24] != 0xA` (`0`). Iteration 2 evaluates `L`, pushing `bc(L)` to altstack and exiting **iff** `L.nSeq[27:24] == 0xA` (`1`). Finally `OP_FROMALTSTACK OP_FROMALTSTACK OP_EQUAL` asserts `bc(L) == bc(self)` and leaves a clean altstack.
    - If `self == 0xA`, the loop exits after 1 altstack push and the second `OP_FROMALTSTACK` aborts immediately. If `L != 0xA`, Iteration 3 underflows `OP_DUP`. Self-delegation (`L == self`) and follower-to-follower chains are mathematically impossible because no input can satisfy both `== 0xA` and `!= 0xA`.
    - Because followers never call `OP_INPUTBYTECODE`, follower `opCost` is a strictly constant **`5,376`** (`3` hash iters) regardless of leader unlock size.
- **Zero-change `P2SH20` option:** Legacy `P2SH` (`3...`) deposits simply set `lockingType = "p2sh20"` with zero script changes. Multi-party vaults should default to `P2SH32` (128-bit PQ); `P2SH20` in multi-party setups requires a commit-reveal ceremony to prevent a co-signer from grinding a $2^{80}$ classical `HASH160` collision.
- **Unlocking ABI:**
    - **Follower:** `[leader_idx, prevout_*]` -> **`64B`** unlock (**`105B`** on wire for `leader_idx <= 16`, `106B` for `17..127`, `107B` for `128..32,767`).
    - **Leader:** `[...router_args..., leader_router, prevout_*]` (zero Layer 1 stack constraints).

### Layer 2 — Pluggable Single-`SHA256` `leader_router` Profiles (`Fn <0>`)

All three single-owner routers use zero altstack, single `OP_SHA256` commitments, explicit `OP_EQUALVERIFY`, and the uniform mini-Merkle leaf **`bh = SHA256(SHA256(cds_body) || SHA256(pk))`** (which prevents boundary-splitting attacks and lets both `pk` and `cds_body` scale independently up to 10,000 bytes while keeping every router fixed-size). Every CDS leg binds `spend_script` to `Fn <2>`, hashes it to 32 bytes, appends `curr_txhash (32B) || LE5(curr_vout) (5B)` (`69B` total), verifies `<1> OP_INVOKE OP_VERIFY` strictly *before* executing `<2> OP_INVOKE`, and pushes trailing `<1>` for `CLEANSTACK`.

#### Profile A — Classical Schnorr + Stateless PQ Escape (`router_a`, `105B`, zero altstack)

Policy: `secp0 OR scheme1`. Daily spends use a compact `271B` (`314B` wire) classical unlock—beating `P2PKH` (`~141B` wire) starting at **`N >= 6` inputs**—while keeping both `secp_pk` and the escape `(esc_cds_body, esc_pk)` hidden behind single `SHA256`. Classical `0x61` spends can freely opt in (`nSeq = 0xfaffffff`) or out (`nSeq = 0xffffffff`, e.g. CoinJoin) of aggregation, and PQ Escape spends (`sel = <0>`) **never reveal `secp_pk`**, preventing Shor mempool front-running.

```text
// Main   (sel = <1>): [secp_sig_ht, secp_pk, <1>]  (scriptCode = router_a)
// Escape (sel = <0>): [...args..., esc_sig, esc_pk, spend_script, esc_cds_body, <0>]
OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF                 // Strict {0, 1} selector (closes non-MINIMALIF)
  OP_DUP OP_SHA256 <secp_pk_hash (32B)> OP_EQUALVERIFY
  OP_CHECKSIGVERIFY
OP_ELSE
  OP_DUP <1> OP_DEFINE OP_SHA256
  <2> OP_PICK OP_SHA256 OP_CAT OP_SHA256
  <esc_branch_hash (32B)> OP_EQUALVERIFY            // SHA256(SHA256(esc_cds) || SHA256(esc_pk))
  OP_DUP <2> OP_DEFINE OP_SHA256
  OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
  OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
  OP_SWAP <1> OP_INVOKE OP_VERIFY
  <2> OP_INVOKE
OP_ENDIF
<1>
```

#### Profile B — Dual-Scheme Branchless Merkle (`router_b`, `69B`, zero altstack)

Policy: `scheme0 OR scheme1` (default: `(Schnorr AND PQ_1) OR PQ_2`). Commits to a single 32-byte 2-leaf Merkle root `param_b_root = SHA256(main_bh || esc_bh)` with zero `OP_IF/OP_ELSE` branches—`OP_ROT OP_DUP OP_SIZE OP_EQUALVERIFY OP_ROLL` restricts `sel` to `{0, 1}` and performs a branchless conditional swap with `sibling_hash`. On normal hybrid spends (`sel = <1>`), `esc_pk` and `esc_cds_body` stay completely hidden behind `esc_bh`.

```text
// Entry: [...args..., sig, pk, spend_script, sel, sibling_hash, cds_body]
//   main (scheme0): sel = <1>, sibling_hash = esc_bh
//   esc  (scheme1): sel = <0>, sibling_hash = main_bh
OP_DUP <1> OP_DEFINE OP_SHA256
<4> OP_PICK OP_SHA256 OP_CAT OP_SHA256
OP_ROT OP_DUP OP_SIZE OP_EQUALVERIFY OP_ROLL         // Strict {0, 1} branchless swap
OP_CAT OP_SHA256 <param_b_root (32B)> OP_EQUALVERIFY
OP_DUP <2> OP_DEFINE OP_SHA256
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
OP_SWAP <1> OP_INVOKE OP_VERIFY
<2> OP_INVOKE
<1>
```

#### Profile C — Single-Leg Fixed-Size Pure PQ (`router_c`, `62B`, zero altstack)

Policy: `scheme0` (default: `Pure PQ`, or any single CDS scheme including single-leg hybrid or large-key lattice schemes). Byte-for-byte identical to `router_a`'s `OP_ELSE` branch plus `<1>`, with zero `secp256k1` keys at rest and immune to `secp256k1` deprecation.

```text
// Entry: [...args..., sig, pk, spend_script, cds_body]
OP_DUP <1> OP_DEFINE OP_SHA256
<2> OP_PICK OP_SHA256 OP_CAT OP_SHA256
<c_branch_hash (32B)> OP_EQUALVERIFY                // SHA256(SHA256(cds_body) || SHA256(pk))
OP_DUP <2> OP_DEFINE OP_SHA256
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
OP_SWAP <1> OP_INVOKE OP_VERIFY
<2> OP_INVOKE
<1>
```

*(All three routers—`router_a` (`105B`), `router_b` (`69B`), and `router_c` (`62B`)—also work directly as standalone non-aggregating `P2SH32` redeemScripts without Layer 1 if a caller wants a minimal single-input vault.)*

### Layer 3 — Unified Spend-Time `spend_script` Modes (`Fn <2>`)

Because `nSequence` carries the aggregation opt-in and is committed natively by both modes, Layer 3 collapses to **one unified template per mode** (zero `_agg` / `_single` duplication and zero slot-0 ABI rules).

**Aggregation Safety Rule (all modes & Profile A Classical):** Set `nSequence` nibble 6 `== 0xA` (e.g. `0xfaffffff`) **only** when committing to all transaction inputs and outputs (`ht = 0x61` / `0x41` or `sighash_builder`), and emit **at most one `0xA` leader per `scriptPubKey`** in a transaction. For `ANYONECANPAY`, `SINGLE`, `NONE`, or single-input spends, keep `nSequence` nibble 6 `!= 0xA` (e.g. `0xffffffff`).

#### Mode 1: `cs_cds_sighash` (`12B`, `Fn <3>`) — O(1) Native Sighash Gadget (~855–860 Inputs/TX)

Running `OP_CHECKSIGVERIFY` directly inside `spend_script` alongside `<mid>` would create a circular hash dependency (under CHIP-2025-05, `OP_CHECKSIG` sets `scriptCode = activeBytecode`). Invoking the **constant `12B` sub-function `cs_cds_sighash` (`SHA256 = 0x64d01357...d097`)** as `Fn <3>` breaks that circularity—`OP_CHECKSIGVERIFY` always signs the fixed 12-byte `cs_cds_sighash`:

```text
// cs_cds_sighash (12B constant, Fn <3>): [secp_tx_sig (64B), mid (32B), ht (1B), secp_pk (33B)] -> []
<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY     // Strict 64B BCH Schnorr (Lemma 1)
<2> OP_ROLL OP_CAT                             // secp_tx_sig || ht (65B)
OP_OVER OP_CHECKSIGVERIFY                      // Native C++ O(1) commitment to all inputs/prevouts/outputs/tokens
OP_CHECKDATASIGVERIFY                          // Binds same 64B sig to PQ-signed <mid> (Theorem 1)

// Unified spend_script_cs_cds (92B w/ F=850; args: [secp_tx_sig (64B), filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY              // Spend-time adjustable non-malleable filler
<mid (32B)>                                    // SHA256(SighashPreimage(tx, scriptCode = cs_cds_sighash, ht))
<ht (1B)>                                      // 0x61 when aggregating (nSeq[27:24] == 0xA); any ht when != 0xA
<secp_pk (33B)>                                // Real secp_pk (Profile B) or fresh ephemeral P_eph (Profile C / A Esc!)
<cs_cds_sighash> <3> OP_DEFINE <3> OP_INVOKE
```

**Ephemeral `P_eph` on Pure-PQ Profile C (and Profile A/B Escape):** Theorem 1 ([Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding)) holds **even when the adversary knows $d = \log_G(P)$**. A Profile C (or Profile A/B Escape) wallet generates a fresh `(d_eph, P_eph)` per spend, pins `P_eph`, `mid`, `ht`, and `cs_cds_sighash` inside the SLH-DSA-signed `spend_script`, signs `SHA256(mid)` with `d_eph`, and discards `d_eph`. Even knowing `d_eph`, binding `secp_tx_sig'` to any $m_1 \neq \mathrm{SHA256}(\text{mid})$ requires $\Omega(2^{128})$ quantum queries with $q = 1$ (zero multi-target degradation)—giving Pure-PQ vaults **O(1) fan-in (~855–860 inputs/TX)**, all sighash flags, and native CashTokens today while keeping Mode 2 as a zero-`OP_CHECKSIG` fallback.

#### Mode 2: `sighash_builder` (`270B`, `'PQV-SH\x05\x00'`) — Zero-`OP_CHECKSIG` Full-TX Fallback (~150–247+ Inputs/TX)

When zero `OP_CHECKSIG` execution is required (Profile A/B Q-Day escape or Profile C after `secp256k1` deprecation), `spend_script` embeds the pure `(0 -> 1)` `sighash_builder` (`SHA256 = 0x248f0deb...ac67`):

```text
// Unified spend_script_sighash_builder (args: [filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY
sighash_builder
<sighash_digest (32B)> OP_EQUALVERIFY
```

`sighash_builder` (`[] -> [sighash_digest (32B)]`) is completely Layer-1-agnostic, registers three rare-path helper functions (`<3>` `s16_flush` 11B, `<4>` `tok_in_prefix` 32B, `<5>` `tok_out_prefix` 30B) to avoid CHIP-2021-05's 100-`opCost` skipped-branch penalty in hot loops, and packs fixed-width records into three **SHA256-S16** streaming accumulators flushed at exact 16-block (`1,015B`) SHA-256 boundaries:

- **SHA256-S16 streaming rule:** Initialize `state = LE32(ivNum)` (`32B`) and `payload_len = 0` (excluding the 32B IV). After appending each record (all `<= 114B <= 982B`), if `len(state) > 1,014`, replace `state` with `SHA256(state[0..1014] || 0x00) || state[1014..]`. Finalize with `SHA256(state || LE8(payload_len) || 0x01)`. Distinct 32B IVs, `0x00`/`0x01` domain tags, and `LE8(payload_len)` make every stream injective and extension-free.
- **Integer encodings (`OP_NUM2BIN` sign-magnitude LE):** `LE4` for tx-local counts/indices (`inIdx`, `inCnt`, `outCnt`); `LE5` for 32-bit wire fields (`ver` in `{1, 2}` under BCH consensus, `locktime`, `vout`, `seq`—identical to unsigned 5B LE on `[0, 2^32 - 1]`); `LE8` for satoshi values, FT amounts, and `payload_len`.
- **Stream 1 (`in_hash`, `IV = LE32(1)`, `i = inCnt - 1` down to `0`):** Fixed `42B` wire records: `txhash (32B) || LE5(vout) || LE5(seq)` (committing directly to every input's `nSequence` aggregation nibble).
- **Stream 2 (`prevout_hash`, `IV = LE32(2)`, `i = inCnt - 1` down to `0`) & Stream 3 (`out_hash`, `IV = LE32(3)`, `j = outCnt - 1` down to `0`):**
    - `41B` BCH-only (`cat == ""`): `LE8(val) || 0x00 || SHA256(bc)` (computed via `<9> OP_NUM2BIN`, exact for $0 \le \text{val} < 2^{63}$).
    - `114B` Token-bearing (`cat != ""`): `LE8(val) || 0x01 || LE8(tamt) || pad33(cat) || SHA256(comm) || SHA256(bc)`, where `pad33(cat) = (cat || 0x00)[0..33]` appends `0x00` to 32-byte FT/immutable categories while preserving 33-byte mutable (`0x01`) and minting (`0x02`) categories.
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

### Clean Wallet Upgrade Path (`OP_SIGHASH` & Overloaded `OP_CHECKDATASIG`)

The 3-layer separation provides a direct, non-disruptive upgrade path as future Bitcoin Cash protocol upgrades activate—preserving the exact same wallet custody model, aggregation semantics, and `105B`-wire followers while shrinking contract and witness sizes dramatically:

1. **Layer 3 — Offline Upgrade to `OP_SIGHASH`[\[18\]](https://gitlab.com/0353F40E/sighash) (Zero UTXO Migration):** Because `spend_script` is chosen at spend time, already-funded dormant v5.0 vaults immediately replace both `cs_cds_sighash` (`12B` + `64B` Schnorr sig + `33B` pubkey + `32B` `mid`) and `sighash_builder` (`270B`) with a compact native `OP_SIGHASH` check (`~40B` `spend_script`), achieving O(1) ~855-input fan-in with native CashTokens support and zero `OP_CHECKSIG` execution without ever moving dormant UTXOs.
2. **Layer 2 — Native Overloaded `OP_CHECKDATASIG` (`CHIP-2026-06`)[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs):** Once `OP_CHECKDATASIG` natively supports PQ and hybrid compound keys, new vaults keep the exact same `62B` outer shell, `nSequence` follower aggregation, Layer 2 policy topologies (`A`, `B`, `C`, `MMR`), and Layer 3 `spend_script`s—while collapsing the `570B`–`607B` Script `cds_body` plug-ins into a single native `OP_CHECKDATASIG` opcode and eliminating the `850B`–`1,093B` VM-budget filler `F` altogether (trimming SLH-DSA leader unlocks by `~1.5 KB` and removing Script verification overhead).

## Cryptographic Plug-Ins, Canonical Registry, and Reference Artifacts

### Plug-In Contract and Reserved Function Registry

Any custom PQ `CheckDataSig` body plugged into `plugin_main_pq_cds_body` or `plugin_esc_pq_cds_body` must satisfy five invariants:

1. **Stack interface:** `(3 -> 1)` taking `[pq_sig, msg, pq_pk]` and returning `[valid (bool)]`, leaving all deeper stack items untouched.
2. **Strict `NULLFAIL` (empty check first):** Check `len(pq_sig) == 0` *before* validating `pq_pk` length, returning `<0>` iff `len(pq_sig) == 0` and aborting on any non-empty invalid signature, key, or length mismatch.
3. **Length validation:** Validate `pq_sig` and `pq_pk` lengths internally on the non-empty branch.
4. **Altstack hygiene:** Restore the altstack to its exact pre-call state on every non-aborting return path.
5. **Namespace isolation:** Never define or collide with the vault's six contiguous reserved function IDs `<0>..<5>` (`0x`, `0x01..0x05`); use a dedicated multi-byte namespace such as `'SLH' || ScriptNum`.

| Function ID | Name | Registration | Stack Input (Bottom to Top) | Stack Output | Role |
| --- | --- | --- | --- | --- | --- |
| 0x (<0>) | leader_router | prevout_a / b / c / ms | [...router_args...] | [<1>] (or [N]) | MASTed Layer 2 profile authorization router |
| 0x01 (<1>) | Branch CDS body | router_a / b / c | [sig, msg_69B, pk] | [valid (bool)] | Lazy-loaded hybrid_cds or PQ CDS plug-in |
| 0x02 (<2>) | spend_script | router_a / b / c | [...args...] | [] | Signed spend-time Layer 3 verification script |
| 0x03 (<3>) | cs_cds_sighash / s16_flush | spend_script / sighash_builder | Mode 1: [sig, mid, ht, pk] / Mode 2: [buf] | Mode 1: [] / Mode 2: [flushed] | Mode 1 constant 12B scriptCode OR Mode 2 S16 flush |
| 0x04 (<4>) | tok_in_prefix | sighash_builder | [i, cat] | [i, 82B token prevout prefix] | Mode 2 token-bearing prevout record builder |
| 0x05 (<5>) | tok_out_prefix | sighash_builder | [j, cat] | [j, 82B token output prefix] | Mode 2 token-bearing output record builder |
| 0x534c48, 0x534c4801..0x534c480f | wots_chain_0..15 | slhdsa_init | [prefix, x] | [x_15] | Dynamic WOTS+ hash chains (d = 0 at 'SLH', d = 1..15 at 'SLH'\|\|byte(d)) |
| 0x534c4810 | fn_merkle | slhdsa_init | [adrs_prefix, auth, idx, node] | [root_node] | Shared FORS & XMSS Merkle path walker (48B) |
| 0x534c4811 | fn_wots_pk | slhdsa_init | [layer_tree, kp_be4, wots_sig, msg] | [wots_pk_16B] | Backward WOTS+ checksum, 35-chain dispatch, WOTS_PK (121B) |

### Zero-`OP_CHECKSIG` Hybrid CDS Prefix (`hybrid_cds_prefix`, `36B`)

`hybrid_cds_prefix` (`SHA256 = 0xfdf19b76...bbb2`) is a pure `(4 -> 3)` adapter `[compound_sig, msg, compound_pk, pq_tag] -> [pq_sig, msg, pq_pk]` (or `['', msg, compound_pk]` when empty, without touching the altstack) with zero `OP_CHECKSIG` calls:

1. Parses `compound_pk = secp_pk (33B) || dispatch (1B) || pq_pk` and asserts `dispatch == pq_tag`.
2. Parses `compound_sig = 0x40 || secp_cds_sig (64B) || pq_sig (>= 1B)` (omitting `ht`, reusing the verified minimal ScriptNum `0x40` directly as the `OP_SPLIT` index, and rejecting 0-byte `pq_sig` via `OP_SIZE OP_VERIFY` under strict `NULLFAIL`).
3. Executes `OP_CHECKDATASIGVERIFY` on `(secp_cds_sig, msg, secp_pk)` (hashing `msg` internally with SHA-256 for `secp256k1`) and forwards `msg` unchanged to the Pure PQ CDS plug-in.

### Optimized FIPS 205 Pure SLH-DSA-SHA2-128s Plug-In (`slhdsa_cds`, `570B`)

Implementing FIPS 205 Pure SLH-DSA-SHA2-128s[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) (Algorithm 24, `ctx = ""`, `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `w = 16`, `m = 30`) with `slhdsa_pk = PK.seed (16B) || PK.root (16B)` and `slhdsa_sig = R (16B) || SIG_FORS (2,912B) || SIG_HT (4,928B)`. Compared to `rev3.0`'s `613B` verifier, `v5.0` saves **`43B`** and **`~966k` `opCost`** (`~6.96M` -> `~5.99M` average `opCost`) across the two outer hot loops while keeping hash iterations at the FIPS 205 theoretical minimum (`4,316` avg):

- **`slhdsa_init` (`253B`, `(0 -> 0)` stack-neutral):** Dynamically synthesizes and registers the 18 `'SLH'`-namespaced helpers (`0x534c48` for `d = 0` so `fn_wots_pk` dispatches `<0x534c48> OP_SWAP OP_CAT` without `<1> OP_NUM2BIN`, `0x534c4801..0x534c480f` for `d = 1..15`, plus embedded `wots_step_suffix` `7B`, `fn_merkle` `48B` exiting on `OP_SIZE OP_NOT` with `<2> OP_MOD`, and `fn_wots_pk` `121B` walking chains `34 -> 0` over 140-bit `(msg << 12) + csum`).
- **`slhdsa_cds_core` (`317B`, `(3 -> 1)` reusable):** Matches native `OP_CHECKDATASIG` arity `[slhdsa_sig, msg (<= 9,950B), slhdsa_pk] -> [valid]` with strict `NULLFAIL`, randomized `H_msg`, 14-tree height-12 FORS, 7-layer height-9 XMSS hypertree, and exact altstack cleanup.

### Canonical Module Registry

Every parameter-free v5.0 module has a universal constant **SHA-256 of bytecode** across all vaults (cryptographically pinning every opcode and constant):

| Module | Size | SHA-256 of Bytecode | Role |
| --- | --- | --- | --- |
| cs_cds_sighash | 12B | 0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097 | Fn <3> (Mode 1): constant 12B scriptCode for O(1) CS+CDS |
| hybrid_cds_prefix | 36B | 0xfdf19b761ebb5a29a1edff6e1d40a9c5024cfb21232dd0c3c317ed8a23c8bbb2 | Zero-CS (4 -> 3) hybrid CDS adapter |
| s16_flush | 11B | 0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c | Fn <3> (Mode 2): SHA256-S16 1,015B block flush helper |
| tok_in_prefix | 32B | 0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f | Fn <4> (Mode 2): 114B token prevout prefix builder |
| tok_out_prefix | 30B | 0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e | Fn <5> (Mode 2): 114B token output prefix builder |
| sighash_builder | 270B | 0x248f0deb8fec9fbf8c8fac8fe5027d62eaf523ea844e74b832124c5fb653ac67 | Zero-CS 3-stream SHA256-S16 'PQV-SH\x05\x00' (0 -> 1) |
| slhdsa_init | 253B | 0xef8bbab580a66adcab9895077ae96d2d56347ec4681f2d07e607307b47d959b8 | Stack-neutral (0 -> 0) registrar for 'SLH' & 'SLH'\|\|0x01..0x11 |
| slhdsa_cds_core | 317B | 0x09403295963bc086e4a873e239773bca8f43ec4158d9772c11a01f5fd3e2bf0c | Reusable (3 -> 1) strict-NULLFAIL SLH-DSA core |
| slhdsa_cds | 570B | 0xe184f0a42cfd1f1068a1af900fda0119bd558be5f5ee48b750adee0a218e4518 | 1-shot (3 -> 1) plug-in: slhdsa_init \|\| slhdsa_cds_core |
| hybrid_cds | 607B | 0x0aabbbe6bd23699d02c7654f0be9f73134e01612bc413b3271f82695a7da55ed | 1-shot (3 -> 1): <0x08> \|\| hybrid_cds_prefix \|\| slhdsa_cds |
| ms_witness_pin | 31B | 0x18ab0b9eb944fd0dd179b76e9f0932dbf595cb0b3f9b9a9924132d0a78def23b | Layer 3 (2 -> 0) generalized multisig witness pin (1..127B guard) |

*(Parameterized templates embed per-vault hashes/parameters and therefore have no single constant SHA-256 of bytecode. All `62B` outer shells share exact fixed prefix `0x748c6376a820` (`6B`) and suffix `0x880089008a67c06576c76bcb01188e60975a9c666c6c8768` (`24B`) around the 32-byte `leader_router_hash`. For node-RPC/indexer pattern recognition only, normalized push-stripped bytecode pattern fingerprints are: `prevout_*` `0x7afae434987b68c21a7f034ab3febe22fdcd0df6bc69249a24483da802035ad6`, `router_a` `0x59a292a300b7d4415e7a6fd20e33d5f3a9a5d2a25a4bb2f54f134f7b2cd77a69`, `router_b` `0xa70c16abd6af63d166c341d4a7908ec34b79e60089edbed5428852dc8e73f5a8`, `router_c` `0x52b69c83293cc784e0a7b237d7be82448a62cce1339a9d3fd208ef23d98e8283`, and `router_ms` `0xc7e6cf553fad9e9fa61dd07d110ab19d00fc97190d28254b0f7429eaa93d1a3a`.)*

### Reference Templates and Production Deployments

- **Unified `v5.0` Vault (Profiles A, B, C, SLH-DSA-128s):** [template](templates/pq-vault-v5-slhdsa-128s.template.json) · [digest verifier](templates/pq-vault-v5-slhdsa-128s.template.check.mjs) · [`BCH_2026_05` real FIPS 205 VM tests & benchmarks](templates/pq-vault-v5-slhdsa-128s.template.test.mjs)
- **Standalone MMR `M`-of-`N` Multisig (`router_ms`, [Appendix D](#appendix-d--scheme-agnostic-mmr-m-of-n-multisig-profile-router_ms)):** [template](templates/pq-vault-v5-mmr-multisig.template.json) · [verifier](templates/pq-vault-v5-mmr-multisig.template.check.mjs) · [VM tests & `(M, N)` benchmark](templates/pq-vault-v5-mmr-multisig.template.test.mjs)
- **Production Deployment & Formal Verification (`rev3.0`):** **[PQVault](https://pqvault.cash)** ([Overview](https://about.pqvault.cash) · [GitHub](https://github.com/mainnet-pat/pq-vault) · [Formal Verification](https://pqvault.cash/docs/formal-verification)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) by `mainnet_pat` — non-custodial, RAM-only Web Worker wallet deploying [`rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0)'s `317B` wrapper (`P2SH20`/`P2SH32`, BCH + CashTokens), formally verified across Lean 4 (143 theorems, 0 `sorry`, 0 custom axioms), Z3 SMT (38,347/38,347 BCHN vectors, 56/56 contract proofs), and a BCHN C++20 differential oracle (212/212 vectors). Historical 3-layer `rev4.1` mainnet spend vectors (all 6 single-owner paths) are preserved under the `rev4.1` tag.

## Operational Boundaries, VM Budgets, and Fan-In Benchmarks

Under `BCH_2026_05` standard relay rules, each input with `L = len(unlockingBytecode) <= 10,000` receives `opCostLimit = (L + 41) * 800`, `hashLimit = floor((L + 41) / 2)`, and `sigChecksLimit = floor((L + 41) / 43)`. Across `7 * 35 = 245` WOTS+ chains, the optimized `570B` `slhdsa_cds` over the fixed `69B` CDS payload averages **`5,994,000` `opCost`** (calibrated directly in CashVM with real `@noble/post-quantum` FIPS 205 signatures) and **`4,316` hash iterations** (`576` fixed + `3,740` avg WOTS+, standard deviation `~159` iters / `~129k` `opCost`, with zero extra `H_msg` blocks because `119B + 9B pad = 128B` exact).

### Unlocking Size Breakdown (SLH-DSA-128s)

| Input Type | Unlocking Size L | Wire Input Size | Spend-Time Filler F | Notes |
| --- | --- | --- | --- | --- |
| Follower (Profiles A, B, C, MMR) | 64B (leader_idx <= 16) | 105B (106B <= 127; 107B <= 32,767) | 0B | Constant 5,376 opCost / 3 hash iters (vs 84,000 / 52 limits) |
| Profile A Classical Leader | 271B | 314B | 0B | 36,711 opCost; beats P2PKH at N >= 6 inputs |
| Profile B Hybrid Leader (cs_cds_sighash) | 9,780B | 9,823B | 850B | Constant O(1) cost; +563 hash (~3.54 sigma) / +1.73M opCost headroom |
| Profile C Pure-PQ Leader (cs_cds_sighash) | 9,603B | 9,646B | 850B (or 1,000B) | Constant O(1) cost; +480 hash / +1.64M opCost (+555 hash / ~3.49 sigma at F=1,000) |
| Profile A Escape Leader (sighash_builder) | 10,000B exact | 10,043B | 1,048B | Zero OP_CHECKSIG; max 8,032,800 opCost / 5,020 hash ceiling |
| Profile B Escape Leader (sighash_builder) | 10,000B exact | 10,043B | 1,052B | Zero OP_CHECKSIG; max 8,032,800 opCost / 5,020 hash ceiling |
| Profile C Pure-PQ Leader (sighash_builder) | 10,000B exact | 10,043B | 1,093B | Zero OP_CHECKSIG; max 8,032,800 opCost / 5,020 hash ceiling |

*(If pairing Profile B Hybrid with Mode 2 `sighash_builder`, cap spend-time filler at `F <= 916B` to stay within `L <= 10,000B`.)*

### Table 1 — O(1) `cs_cds_sighash` and Profile A Classical Fan-In (`BCH_2026_05` Standard Relay)

Measured in [templates/pq-vault-v5-slhdsa-128s.template.test.mjs](templates/pq-vault-v5-slhdsa-128s.template.test.mjs) (BCH-only `P2SH32` inputs, 1 `P2SH32` output, `F = 850`, `leader_idx = 0`). Because `OP_CHECKSIGVERIFY` is O(1) in CashVM cost and `spend_script` is unified for single and aggregating spends, leader sizes and budgets are strictly constant for all `N >= 1` (**Profile A Classical:** `271B`, `36,711` `opCost`; **Profile B Hybrid:** `9,780B`, `+1,728,593` `opCost` / `+563` hash headroom, `~3.54` sigma; **Profile C Pure-PQ:** `9,603B`, `+1,642,751` `opCost` / `+480` hash headroom, or `+555` hash / `~3.49` sigma at `F = 1,000`):

| Inputs (N) | Profile A Classical TX Size | Profile B Hybrid TX Size | Profile C Pure-PQ TX Size | Follower opCost / Hash |
| --- | --- | --- | --- | --- |
| 1 | 368B | 9,877B | 9,700B | 0 / 0 |
| 10 | 1,313B | 10,822B | 10,645B | 5,376 / 3 |
| 50 | 5,513B | 15,022B | 14,845B | 5,376 / 3 |
| 100 | 10,763B | 20,272B | 20,095B | 5,376 / 3 |
| 500 | 52,765B | 62,274B | 62,097B | 5,376 / 3 |
| 840 | 88,465B | 97,974B | 97,797B | 5,376 / 3 |

Both **Profile B and Profile C scale to ~855–860 SLH-DSA-128s inputs per 100 KB TX** with zero VM-budget degradation, and **Profile A Classical** sweeps up to **~945–950 inputs**.

### Table 2 — O(N) Zero-`OP_CHECKSIG` `sighash_builder` Fan-In (`L = 10,000B` Exact)

Measured for Profile B Escape (`F = 1,052`, `opCostLimit = 8,032,800`, `hashLimit = 5,020`, BCH-only `P2SH32` inputs, 1 `P2SH32` output; Profile A Escape and Profile C match within `< 2k` `opCost`):

| Inputs (N) | Est. TX Size | Wrapper opCost | Wrapper Hash Iters | Proj. SLH Avg opCost | opCost Headroom | Proj. SLH Avg Hash | Hash Headroom |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10,097B | 47,916 | 36 | 6,041,874 | +1,990,926 | 4,352 | +668 |
| 10 | 11,042B | 112,944 | 57 | 6,106,902 | +1,925,898 | 4,373 | +647 |
| 50 | 15,242B | 441,969 | 151 | 6,435,927 | +1,596,873 | 4,467 | +553 |
| 100 | 20,492B | 844,992 | 269 | 6,838,950 | +1,193,850 | 4,585 | +435 |
| 150 | 25,742B | 1,248,222 | 386 | 7,242,180 | +790,620 | 4,702 | +318 |
| 200 | 30,992B | 1,654,137 | 504 | 7,648,095 | +384,705 | 4,820 | +200 |
| 225 | 33,617B | 1,857,232 | 562 | 7,851,190 | +181,610 | 4,878 | +142 |
| 245 | 35,717B | 2,020,063 | 610 | 8,014,021 | +18,779 | 4,926 | +94 |
| 247 | 35,927B | 2,035,608 | 614 | 8,029,566 | +3,234 | 4,930 | +90 |

Even under complete `secp256k1` deprecation, **150 pure-PQ inputs** consolidate in `~25.7 KB` with `+791k` `opCost` / `+318` hash headroom (~98% first-try pass rate), **200 inputs** pass on first try ~90% of the time in `~31 KB`, and **247–265+ inputs** succeed in `~36 KB` with hedged `opt_rand` rerolls. *(Token-bearing inputs—which invoke `tok_in_prefix`, hash `comm`, and emit `114B` records flushing `SHA256-S16` ~2.8x more often—or many outputs add extra `opCost` per input/output and reduce Mode 2's ceiling proportionally; Mode 1 `cs_cds_sighash` remains O(1) regardless of tokens or outputs.)*

## Security Analysis

The formal cryptographic proof of CS + CDS binding appears in [Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding).

| Vector | Defense & Bound |
| --- | --- |
| Classical break of PQ_1 (Profile B Hybrid) | hybrid_cds_prefix OP_CHECKDATASIGVERIFY enforces secp256k1 Schnorr EUF-CMA over fixed 69B CDS payload |
| Quantum break of secp256k1 (Profiles B & C, A Escape) | FIPS 205 Pure SLH-DSA-128s + Theorem 1 (128-bit QROM binding in cs_cds_sighash) |
| Boundary-splitting on packed (cds_body, pk) hash | Mini-Merkle bh = SHA256(SHA256(cds_body) \|\| SHA256(pk)) hashes fixed 32B digests before OP_CAT |
| Untrusted spend_script mutating stack before sig check | All routers verify sig via <1> OP_INVOKE OP_VERIFY strictly before executing <2> OP_INVOKE |
| Dangling or injected stack items | All routers push trailing <1> (or N >= 1 in router_ms); CLEANSTACK aborts unless spend_script leaves [] |
| Paired / self-delegating / chained follower bypass | Follower loop enforces mutual exclusion: self.nSeq[27:24] != 0xA AND leader.nSeq[27:24] == 0xA |
| Unauthorized follower attachment on partial sighash | BIP143 signs curr.nSequence unconditionally under every flag; non-agg spends keep nibble 6 != 0xA |
| Dual-leader follower leader_idx malleability | Both BIP143 (hashSequence) and sighash_builder (Stream 1) commit to every input's nSequence; wallet emits <= 1 0xA leader |
| Quantum ECDSA sign-flip forgery (R_1 = -R_2) | Strict 64B Schnorr enforcement in hybrid_cds_prefix (<0x40>) and cs_cds_sighash (<64> OP_NUMEQUALVERIFY) |
| Branch-selector malleability (non-MINIMALIF) | OP_DUP OP_SIZE OP_EQUALVERIFY admits only "" (0) and 0x01 (1) in both router_a and router_b |
| Swapping router, key, PQ CDS body, or filler | 32B P2SH32 / OP_SHA256 commitments + exact filler OP_EQUALVERIFY inside signed spend_script |
| Quantum / key-holder TXID malleability | Holder of secp_sk (or ephemeral d_eph in Mode 1) can re-sign same M; transaction effects remain invariant |
| Replay of bugged or loose spend_script across UTXOs | All routers unconditionally append curr_txhash \|\| LE5(curr_vout) (37B) to signed message before <1> OP_INVOKE |

### Malleability Boundaries

- **Against classical third parties:** Every push in Profiles A, B, and C—including fillers, `spend_script`, router, and follower `[leader_idx, prevout_*]`—is cryptographically bound or hash-pinned (assuming wallets emit at most one `nSeq[27:24] == 0xA` leader per `scriptPubKey` per transaction and Mode 2 signers enforce the CashTokens refusal rule).
- **Under quantum exposure:** On Mode 1 (`cs_cds_sighash`), a quantum attacker recovering `d` (or `d_eph`) in the mempool can re-sign the *exact same* `M = SHA256(mid)`, mutating TXID without altering any input, output, or token (workflows requiring unconfirmed child transactions or CPFP under live Q-Day conditions should use Mode 2). On Mode 2 (`sighash_builder` on Profile B Escape, Profile C, or unspent Profile A Escape), even TXID is post-quantum non-malleable. *(If a Profile A address was improperly reused after a classical spend so `secp_pk` is public, a quantum attacker recovering `secp_sk` can already spend the address classically by design.)*

## Ecosystem Integration and Limitations

### CoinJoin, CashFusion, and Multi-Address Batching

- **Multi-address batching:** Distinct v5.0 vault addresses (mixing Profiles A, B, C, or MMR multisig) aggregate independently in the same transaction.
- **CoinJoin / CashFusion:** Receiving is a standard `35B` `P2SH32` (or `23B` `P2SH20`) output. Mode 1 (`cs_cds_sighash`) scales O(1), supports every BCH sighash flag, and lets `0x61` inputs cleanly opt out of aggregation simply by keeping `nSequence = 0xffffffff`. Because SLH-DSA is stateless, aborted or retried interactive rounds carry zero key-reuse risk.

### Post-Quantum Migration Readiness (`CHIP-2026-12`)

Draft `CHIP-2026-12`[\[14\]](https://gitlab.com/0353F40E/pqcm) explores deprecating standalone `secp256k1` opcodes after native PQ activation. Every v5.0 profile survives without a consensus carve-out: **Profiles A & B** switch to the hidden Escape branch (`<0>`) with Mode 2 `sighash_builder`, and **Profile C** simply switches `spend_script` from Mode 1 to Mode 2 at spend time (zero key rotation).

### Double-Spend Proofs (DSP v2)

Because `prevout_*` does not execute `OP_CHECKSIG` at top level, v5.0 uses a DSP v2 extension matching the exact fixed prefix/suffix bytes of the `62B` shell (never a push-stripped pattern fingerprint), canonical routers (`router_a`/`b`/`c`), and canonical `spend_script` templates. A complete DSP pairs any two distinct conflicting spend commitments to the same disputed outpoint `U` (leader + leader, leader + follower, or follower + follower, with distinct signatures / transaction digests):

- **Universal O(1) CDS-leg leader proof (any `spend_script`):** Two valid branch-CDS authentications (full `hybrid_cds` on Profile B `sel = <1>`, or `esc_cds_body`/`pq_cds_body` on pure-PQ legs) over `(SHA256(spend_script_1) || U_37B)` and `(SHA256(spend_script_2) || U_37B)` for the same 37-byte outpoint `U_37B = txhash (32B) || LE5(vout) (5B)` with `pq_sig_1 != pq_sig_2` (or `sel_1 != sel_2`). Works for any future custom `spend_script`, fires on key-holder re-signs, and blocks both classical `PQ_1`-break forgeries and quantum `secp_tx_sig`-only bystander alarms.
- **Profile A Classical leader proof (`sel = <1>`):** Verify `OP_SHA256(secp_pk) == param_secp_pk_hash` inside `router_a` and check the `OP_CHECKSIG` signature with `scriptCode = router_a` (paired with either a second `sel = <1>` BIP143 pushdata proof or a conflicting `sel = <0>` Escape branch-CDS proof).
- **Profile A Classical O(N) follower proof (`sel = <1>`, `curr_outpoint != U`):**
    1. Verify disputed outpoint `U`'s locking bytecode matches the `P2SH32`/`P2SH20` lock of `prevout_a` and `SHA256(secp_pk) == param_secp_pk_hash` inside `router_a`.
    2. Supply `nVersion`, `curr_value`, `nLockTime`, all `inCnt` 36-byte BIP143 outpoints (`hashPrevouts`, confirming `curr_outpoint` at `leader_idx` and `U` at `k != leader_idx`), and the leader's `curr.nSequence` (verifying `(curr.nSequence >> 24) & 0x0f == 0x0a`), with opaque `hashUtxos` (present iff `ht == 0x61`, `0B` if `ht == 0x41`), `hashSequence` (safe to leave opaque because the owner's `SIGHASH_ALL` signature binds same-`scriptPubKey` `U` regardless of `U`'s sequence nibble), and `hashOutputs`.
    3. Verify `secp_sig_ht` (`ht in {0x41, 0x61}`) over the reconstructed BIP143 preimage with `scriptCode = router_a`.
- **Mode 1 (`cs_cds_sighash`) O(N) follower proof (`curr_outpoint != U`):**
    1. Verify disputed outpoint `U`'s locking bytecode matches the `P2SH32`/`P2SH20` lock of `prevout_*`.
    2. Verify the leader's full branch-CDS authentication over `SHA256(spend_script) || curr_outpoint_37B` and confirm `spend_script` matches canonical `spend_script_cs_cds` with `ht in {0x41, 0x61}`.
    3. Supply `nVersion`, `curr_value`, `nLockTime`, all `inCnt` 36-byte BIP143 outpoints (`hashPrevouts`, confirming `curr_outpoint` at `leader_idx` and `U` at `k != leader_idx`), and the leader's `curr.nSequence` (verifying `(curr.nSequence >> 24) & 0x0f == 0x0a`), with opaque `hashUtxos` (included iff `ht == 0x61`, `0B` if `ht == 0x41`), `hashSequence` (safe to leave opaque as above), and `hashOutputs`, and verify `SHA256(preimage) == mid` with `scriptCode = cs_cds_sighash` (`12B`).
- **Mode 2 (`sighash_builder`, `'PQV-SH\x05\x00'`) O(N) follower proof (`curr_outpoint != U`):**
    1. Verify `U`'s locking bytecode matches `prevout_*` (blocking unrelated CoinJoin co-participants from being cited).
    2. Verify the leader's full branch-CDS authentication over `SHA256(spend_script) || curr_outpoint_37B` and confirm `spend_script` matches canonical `spend_script_sighash_builder` (`filler_check || sighash_builder || <sighash_digest> OP_EQUALVERIFY`).
    3. Check header bounds (`1 <= inCnt < 2^31`, `1 <= outCnt < 2^31`, `0 <= inIdx < inCnt`).
    4. Supply all `inCnt` 42-byte Stream 1 records (keeping `prevout_hash` and `out_hash` opaque), reconstruct `in_hash` in reverse order via `SHA256-S16` (`IV = LE32(1)`), verify `SHA256('PQV-SH\x05\x00' || ...) == sighash_digest`, verify record `inIdx` equals `curr_outpoint` and has `(seq >> 24) & 0x0f == 0x0a`, and verify `U` appears at index `k != inIdx` with `(seq_k >> 24) & 0x0f != 0x0a` (identifying `U` as a follower; any `U` spending as a `0xA` leader uses the cheaper O(1) leader proof directly).

### Limitations

- **Single-address aggregation only:** Followers must share the exact same `scriptPubKey` as their leader (cross-address aggregation requires a CashToken delegation tier such as Quantumroot).
- **Standalone vault scope:** Not intended for embedding inside composite scripts (relies on `OP_DEPTH`); use `rev3.0` ([Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b)) for inline `OP_CHECKSIG` composability.
- **Mode 2 CashTokens caveat:** Applies only to zero-`OP_CHECKSIG` `sighash_builder`; Mode 1 has full native CashTokens commitments.
- **Tail VM-limit retry (<0.05%) & signing latency (~0.6 s in C):** Wallets must evaluate leaders locally against `BCH_2026_05` limits and re-sign with fresh `opt_rand` on rare WOTS+ tail outliers.

## Conclusion

Revision 5.0 delivers stateless, deprecation-proof post-quantum custody on Bitcoin Cash today with zero consensus changes: one immutable `62B` `P2SH` shell, `105B`-wire `nSequence`-committed followers (BIP 68 / `OP_CSV` compatible, `5,376` `opCost`), four pluggable single-owner and MMR multisig profiles in natural `A -> B -> C` deployment order, an optimized `570B` / `~5.99M`-`opCost` SLH-DSA verifier, unified spend-time `spend_script`s scaling to ~855–860 SLH-DSA inputs/TX (~150–247+ without `OP_CHECKSIG`), and a clean upgrade path to native `OP_SIGHASH` and overloaded `OP_CHECKDATASIG`.

## Appendix A — Cryptographic Soundness Proof for CS + CDS Binding

We prove the 128-bit QROM soundness of binding `OP_CHECKSIGVERIFY` (CS) and `OP_CHECKDATASIGVERIFY` (CDS) through a shared 64-byte BCH Schnorr signature in `cs_cds_sighash` (as well as in `rev3.0`'s `hybrid_prefix`). Crucially, the quantum binding theorem requires **no secrecy** of the `secp256k1` private key $d$, establishing identical 128-bit PQ soundness for **both** Profile B (persistent `secp_pk`) and Profile C / Profile A Escape (throwaway ephemeral `P_eph`).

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

    With a fresh ephemeral $P_{\text{eph}}$ per spend (Profile C, Profile A/B Escape, or optionally in Profile B Hybrid's `cs_cds_sighash`), **$q = 1$ strictly**, achieving the full $\Omega(2^{256})$ classical / $\Omega(2^{128})$ quantum Grover bound with zero multi-target degradation.

### Theorem 2 (End-to-End Unforgeability)

Spending any v5.0 `P2SH32` vault (leader or follower) on an unauthorized transaction implies at least one of:

1. **Hash-commitment break:** Breaking 256-bit preimage/second-preimage resistance of `P2SH32`, `router_*_hash`, `OP_SHA256` branch/key commitments, or `SHA256(spend_script)` ($\Omega(2^{128})$ quantum queries; sole-owner `P2SH20` retains practical $\sim 80$-bit quantum preimage security due to poor Grover parallelization).
2. **Profile B classical break ($\mathcal{A}_{\text{class}}$):** Forging BCH Schnorr under `secp_pk` on the 69-byte CDS payload (holds even under a total break of `PQ_1`).
3. **Post-quantum forgery or binding break ($\mathcal{A}_{\text{quant}}$ on Profiles B/C or unspent Profile A Escape):** Either forging FIPS 205 Pure SLH-DSA-SHA2-128s over the 69-byte CDS payload (128-bit PQ EUF-CMA), breaking Theorem 1's SHA-256 binding in `cs_cds_sighash` ($\Omega(2^{128}/\sqrt{q})$ quantum for $m_1 \neq M$), finding a BIP143 double-SHA-256 sighash second-preimage/collision for $m_1 = M$ ($\Omega(2^{128})$ quantum second-preimage / $\Omega(2^{85})$ BHT collision in interactive chosen-TX protocols), or finding a SHA-256 second-preimage/collision in `'PQV-SH\x05\x00'` ($\Omega(2^{128})$ / $\Omega(2^{85})$).
4. **Profile A classical spend ($\mathcal{A}_{\text{class}}$ only):** Forging BCH Schnorr under `secp_pk` (by design, Profile A trades post-spend reuse PQ safety for classical daily UX and Q-Day escape readiness on unspent addresses).

## Appendix B — Signer, Wallet, and Custom Plug-In Obligations

- **Key derivation:** Derive `secp_sk`, primary PQ seed, and independent escape PQ seed from one master seed with distinct domain separators; expand every 48-byte FIPS 205 seed (`SK.seed(16) || SK.prf(16) || PK.seed(16)`) via a KDF/XOF (never zero-pad `PK.seed`). For Profile A HD wallets, derive a fresh `esc_pk` per address index so `esc_branch_hash` revealed on classical spends never links addresses.
- **Aggregation `nSequence` rule (all profiles):** For aggregating spends (`N > 1`), designate **exactly one** `leader_idx` per `scriptPubKey`, set its `nSequence` nibble 6 `== 0xA` (`0xfaffffff`, or `0x0a00xxxx` / `0x0a40xxxx` for BIP 68 / `OP_CSV`—remembering that any `nSequence != 0xffffffff` enables consensus `nLockTime` enforcement), set every same-`scriptPubKey` follower's `nSequence` nibble 6 `!= 0xA` (`0xffffffff`), and unlock each follower as `[pushNum(leader_idx), pushBytes(prevout_*)]`. For single-input or partial-sighash spends, keep leader `nSequence` nibble 6 `!= 0xA` (`0xffffffff`).
- **Signing pipeline — Mode 1 (`cs_cds_sighash`, Profiles B, C, or A Escape):**
    1. Set `ht = 0x61` when aggregating (`nSeq[27:24] == 0xA`); any BCH sighash flag is allowed when `nSeq[27:24] != 0xA`.
    2. Compute `mid = SHA256(SighashPreimage(tx, leader_idx, scriptCode = cs_cds_sighash, ht))` and sign `SHA256(mid)` with 64B BCH Schnorr (`secp_sk` on Profile B, or a fresh CSPRNG-generated—or secret-keyed deterministic—`d_eph` on Profile C / Escape, discarding `d_eph` immediately to preserve classical TXID non-malleability).
    3. Assemble `spend_script` (`filler_check || <mid> || <ht> || <secp_pk> || <cs_cds_sighash> <3> OP_DEFINE <3> OP_INVOKE`) and form the fixed 69-byte CDS payload `signed_msg = SHA256(spend_script) || curr_txhash (32B) || LE5(curr_vout) (5B)`.
    4. Sign `signed_msg`: on Profile B Hybrid, pack `0x40 || secp_cds_sig (64B over SHA256(signed_msg)) || slhdsa_sig (Pure SLH-DSA, ctx = "")`; on Profile C or Escape legs, produce `slhdsa_sig` directly.
- **Signing pipeline — Mode 2 (`sighash_builder`, 0-CS):**
    1. Enforce the CashTokens refusal checklist in [Mode 2](#mode-2-sighash_builder-270b-pqv-shx05x00--zero-op_checksig-full-tx-fallback-150247-inputstx).
    2. Compute `sighash_digest` (`'PQV-SH\x05\x00'`), assemble `spend_script` (`filler_check || sighash_builder || <sighash_digest> OP_EQUALVERIFY`), and set `F` for `L = 10,000B` exact (`1,048` A Escape, `1,052` B Escape, `1,093` C).
    3. Sign `SHA256(spend_script) || curr_txhash || LE5(curr_vout)` (`69B`) with Pure SLH-DSA (`ctx = ""`).
- **Signing pipeline — Profile A Classical (`sel = <1>`):** Sign BIP143 with `scriptCode = router_a` (64B BCH Schnorr or `LOW_S` + `STRICTENC` DER ECDSA `|| ht`; default to `ht = 0x61` `SIGHASH_UTXOS` so offline signers commit to follower values and tokens, treating `0x41` as a legacy fallback), push `secp_pk` (`33B`), and mark the address burned against future deposits.
- **Local VM check & tail retry:** Evaluate the leader locally against `BCH_2026_05` limits before broadcast; re-sign SLH-DSA with fresh `opt_rand` on rare WOTS+ tail outliers (<0.05% in Mode 1; high-fan-in `N >= 150` in Mode 2).
- **Watch-only & multi-call composition:** Replace unused branch hashes (`param_esc_branch_hash`, `param_main_branch_hash`, `param_secp_pk_hash`) with literal 32B pushes to keep dormant keys and schemes hidden. Custom contracts needing multiple SLH-DSA checks per input should call `slhdsa_init` (`0xef8bbab5...59b8`) once and invoke `slhdsa_cds_core` (`0x09403295...bf0c`) repeatedly.

## Appendix C — Legacy Inline `OP_CHECKSIG` Wrapper (`rev3.0`, `317B`)

Revision 3.0 ([GitLab `rev3.0`](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0) · [GitHub `rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0)), deployed in production on BCH mainnet by [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7), remains the recommended specification for three specific use cases:

1. **Byte-for-byte `CHIP-2026-06 v0.2` single-signature wire parity** (`compound_sig = 0x40 || secp_sig (64B) || pq_sig || ht (1B)`, `2` sigChecks instead of `3`, single Schnorr signature).
2. **Unmodified pre-quantum `dsproof-beta` relay** (via its 12-byte `OP_ACTIVEBYTECODE` self-pinning preamble `[0]`, requiring 0 extra DSP wire bytes for non-`SIGHASH_UTXOS` conflicts).
3. **Inline `OP_CHECKSIG` contract composability** (embedding `hybrid_prefix` + `slhdsa_cds_body` directly inside multi-input covenants where `OP_CHECKSIGVERIFY` must sign the outer `redeemScript` as `scriptCode`).

`rev3.0` locks UTXOs to a `317B` `P2SH32`/`P2SH20` router (`9,765B` hybrid / `9,785B` escape with `F = 800`, capped at 10 inputs per 100 KB TX) using its `613B` `slhdsa_cds_body` (`0x8ecc835c...5b37`) alongside `hybrid_prefix` (`56B`, `0x17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a`) and `escape_builder` (`118B`, `'HYB-MIG\x02'`, `0x6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba`). Full templates, `.check.mjs` verifiers, and mainnet vectors ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732), [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)) are preserved under the `rev3.0` release tag.

## Appendix D — Scheme-Agnostic MMR `M`-of-`N` Multisig Profile (`router_ms`)

Because Layer 1 (`prevout_*`, `62B`) decouples aggregation from authorization, arbitrary `M`-of-`N`—and **weighted**—PQ multisig vaults plug straight into the **exact same `62B` shell** and `64B` (`105B`-wire) follower format with zero Layer 1 changes.

Instead of verifying `M` PQ signatures inline, `router_ms` (`135B` for `M <= 5`, `136B` for `6 <= M <= 42`, `137B` for `M >= 43`; pattern fingerprint `0xc7e6cf55...1a3a`) delegates authorization to co-spent signer UTXOs in the same transaction, committing to the `N` co-signer `scriptPubKey`s via `SHA256(LE4(N_count) || peaks)` over a **Merkle Mountain Range (MMR)** and verifying `M` proof-to-peak inclusion proofs (enforcing exact entry depth `param_entry_depth = 3 * M + 1` fail-fast on entry).

### Why MMR Proof-to-Peak

- **Deterministic and CVE-2012-2459 immune:** An MMR decomposes `N` leaves into `popcount(N)` perfect binary trees ("mountains") ordered from tallest to smallest (one peak per set bit of `N`). Because the accumulator `(N_count, peaks)` maps 1-to-1 to the leaf sequence, proof-to-peak verification has zero duplicate-subtree ambiguity.
- **Explicit domain separation (CVE-2017-12842 immune):** Leaves are hashed as `leaf(bc) = SHA256(0x00 || bc)` and internal merges as `merge(L, R) = SHA256(0x01 || L || R)`—preventing 64-byte `P2S` scripts from colliding with internal nodes at zero extra SHA-256 block cost.
- **Zero-`OP_XOR` CashVM peak walk:** Shifting both `leaf_idx` and `N_count` right at each level stops at the exact mountain height where `(leaf_idx >> (h + 1)) == (N_count >> (h + 1))`, leaving `upper = N_count >> (h + 1)` on the stack so `peak_index = popcount(upper)`.
- **Heterogeneous & weighted co-signers:** Each leaf is an arbitrary locking bytecode (`P2SH32`, `P2SH20`, `P2S`, or `P2PKH`), allowing mixed **Profile A, B, and C** co-signers—or nested multisigs—and cross-vault authorization (one set of `M` co-signer inputs can unlock multiple multisig vaults in the same transaction). Unique leaves yield standard unweighted `M`-of-`N`; intentionally placing a co-signer's `scriptPubKey` at `w` leaf positions yields **weighted** `M`-of-`N` (a single co-signer input can satisfy all `w` proofs by repeating its `sib_idx`).

### Unlocking ABI and `router_ms` Structure (`135B`/`136B`, `Fn <0>`)

Push `M` interleaved triplets in strictly ascending `leaf_idx` order (`0 <= idx_0 < idx_1 < ... < idx_{M-1} < N_count`, with `idx_0` closest to the top of the stack so each loop iteration pops in O(1)):

```text
// Multisig Leader (depth > 1; set nSequence nibble 6 == 0xA to aggregate):
//   [sib_{M-1}, proof_{M-1}, idx_{M-1}, ..., sib_0, proof_0, idx_0, mmr_blob, router_ms, prevout_ms]
// Multisig Follower (depth = 1, 64B unlock / 105B wire, nSequence nibble 6 != 0xA):
//   [leader_idx, prevout_ms]
//
// Accumulator: mmr_blob = LE4(N_count) || peak_0 || ... || peak_{popcount(N)-1} (1 <= N_count < 2^31)
// Router commits to: param_mmr_hash = SHA256(mmr_blob) and param_entry_depth = 3 * M + 1 (1 <= M <= N)
```

Because co-signers' `hashSequence` / Stream 1 signs every input's `nSequence`, leader vs. follower slot assignment is automatically committed even before witness pinning.

### Zero-Malleability Co-Signer Witness Pin (`ms_witness_pin`, `31B`)

Because `SIGHASH_ALL | SIGHASH_UTXOS` and `sighash_builder` do not sign sibling `unlockingBytecode`s, `router_ms` alone locks transaction effects while leaving the multisig witness malleable (duplicate leaders on follower slots or `sib_idx` permutations). Spend-script-capable co-signers (Profiles A Escape, B, and C) eliminate this deterministically—with zero `OP_RETURN` outputs and full Mode 1 compatibility—by embedding the parameter-free `31B` `ms_witness_pin` module (`SHA256 = 0x18ab0b9e...f23b`, zero altstack/Fn IDs, `(2 -> 0)`) in their `spend_script`:

```text
// Usage inside co-signer spend_script (Mode 1 cs_cds_sighash or Mode 2 sighash_builder):
//   <sha256(leader_ss)> <leader_idx> ms_witness_pin   (repeat per multisig vault in TX)
OP_TUCK OP_INPUTBYTECODE OP_SHA256 OP_EQUALVERIFY
OP_DUP OP_UTXOBYTECODE OP_SWAP OP_TXINPUTCOUNT
OP_BEGIN
  OP_1SUB
  OP_2DUP OP_NUMNOTEQUAL
  OP_OVER OP_UTXOBYTECODE <4> OP_PICK OP_EQUAL
  OP_BOOLAND OP_IF
    OP_DUP OP_INPUTBYTECODE OP_SIZE OP_SIZE <1> OP_NUMEQUALVERIFY OP_2DROP
  OP_ENDIF
  OP_IFDUP OP_NOT
OP_UNTIL
OP_2DROP
```

- **How it locks every byte:** Pinning `SHA256(OP_INPUTBYTECODE(leader_idx))` fixes the leader's proofs, `sib_idx` values, and slot; applying `OP_SIZE OP_SIZE <1> OP_NUMEQUALVERIFY` on every other input matching `OP_UTXOBYTECODE(leader_idx)` enforces `1 <= len(scriptSig) <= 127` (since minimal BCH ScriptNums encode `1..127` in 1 byte), blocking any `router_ms` leader (`>= 240B`) and forcing every sibling onto the unique `MINIMALDATA` follower push `[pushNum(leader_idx), prevout_ms]` (`64B`–`68B`).
- **Cost & composability:** Adds `65B` (`leader_idx <= 16`) per pinned vault to `spend_script` (place after `cs_cds_sighash` / `sighash_builder` to fail fast on invalid signatures; fits `L <= 10,000B` at `F = 850` in Mode 1, or trim `F` 1-for-1 for multi-vault / Mode 2 spends with zero net VM-budget loss) and costs `~2.2k` `opCost` / `0` hashes per input (supporting **~740+ followers** in Mode 1's `+1.64M`–`+1.73M` `opCost` headroom). Multi-vault and nested spends repeat `<h_v> <idx_v> ms_witness_pin`; single-input multisig spends with zero followers can optionally emit `<leader_idx> OP_INPUTBYTECODE OP_SHA256 <h> OP_EQUALVERIFY` in O(1).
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
- Hardened Layer 1 (`prevout_*`, `62B`, pattern `0x7afae434...5ad6`): moved the aggregation opt-in from `0x4f` in `scriptSig` to `nSequence` nibble 6 (`bits 27..24 == 0xA`, BIP 68 / `OP_CSV` compatible and automatically signed by BIP143 and `sighash_builder`), deduplicated the mutual-exclusion follower check via a 2-iteration `OP_BEGIN ... OP_UNTIL` loop (`64B` / `105B`-wire followers at constant `5,376` `opCost`), and registered `leader_router` at `Fn <0>` (contiguous `<0>..<5>` function table).
- Unified and shrank Layer 2 routers in natural `A -> B -> C` deployment order using single-`SHA256` mini-Merkle leaves `bh = SHA256(SHA256(cds_body) || SHA256(pk))`, fixed `69B` outpoint-pinned CDS payloads (`SHA256(spend_script) || curr_txhash || LE5(curr_vout)`), explicit `OP_EQUALVERIFY`, and zero altstack: **Profile A** (`105B`, `secp0 OR scheme1`, `271B` classical leader beating `P2PKH` at `N >= 6`), **Profile B** (`69B`, branchless `scheme0 OR scheme1`), **Profile C** (`62B`, fixed-size `scheme0`), and optimized **MMR Multisig** (`135B`/`136B`, `−32B` and `~14%` lower `opCost`).
- Optimized and renamed the CDS plug-ins: `hybrid_cds_prefix` (`41B` -> `36B`, `0xfdf19b76...bbb2`), `slhdsa_cds` (`613B` -> `570B`, `0xe184f0a4...4518`, via `48B` `fn_merkle`, `121B` backward `fn_wots_pk`, and `0x534c48` `d = 0` dispatch—cutting average SLH-DSA `opCost` from `~6.96M` to `~5.99M`), and `hybrid_cds` (`655B` -> `607B`, `0x0aabbbe6...55ed`).
- Simplified Layer 3 to two unified spend-time modes: `12B` `cs_cds_sighash` (`Fn <3>`, ~855–860 SLH-DSA inputs/TX) and `270B` pure `(0 -> 1)` `sighash_builder` (`'PQV-SH\x05\x00'`, `0x248f0deb...ac67`, scaling zero-`OP_CHECKSIG` consolidation to **~150–247+ pure-PQ inputs/TX**), plus optimized `31B` `1..127B`-guard `ms_witness_pin` (`0x18ab0b9e...f23b`).
- Documented the `A -> B -> C` custody lifecycle and clean wallet upgrade paths to native `OP_SIGHASH` and overloaded `OP_CHECKDATASIG` (`CHIP-2026-06`).

**Revision 4.1** (tag: `rev4.1`)
- Introduced the initial 3-layer Universal Post-Quantum Vault Architecture (`57B` `0x4f`-sentinel shell, `59B` followers, `169B`/`153B`/`89B` single-owner routers, `169B` MMR multisig, `12B` `cs_cds_tail`, `316B` `'HYB-AGG\x01'` `tx_builder`, and `35B` `ms_witness_pin`), with all 6 single-owner aggregated BCH + CashTokens spend paths verified live on BCH mainnet (preserved under the `rev4.1` tag).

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
18. bitcoincashautist: [`OP_SIGHASH` Specification](https://gitlab.com/0353F40E/sighash) (2026)
