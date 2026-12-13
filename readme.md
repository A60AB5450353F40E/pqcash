# Universal Post-Quantum Vault Architecture and SLH-DSA-SHA2-128s Verifier in Bitcoin Cash Script

    Author: bitcoincashautist, mainnet_pat
    Last Edit Date: 2026-12-13 (revision 4.1)

**Abstract.** Post-quantum (PQ) signatures on Bitcoin-derived networks are widely assumed to require a consensus hard fork. While native proposals such as `CHIP-2026-06` offer the cleanest long-term path, Bitcoin Cash's May 2025 and May 2026 VM upgrades make a complete, high-fan-in PQ vault architecture executable in pure Script today with no consensus changes.

We specify a 3-layer vault architecture anchored by an immutable `57B` `P2SH` outer shell (`P2SH32` default for 128-bit classical/PQ commitment security, or zero-script-change `P2SH20` for sole-owner legacy compatibility). The shell hides a pluggable `leader_router` behind a single 32-byte `SHA256` commitment and enables `59B` (`100B`-wire) cross-input followers—smaller than both `P2PKH` (`~141B` wire) and Quantumroot (`112B` wire). Four standardized profiles share this exact shell: **Profile A** (`169B`, `(Schnorr AND PQ_1) OR PQ_2`), **Profile B** (`153B`, `Schnorr OR PQ`), **Profile C** (`89B`, `Pure PQ`), and **MMR Multisig** (`169B`, scheme-agnostic `M`-of-`N` and weighted multisig, Appendix D).

Rather than fixing transaction serialization at UTXO creation time, every PQ leg authenticates raw `spend_script || curr_txhash || LE5(curr_vout)` via FIPS 205 Pure SLH-DSA-SHA2-128s (preserving randomized-$H_{\text{msg}}$ target-collision resistance and pinning every signature to a single UTXO outpoint against replay) before executing `spend_script`. At spend time, wallets choose between a `12B` `cs_cds_tail` gadget providing O(1) `SIGHASH_UTXOS` commitments with provable 128-bit QROM binding—even on Pure-PQ Profile C via a throwaway ephemeral keypair—scaling to **~880–900 SLH-DSA-128s inputs per 100 KB TX**, or a `316B` zero-`OP_CHECKSIG` `SHA256-S16` builder (`'HYB-AGG\x01'`) consolidating **~75–100+ pure-PQ inputs** if standalone `secp256k1` is ever deprecated. All 6 single-owner spend paths are verified live on BCH mainnet.

**Keywords:** Blockchain, Post-Quantum Cryptography, SLH-DSA, SPHINCS+, Hybrid Signatures, Schnorr, Cross-Input Aggregation, Merkle Mountain Range, Multisig, MAST, DSProofs, Bitcoin Cash Script.

[*(link to discussion)*](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745)

## Introduction and Design Principles

Bitcoin Cash secures funds with `secp256k1`, whose discrete-logarithm assumption falls to Shor's algorithm on a fault-tolerant quantum computer[\[1\]](https://quantumai.google/static/site-assets/downloads/cryptocurrency-whitepaper.pdf). Consensus proposals such as `CHIP-2026-06`[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) add native PQ/hybrid opcodes, but vaults and treasuries needing immediate quantum resistance require a mainnet-deployable Script construction that scales past single-input sweeps and survives future `secp256k1` deprecation.

Stateless hash-based schemes such as FIPS 205 SLH-DSA / SPHINCS+[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) require ~2,100 SHA-256 invocations per spend, and a `~9.8 KB` unlock caps naive consolidations at 10 inputs per 100 KB TX. Bitcoin Cash's May 2025 and May 2026 VM upgrades ([Dependencies](#dependencies)) lifted those barriers, and our earlier `rev3.0` `317B` wrapper proved both hybrid and pure-PQ escape paths live on mainnet and in production via [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7).

Revision 4.1 generalizes that work into a clean **3-layer separation** guided by three principles:

1. **Layer 1 (`prevout_*`, `57B` immutable shell) — Aggregation and Policy Hiding:** Commits to a single 32-byte `leader_router_hash` and handles same-`scriptPubKey` followers inline in `59B` (`100B` on wire). Keys, PQ schemes, branch topology, and spend logic stay completely hidden at rest.
2. **Layer 2 (`router_*`, `89B`–`169B` pluggable authorization) — Keys and Policy Only:** Commits strictly to the vault's key(s) and PQ `CheckDataSig` verifier hash(es) (Profiles A/B/C) or an MMR accumulator of `N` co-signer `scriptPubKey`s (`router_ms`). Every PQ leg authenticates raw `spend_script || curr_txhash || LE5(curr_vout)` before executing `spend_script`, then pushes trailing `<1>` for strict `CLEANSTACK` enforcement.
3. **Layer 3 (`spend_script`, chosen at spend time) — Offline-Upgradeable Transaction Binding:** Transaction commitments, sighash flags, VM-budget filler length `F`, and future opcodes (such as `OP_SIGHASH` or new consensus UTXO fields) are decided at spend time without moving dormant UTXOs.

**Raw-Message Hashing Invariant.** FIPS 205 Pure SLH-DSA hashes messages internally via randomized $H_{\text{msg}}(R \parallel \text{PK.seed} \parallel \text{PK.root} \parallel \text{0x0000} \parallel \text{msg})$, yielding $2^{128}$-quantum target-collision (second-preimage) resistance without unkeyed collision assumptions. Revision 4.1 therefore **never externally pre-hashes** payloads passed to `CheckDataSig`: both `OP_CHECKDATASIGVERIFY` (which hashes internally with SHA-256 for `secp256k1`) and `slhdsa_cds_body` receive raw `spend_script || curr_txhash || LE5(curr_vout)`. External 32-byte hashing is used *only* for BIP143/BCH transaction sighashes (`mid = SHA256(preimage)`, `M = SHA256(mid)`).

## Profile Selection, Landscape Comparison, and Dependencies

### Vault Profile Matrix

All four standardized profiles share the exact same `57B` outer shell ([Canonical Module Registry](#canonical-module-registry)) and `59B` (`100B`-wire) follower format, differing only in their MASTed `leader_router`:

| Profile | Policy | Router Size | At-Rest Key Privacy | Typical Leader Unlock | Max Inputs / 100 KB TX | Best Fit |
| --- | --- | --- | --- | --- | --- | --- |
| Profile A | (Schnorr AND PQ_1) OR PQ_2 | 169B | Both keys hashed (2 CDS hashes, PQ-agile) | 9,844B (F=800, cs_cds_tail) | ~900 (Mode 1) / ~75-100+ (Mode 2) | Full hybrid hedge (survives secp or PQ_1 break) |
| Profile B | Schnorr OR PQ | 153B | Both keys hashed (P2PKH32; cross-branch private) | 315B (358B wire, classical) | ~995 (classical) / ~75-100+ (Mode 2) | Daily classical UX (beats P2PKH at N >= 7); mempool-safe Q-Day escape |
| Profile C | Pure PQ | 89B | Raw pq_pk inside MAST (0 secp keys at rest) | 9,589B (F=800, eph cs_cds_tail) | ~900 (Mode 1) / ~75-100+ (Mode 2) | Minimalist SLH-DSA vaults; zero secp256k1 keys |
| MMR Multisig | M-of-N / weighted (Appendix D) | 169B (M <= 16) | Co-signer locks hashed in MMR | 369B (2-of-3) to 9,247B (30-of-1000) | 9-10 SLH-DSA or 30+ Profile B signers + hundreds of followers | Heterogeneous / weighted PQ treasuries |

*(For byte-for-byte `CHIP-2026-06 v0.2` single-signature `OP_CHECKSIG` parity, unmodified `dsproof-beta`, or inline `OP_CHECKSIG` contract composability, see `rev3.0` in [Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b).)*

### Adoption and Migration Lifecycle

Profiles **B**, **A**, and **C** form a single progressive custody lifecycle behind one immutable `57B` shell:

1. **Profile B — Cheapest Quantum Insurance (Strict Non-Reuse):** Daily spends stay classical (`315B` leader, `100B`-wire followers, zero PQ overhead) while a stateless SLH-DSA escape (`sel = <0>`) stays hidden behind `OP_HASH256` inside `router_b`. Quantum safety holds as long as `secp_pk` is never revealed: wallets must treat any classically spent Profile B address as burned (always rotating change to fresh addresses and deriving a distinct `esc_pk` per address index so `esc_pk_hash` revealed during classical spends never links HD addresses). At any time—or on Q-Day—unspent Profile B UTXOs escape via `sel = <0>` without exposing `secp_pk` (using Mode 1 with ephemeral `P_eph` for ~900-input fan-in while `OP_CHECKSIG` is active, or Mode 2 `tx_builder` if `secp256k1` is deprecated).
2. **Profile A — Reusable-Address and Early-Implementation Hedge:** For addresses that must keep receiving payments after a spend (treasuries, payouts, donation addresses) or high-value cold storage during early PQ deployment, `Schnorr AND PQ_1` keeps reused addresses quantum-safe after `compound_pk` is public while `secp256k1` hedges against bugs in early PQ signing implementations (and vice versa). Keeping the hidden `PQ_2` escape key (`esc_pk`) cold and isolated from the hot `PQ_1` signer ensures a shared signer bug cannot defeat the hybrid hedge while preserving a zero-`secp256k1` exit.
3. **Profile C — Pure-PQ Endgame:** Once PQ signers and hardware wallets mature—or post-Q-Day when `secp256k1` no longer adds security—both Profile A vaults and unspent Profile B UTXOs sweep into the simpler atomic Profile C (`89B` router, zero `secp256k1` keys at rest, safe address reuse, and maximum Mode 2 headroom).

Because all profiles share the exact same `57B` `P2SH` outer shell and `59B` follower format, wallets support the full **B -> A -> C** migration with one address format and one aggregation path, and unspent UTXOs across all three stages remain indistinguishable on-chain.

### Comparison With CHIP-2026-06 and Quantumroot

| Property | This Spec v4.1 (BCH_2026_05) | CHIP-2026-06 v0.2 (Native)[\[2\]](https://gitlab.com/mainnet-pat/chip-2026-06-generic-sigs) | Quantumroot Preview (Schnorr + LM-OTS)[\[17\]](https://blog.bitjson.com/quantumroot/) |
| --- | --- | --- | --- |
| Consensus change required | None (deployable today) | Hard fork (tentative 2028) | None (deployable today) |
| PQ scheme & statefulness | FIPS 205 SLH-DSA-128s (100% stateless, pluggable) | Protocol scheme registry | RFC 8554 LM-OTS (strictly one-time, stateful) |
| Authority token / setup | None (single P2SH32 or P2SH20 address) | None (P2PKH / P2SH) | Requires minting & rotating CashToken authority UTXO |
| Spend-time security | Hybrid AND (A), Classical OR PQ (B), Pure PQ (C) | Native Hybrid AND or Pure PQ | Classical Schnorr OR Pure LM-OTS |
| Same-address follower unlock | 59B (100B wire; smaller than P2PKH) | ~7,992B per input (no aggregation) | 71B (112B wire) |
| Cross-address aggregation | No (single-address fan-in) | No | Yes (400+ unique addresses, 177B/addr) |
| Max PQ inputs / 100 KB TX | ~900 (cs_cds_tail) / ~100 (zero-CS tx_builder) | ~12 (P2PKH) | 800+ same-address / 400+ unique addresses |
| Offline-upgradeable TX binding | Yes (signed spend_script) | Protocol-defined sighashes | Yes (signed verification script) |
| Survives secp256k1 deprecation | Yes (all profiles via tx_builder) | Yes (compound keys exempt) | Yes (Token Spend path) |
| Multisig & custom policies | A/B/C + M-of-N / weighted MMR multisig (Appendix D) | Native OP_CHECKSIG / OP_CHECKDATASIG | 30+ signer quantum multisig & sweep-free upgrades |

The two pure-Script designs are also complementary: locking a Quantumroot authority CashToken inside a v4.1 vault (or MMR multisig) pairs stateless SLH-DSA custody with Quantumroot's 400-address cross-address sweeps.

### Dependencies

In addition to baseline BCH features—`OP_CHECKDATASIGVERIFY`[\[11\]](https://documentation.cash/protocol/forks/op_checkdatasig.html) (2018), BCH Schnorr signatures[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html) (2019), Native Introspection[\[10\]](https://gitlab.com/GeneralProtocols/research/chips/-/blob/master/CHIP-2021-02-Add-Native-Introspection-Opcodes.md) (2022), and CashTokens/`P2SH32`[\[13\]](https://cashtokens.org/docs/spec/chip) (2023)—`v4.1` relies on six May 2025 / May 2026 VM upgrades (`BCH_2026_05`):

| Upgrade (`BCH_2026_05`) | Since | Role |
| --- | --- | --- |
| CHIP-2021-05: Targeted Virtual Machine Limits[\[4\]](https://github.com/bitjson/bch-vm-limits/) | 2025 | 10,000-byte element limit; length-scaled hash/opCost budgets |
| CHIP-2024-07: High-Precision Arithmetic[\[5\]](https://github.com/bitjson/bch-bigint/) | 2025 | 168-bit md and 144-bit WOTS+ nibble packing |
| CHIP-2021-05: Bounded Looping Operations[\[6\]](https://github.com/bitjson/bch-loops) | 2026 | SHA256-S16 streams, WOTS+ synthesis, FORS (14), XMSS (7), Merkle/MMR walks |
| CHIP-2025-05: Function Definition and Invocation Operations[\[7\]](https://github.com/bitjson/bch-functions) | 2026 | MAST lazy loading (<1>..<7>) and SLH-DSA dispatch ('SLH'\|\|0x00..0x11) |
| CHIP-2025-05: Re-Enable Bitwise Operations[\[8\]](https://github.com/bitjson/bch-bitwise) | 2026 | OP_RSHIFTBIN and OP_LSHIFTNUM / OP_RSHIFTNUM (with 2018's OP_AND) |
| CHIP-2024-12: Pay to Script[\[9\]](https://github.com/bitjson/bch-p2s) | 2026 | Lifts 1,650-byte unlocking standardness cap to 10,000 bytes |

## Architecture: The 3-Layer Post-Quantum Vault

### Layer 1 — Immutable `57B` Outer Shell (`prevout_*`) and Follower Aggregation

Every v4.1 vault locks funds to the exact same `57`-byte `P2SH32` `redeemScript` (32 bytes of `leader_router_hash` + 25 bytes of opcodes, fitting in a 1-byte direct push; zero altstack usage):

```text
// prevout_a / prevout_b / prevout_c (57B, P2SH32 default or sole-owner P2SH20)
//   Follower (depth = 1): [leader_idx]
//   Leader   (depth > 1): [(<-1>), ...args..., <router trailer>, leader_router]
OP_DEPTH OP_1SUB OP_IF
  OP_DUP OP_SHA256 <leader_router_hash> OP_EQUALVERIFY
  <6> OP_DEFINE <6> OP_INVOKE
OP_ELSE
  OP_DUP OP_UTXOBYTECODE OP_INPUTINDEX OP_UTXOBYTECODE OP_EQUALVERIFY
  OP_INPUTBYTECODE <1> OP_SPLIT OP_DROP <0x4f> OP_EQUAL
OP_ENDIF
```

- **Zero-change `P2SH20` option:** Because `prevout_*` never runs `OP_CHECKSIG` directly, no `rev3.0`-style 12B self-pinning preamble is needed—legacy `P2SH` (`3...`) deposits simply set `lockingType = "p2sh20"` with zero script changes. Multi-party vaults should default to `P2SH32` (128-bit PQ); `P2SH20` in multi-party setups requires a commit-reveal ceremony to prevent a co-signer from grinding a $2^{80}$ classical `HASH160` collision.
- **Why `0x4f` (`OP_1NEGATE` / `<-1>`) is an unspoofable opt-in sentinel:**
    - Under `SIGPUSHONLY` + `MINIMALDATA`, byte 0 of `OP_INPUTBYTECODE` equals `0x4f` **iff** the first stack push is the exact 1-byte integer `<-1>` (`0x81`); no `OP_0`, `OP_1..OP_16`, or length `!= 1` data push can start with `0x4f`.
    - On the follower branch (`depth == 1`), `OP_UTXOBYTECODE` requires `leader_idx` to be a minimal non-negative ScriptNum `< inCnt`, so no follower can start with `0x4f` (blocking paired/circular followers).
    - On `depth == 0`, `OP_DEPTH OP_1SUB` yields `-1` (truthy), entering `OP_IF` and aborting on `OP_DUP`.
- **Unlocking ABI:**
    - **Follower:** `[leader_idx, prevout_*]` -> **`59B`** unlock (**`100B`** on wire for `leader_idx <= 16`, `101B` for `17..127`, `102B` for `128..32,767`).
    - **Leader:** `[(<-1>), ...custom_args..., <fixed router trailer>, leader_router, prevout_*]` (arity-agnostic because every router touches only the top 3 items).

### Layer 2 — Pluggable `leader_router` Profiles (Fn `<6>`)

Every PQ leg appends the fixed 37-byte prevout reference (`curr_txhash (32B) || LE5(curr_vout) (5B)`) to raw `spend_script` and verifies the signature *before* invoking `<2>`. Layer 2 outpoint pinning unconditionally blocks replay of any buggy or loose `spend_script` across sibling UTXOs (and domain-separates payloads from 32-byte `rev3.0` sighashes). Every router **ends with `<1>`**, forcing `spend_script` to leave an empty stack `[]` so an unconsumed or injected `<-1>` (truthy) can never pass `CLEANSTACK`.

#### Profile A — Hybrid + Hidden PQ Escape (`router_a`, `169B`, zero altstack)

Policy: `(Schnorr AND PQ_1) OR PQ_2`. Both key hashes (`compound_pk_hash`, `esc_pk_hash`) and verifier hashes stay hidden behind `router_a_hash` at rest, and `esc_pk` stays hidden behind `OP_HASH256` during normal hybrid spends.

```text
// Entry: [(<-1>), ...args..., spend_script, sig, pk, cds_body, sel]
OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF                 // Strict {0, 1} selector (closes non-MINIMALIF)
  <compound_pk_hash> <main_cds_hash>
OP_ELSE
  <esc_pk_hash> <esc_cds_hash>
OP_ENDIF
OP_ROT OP_DUP OP_SHA256 OP_ROT OP_EQUALVERIFY
<1> OP_DEFINE
OP_SWAP OP_DUP OP_HASH256 OP_ROT OP_EQUALVERIFY
OP_ROT OP_DUP <2> OP_DEFINE                         // Raw spend_script -> Fn <2>
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT              // || curr_txhash (32B)
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT // || LE5(curr_vout) (5B) — pins against replay
OP_SWAP <1> OP_INVOKE OP_VERIFY                     // Authenticate BEFORE executing spend_script
<2> OP_INVOKE
<1>                                                 // Enforces CLEANSTACK (spend_script must leave [])
```

#### Profile B — Classical Schnorr + Stateless PQ Escape (`router_b`, `153B`)

Policy: `Schnorr OR PQ`. Daily spends use a compact `315B` (`358B` wire with `<-1>`; `314B` / `357B` without) classical unlock—beating `P2PKH` at `N >= 7` inputs and insulating keys against early PQ signer bugs—while keeping a stateless PQ escape hidden behind `esc_pk_hash`. Hashing `secp_pk` behind `OP_HASH256` ensures PQ Escape spends (`sel = <0>`) **never reveal `secp_pk`**, preventing Shor mempool front-running.

Because `OP_CHECKSIG` does not sign `scriptSig`, `router_b` gates `<-1>` on the signed sighash byte `ht` via `<0xdf> OP_AND <0x41> OP_EQUAL` (matching **only** `0x41` and `0x61`): `<-1>` is **mandatory** for `0x41`/`0x61` and **forbidden** via `CLEANSTACK` for all partial/future flags. Signing with `0x41`/`0x61` implicitly authorizes every co-spent same-`scriptPubKey` follower in the TX (wallets must display all same-address inputs as authorized and emit at most one `<-1>` leader per address).

```text
// Main   (sel <1>): [(<-1> iff ht in {0x41, 0x61}), secp_sig_ht, secp_pk, <1>]  (scriptCode = router_b)
// Escape (sel <0>): [(<-1>), ...args..., spend_script, esc_sig, esc_pk, esc_cds_body, <0>]
OP_DUP OP_SIZE OP_EQUALVERIFY OP_IF
  OP_DUP OP_HASH256 <secp_pk_hash (32B)> OP_EQUALVERIFY
  OP_OVER OP_SIZE OP_1SUB OP_SPLIT OP_NIP OP_TOALTSTACK
  OP_CHECKSIGVERIFY
  OP_FROMALTSTACK <0xdf> OP_AND <0x41> OP_EQUAL OP_IF
    <-1> OP_EQUALVERIFY
  OP_ENDIF
OP_ELSE
  OP_DUP OP_SHA256 <esc_cds_hash> OP_EQUALVERIFY
  <1> OP_DEFINE
  OP_DUP OP_HASH256 <esc_pk_hash> OP_EQUALVERIFY
  OP_ROT OP_DUP <2> OP_DEFINE
  OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
  OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
  OP_SWAP <1> OP_INVOKE OP_VERIFY
  <2> OP_INVOKE
OP_ENDIF
<1>
```

#### Profile C — Single-Leg Pure PQ (`router_c`, `89B`, zero altstack)

Policy: `Pure PQ`. Zero `secp256k1` keys at rest (raw 32B `pq_pk` stays hidden inside MASTed `router_c` until first spend; no selector push) and completely immune to `secp256k1` deprecation across both `OP_CHECKSIG` and `OP_CHECKDATASIG`.

```text
// Entry: [(<-1>), ...args..., spend_script, pq_sig, pq_cds_body]
OP_DUP OP_SHA256 <pq_cds_hash> OP_EQUALVERIFY
<1> OP_DEFINE
OP_SWAP OP_DUP <2> OP_DEFINE
OP_INPUTINDEX OP_OUTPOINTTXHASH OP_CAT
OP_INPUTINDEX OP_OUTPOINTINDEX <5> OP_NUM2BIN OP_CAT
<pq_pk (32B)>
<1> OP_INVOKE OP_VERIFY
<2> OP_INVOKE
<1>
```

### Layer 3 — Spend-Time `spend_script` Modes (Fn `<2>`)

Every signed-script leg (Profile A Hybrid/Escape, Profile B Escape, Profile C) selects its transaction commitment at spend time.

**Slot-0 ABI & Partial-Sighash Safety Rule:**
1. **Aggregating:** Places `<-1>` (`0x4f`) in slot 0, consumes it with `<-1> OP_EQUALVERIFY`, and **must** commit to all inputs and outputs (`ht = 0x61` or `tx_builder` with `tx_flags = 0x01`).
2. **Non-aggregating (mandatory for `ANYONECANPAY`, `SINGLE`, `NONE`, or loose covenants):** Must **never** allow slot 0 to equal `0x81` (`0x4f`), or an attacker could attach same-address followers. Putting a length `!= 1` argument (`64B` `secp_tx_sig` or `800B` `filler`) in slot 0 makes `0x4f` impossible under `MINIMALDATA`.

#### Mode 1: `cs_cds_tail` (`12B`, Fn `<7>`) — O(1) `OP_SIGHASH` Gadget (~880–900 Inputs/TX)

Running `OP_CHECKSIGVERIFY` directly inside `spend_script` alongside `<mid>` would create a circular hash dependency (under CHIP-2025-05, `OP_CHECKSIG` sets `scriptCode = activeBytecode`). Invoking a **constant `12B` sub-function (`cs_cds_tail`, `SHA256 = 0x64d01357...d097`)** as Fn `<7>` breaks that circularity—`OP_CHECKSIGVERIFY` always signs the fixed 12-byte `cs_cds_tail`:

```text
// cs_cds_tail (12B constant, Fn <7>): [secp_tx_sig (64B), mid (32B), ht (1B), secp_pk (33B)] -> []
<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY     // Strict 64B BCH Schnorr (Lemma 1)
<2> OP_ROLL OP_CAT                             // secp_tx_sig || ht (65B)
OP_OVER OP_CHECKSIGVERIFY                      // Native C++ O(1) commitment to all inputs/prevouts/outputs/tokens
OP_CHECKDATASIGVERIFY                          // Binds same 64B sig to PQ-signed <mid> (Theorem 1)

// Aggregating spend_script (94B w/ F=800; args: [<-1>, secp_tx_sig (64B), filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY              // Spend-time adjustable non-malleable filler
<mid (32B)>                                    // SHA256(SighashPreimage(tx, scriptCode = cs_cds_tail, ht = 0x61))
<0x61>                                         // SIGHASH_ALL | SIGHASH_FORKID | SIGHASH_UTXOS
<secp_pk (33B)>                                // Real secp_pk (Profile A) or fresh ephemeral P_eph (Profile C!)
<cs_cds_tail> <7> OP_DEFINE <7> OP_INVOKE
<-1> OP_EQUALVERIFY                            // Consumes opt-in aggregation marker -> []
```

*(For non-aggregating arbitrary-sighash spends, replace `<0x61>` with `<ht>` and omit `<-1> OP_EQUALVERIFY`; `64B` `secp_tx_sig` occupies slot 0, blocking `0x4f`.)*

**Ephemeral `P_eph` on Pure-PQ Profile C:** Theorem 1 ([Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding)) holds **even when the adversary knows $d = \log_G(P)$**. A Profile C wallet generates a fresh `(d_eph, P_eph)` per spend, pins `P_eph`, `mid`, `ht`, and `cs_cds_tail` inside the SLH-DSA-signed `spend_script`, signs `SHA256(mid)` with `d_eph`, and discards `d_eph`. Even knowing `d_eph`, binding `secp_tx_sig'` to any $m_1 \neq \mathrm{SHA256}(\text{mid})$ requires $\Omega(2^{128})$ quantum queries with $q = 1$ (zero multi-target degradation)—giving Pure-PQ vaults **O(1) fan-in (~900 inputs/TX)**, all sighash flags, and native CashTokens today while keeping Mode 2 as a zero-`OP_CHECKSIG` fallback.

#### Mode 2: `tx_builder` (`316B`, `'HYB-AGG\x01'`) — Zero-`OP_CHECKSIG` Full-TX Fallback (~75–100+ Inputs/TX)

When zero `OP_CHECKSIG` execution is required (Profile A/B Q-Day escape or Profile C after `secp256k1` deprecation), `spend_script` embeds `tx_builder` (`SHA256 = 0x4ddaf47b...270f`):

```text
// Aggregating zero-OP_CHECKSIG spend_script (args: [<-1>, filler]):
<0> <F> OP_NUM2BIN OP_EQUALVERIFY
<-1> OP_EQUALVERIFY
<0x01>                                         // tx_flags = 0x01 (use exact 1B <0x00> and omit <-1> for single-input)
tx_builder
<hyb_agg_digest (32B)> OP_EQUALVERIFY
```

`tx_builder` (`[tx_flags (1B: 0x00 | 0x01)] -> [hyb_agg_digest (32B)]`) registers three rare-path helper functions (`<3>` `s16_flush` 11B, `<4>` `tok_in_prefix` 32B, `<5>` `tok_out_prefix` 30B) to avoid CHIP-2021-05's 100-`opCost` skipped-branch penalty in hot loops, and packs fixed-width records into three **SHA256-S16** streaming accumulators flushed at exact 16-block (`1,015B`) SHA-256 boundaries:

- **SHA256-S16 streaming rule:** Initialize `state = LE32(ivNum)` (`32B`) and `payload_len = 0` (excluding the 32B IV). After appending each record (all `<= 114B <= 982B`), if `len(state) > 1,014`, replace `state` with `SHA256(state[0..1014] || 0x00) || state[1014..]`. Finalize with `SHA256(state || LE8(payload_len) || 0x01)`. Distinct 32B IVs, `0x00`/`0x01` domain tags, and `LE8(payload_len)` make every stream injective and extension-free.
- **Integer encodings (`OP_NUM2BIN` sign-magnitude LE):** `LE4` for tx-local counts/indices (`inIdx`, `inCnt`, `outCnt`); `LE5` for 32-bit wire fields (`ver`, `locktime`, `vout`, `seq`—identical to unsigned 5B LE on `[0, 2^32 - 1]`, and `LE4(|nVersion|) || 0x80` for negative `int32` `nVersion`); `LE8` for satoshi values, FT amounts, and `payload_len`.
- **Stream 1 (`in_hash`, `IV = LE32(1)`, `i = inCnt - 1` down to `0`):** Fixed `42B` wire records: `txhash (32B) || LE5(vout) || LE5(seq)`.
- **Stream 2 (`prevout_hash`, `IV = LE32(2)`, `i = inCnt - 1` down to `0`) & Stream 3 (`out_hash`, `IV = LE32(3)`, `j = outCnt - 1` down to `0`):**
    - `41B` BCH-only (`cat == ""`): `LE8(val) || 0x00 || SHA256(bc)` (computed via `<9> OP_NUM2BIN`, exact for $0 \le \text{val} < 2^{63}$).
    - `114B` Token-bearing (`cat != ""`): `LE8(val) || 0x01 || LE8(tamt) || pad33(cat) || SHA256(comm) || SHA256(bc)`, where `pad33(cat) = (cat || 0x00)[0..33]` appends `0x00` to 32-byte FT/immutable categories while preserving 33-byte mutable (`0x01`) and minting (`0x02`) categories.
    - When `tx_flags == 0x01` and `bc == guard_bc` (same vault `scriptPubKey`), Stream 2 reuses the precomputed `guard_bc_hash` and enforces the **`< 64B` sole-leader uniqueness guard**: every other same-`scriptPubKey` input `i != OP_INPUTINDEX` must satisfy `len(OP_INPUTBYTECODE(i)) < 64`. Because every v4.1 follower is `59B`–`63B` (even up to `leader_idx = 2^31 - 1`) while every v4.1 leader across Profiles A, B, and C is `>= 314B`, at most one leader per vault address can coexist in the transaction (blocking dual-leader malleability and mixed Profile B classical + escape leaders).
- **Final digest (`hyb_agg_digest`, `32B` over a `164B` preimage):**

```text
SHA256(
  'HYB-AGG\x01' || tx_flags (1B) || LE5(ver) || LE5(locktime) ||
  LE4(inIdx) || LE4(inCnt) || LE4(outCnt) ||
  curr_txhash (32B) || LE5(curr_vout) ||
  in_hash (32B) || prevout_hash (32B) || out_hash (32B)
)
```

**CashTokens introspection refusal rule (Mode 2 `tx_builder` only):** Under `CHIP-2022-02`[\[13\]](https://cashtokens.org/docs/spec/chip), an FT-only output (`FT > 0`, no NFT) and an `FT > 0` + empty-commitment immutable NFT output produce identical introspection tuples (and likewise for UTXOs). Mode 2 signers **must** split any intended `FT + empty-commitment immutable NFT` across separate outputs, and for every category `C` with at least one FT-only output **must** refuse the transaction if any of the following hold:

1. Token genesis for `C` occurs (`vout == 0` and `txhash == C`).
2. Any input supplies a minting NFT of `C`.
3. More empty-commitment immutable NFTs of `C` enter than leave ($I_{\text{in}}(\text{""}) > I_{\text{out}}(\text{""})$, including unsplit ambiguous inputs whose NFT is not preserved in an NFT-only output).
4. Inputs have spare mutable-NFT capacity ($M_{\text{in}} - M_{\text{out}} > \sum_X \max(0, I_{\text{out}}(X) - I_{\text{in}}(X))$, or conservatively any $M_{\text{in}} > M_{\text{out}}$—blocking burned mutable NFTs and mutable-downgrade + burned-immutable substitutions).

*(Mode 1 `cs_cds_tail` has no such caveat because native `SIGHASH_UTXOS` commits to raw serialized token prefixes.)*

#### Future Offline-Upgradeable Modes

Because `spend_script` is chosen at spend time, dormant v4.1 vaults can adopt future consensus opcodes (e.g., `OP_SIGHASH`, new UTXO/TX fields, or compact covenants) offline without ever migrating funds.

## Cryptographic Plug-Ins, Canonical Registry, and Reference Artifacts

### Plug-In Contract and Reserved Function Registry

Any custom PQ `CheckDataSig` body plugged into `plugin_main_pq_cds_body` or `plugin_esc_pq_cds_body` must satisfy five invariants:

1. **Stack interface:** `(3 -> 1)` taking `[pq_sig, raw_msg, pq_pk]` and returning `[valid (bool)]`, leaving all deeper stack items untouched.
2. **Strict `NULLFAIL` (empty check first):** Check `len(pq_sig) == 0` *before* validating `pq_pk` length, returning `<0>` iff `len(pq_sig) == 0` and aborting on any non-empty invalid signature, key, or length mismatch.
3. **Length validation:** Validate `pq_sig` and `pq_pk` lengths internally on the non-empty branch.
4. **Altstack hygiene:** Restore the altstack to its exact pre-call state on every non-aborting return path.
5. **Namespace isolation:** Never define or collide with the vault's seven 1-byte reserved function IDs `<1>..<7>` (`0x01..0x07`); use a dedicated multi-byte namespace such as `'SLH' || byte`.

| Function ID | Name | Registration | Stack Input (Bottom to Top) | Stack Output | Role |
| --- | --- | --- | --- | --- | --- |
| 0x01 (<1>) | Branch CDS body | router_a / b / c | [sig, raw_msg, pk] | [valid (bool)] | Lazy-loaded verifier_body or PQ CDS plug-in |
| 0x02 (<2>) | spend_script | router_a / b / c | [(<-1>), ...args...] | [] | Signed spend-time verification script |
| 0x03 (<3>) | s16_flush | tx_builder | [state \|\| data] (>1,014B) | [sha(first_1014\|\|0x00)\|\|rem] | SHA256-S16 16-block flush helper |
| 0x04 (<4>) | tok_in_prefix | tx_builder | [i, cat] | [i, 82B token prevout prefix] | Token-bearing prevout record builder |
| 0x05 (<5>) | tok_out_prefix | tx_builder | [j, cat] | [j, 82B token output prefix] | Token-bearing output record builder |
| 0x06 (<6>) | leader_router | prevout_a / b / c | [(<-1>), ...args..., trailer] | [<1>] | MASTed profile authorization router |
| 0x07 (<7>) | cs_cds_tail | spend_script | [secp_tx_sig, mid, ht, secp_pk] | [] | Constant 12B scriptCode for O(1) CS+CDS |
| 0x534c4800..0x534c480f | wots_chain_0..15 | slhdsa_init | [prefix, x] | [x_15] | Dynamic WOTS+ hash chains (d = 0..15) |
| 0x534c4810 | fn_merkle | slhdsa_init | [adrs_prefix, auth, idx, node, h] | [root_node] | Shared FORS & XMSS Merkle path walker |
| 0x534c4811 | fn_wots_pk | slhdsa_init | [layer_tree, kp_be4, wots_sig, msg] | [wots_pk_16B] | WOTS+ checksum, 35-chain dispatch, WOTS_PK |

### Zero-`OP_CHECKSIG` Hybrid CDS Prefix (`hybrid_cds_prefix`, `41B`)

`hybrid_cds_prefix` (`SHA256 = 0x5da887c5...a643`) is a pure `(4 -> 3)` adapter `[compound_sig, raw_msg, compound_pk, pq_tag] -> [pq_sig, raw_msg, pq_pk]` (or `['', raw_msg, compound_pk]` when empty) with zero `OP_CHECKSIG` calls:

1. Parses `compound_pk = secp_pk (33B) || dispatch (1B) || pq_pk` and asserts `dispatch == pq_tag`.
2. Parses `compound_sig = 0x40 || secp_cds_sig (64B) || pq_sig (>= 1B)` (omitting `ht`; `OP_SIZE OP_VERIFY` rejects 0-byte `pq_sig` under strict `NULLFAIL`).
3. Executes `OP_CHECKDATASIGVERIFY` on `(secp_cds_sig, raw_msg, secp_pk)` (internally hashing `raw_msg` with SHA-256 for `secp256k1`) and forwards **raw `raw_msg`** unchanged to the Pure PQ CDS plug-in.

### FIPS 205 Pure SLH-DSA-SHA2-128s Plug-In (`slhdsa_init` + `slhdsa_cds_core`, `613B`)

Unchanged byte-for-byte from `rev3.0`, implementing FIPS 205 Pure SLH-DSA-SHA2-128s[\[3\]](https://csrc.nist.gov/pubs/fips/205/final) (Algorithm 24, `ctx = ""`, `n = 16`, `h = 63`, `d = 7`, `h' = 9`, `a = 12`, `k = 14`, `w = 16`, `m = 30`) with `slhdsa_pk = PK.seed (16B) || PK.root (16B)` and `slhdsa_sig = R (16B) || SIG_FORS (2,912B) || SIG_HT (4,928B)`:

- **`slhdsa_init` (`294B`, `(0 -> 0)` stack-neutral):** Dynamically synthesizes and registers the 18 `'SLH'`-namespaced helpers (`0x534c4800..0x534c4811`, embedding `wots_step_suffix` 7B, `fn_merkle` 66B, and `fn_wots_pk` 143B).
- **`slhdsa_cds_core` (`319B`, `(3 -> 1)` reusable):** Matches native `OP_CHECKDATASIG` arity `[slhdsa_sig, raw_msg (<= 9,950B), slhdsa_pk] -> [valid]` with strict `NULLFAIL`, randomized `H_msg`, 14-tree height-12 FORS, 7-layer height-9 XMSS hypertree, and exact altstack cleanup.

### Canonical Module Registry

Every parameter-free v4.1 module has a universal constant **SHA-256 of bytecode** across all vaults (cryptographically pinning every opcode and constant):

| Module | Size | SHA-256 of Bytecode | Role |
| --- | --- | --- | --- |
| cs_cds_tail | 12B | 0x64d013573f8e8b80992a4976d398f6e91119d128e22bad29d5b54b647b65d097 | Fn <7>: constant 12B scriptCode for O(1) CS+CDS |
| hybrid_cds_prefix | 41B | 0x5da887c5d173d7d373eac3d8d29cc1e968495ab299066b0723626c183350a643 | Zero-CS (4 -> 3) raw-msg hybrid CDS adapter |
| s16_flush | 11B | 0x10b4bfca83fc13da764f7784befb79d1d4259f16c79006a3464a49c6c1381b3c | Fn <3>: SHA256-S16 1,015B block flush helper |
| tok_in_prefix | 32B | 0x13d7c3c071f49869874958c06820c8e14e029c2d608fd879042405237d5c789f | Fn <4>: 114B token prevout prefix builder |
| tok_out_prefix | 30B | 0x5de41566341a9a71139533fa2510cbf08e6a896e370b0628eaad1b80f3e1a99e | Fn <5>: 114B token output prefix builder |
| tx_builder | 316B | 0x4ddaf47b537017ffb72b2a8087fd128d8fee055852a113bb3b3589581c8f270f | Zero-CS 3-stream SHA256-S16 'HYB-AGG\x01' (<64B guard) |
| slhdsa_init | 294B | 0x76894a2a1b554bc360ed5c1a100cd988e52538217196af13b5775f6fbe6f0ee7 | Stack-neutral (0 -> 0) registrar for 'SLH'\|\|0x00..0x11 |
| slhdsa_cds_core | 319B | 0xd4236ef48ad5dd6694202fe5dbbc0b330607b11dbc5e8915a7aef8bb46071663 | Reusable (3 -> 1) strict-NULLFAIL SLH-DSA core |
| slhdsa_cds_body | 613B | 0x8ecc835c00c712cdccd365813294507f90388f3a255c30a486b23dd2f44b5b37 | 1-shot (3 -> 1) plug-in: slhdsa_init \|\| slhdsa_cds_core |
| verifier_body | 655B | 0x31be7c7935d6a6d7d3fb859499b264b20d1622f4c2a0e508036b0496064bc7d3 | 1-shot (3 -> 1): <0x08> \|\| hybrid_cds_prefix \|\| slhdsa_cds_body |
| ms_witness_pin | 35B | 0x537c2062fd5126fcc542a73f331509d05505f23ee56e6a8d65677bbdffa5c08b | Layer 3 (2 -> 0) generalized multisig witness pin (Appendix D) |

*(Parameterized templates—`prevout_*` and `router_*`—embed per-vault hashes/keys and therefore have no single constant SHA-256 of bytecode. All `57B` outer shells share exact fixed prefix `0x748c6376a820` (`6B`) and suffix `0x885689568a6776c7c0c788ca517f75014f8768` (`19B`) around the 32-byte `leader_router_hash`; for node-RPC/indexer pattern recognition only, their normalized bytecode pattern fingerprint—which strips all push constants—is `0x226a2d234c3da3b2d0016c80d2c0e27ddbd0577da00e8735f412df7331f4f8bd`.)*

### Reference Templates and Production Deployments

- **Unified `v4.1` Vault (Profiles A, B, C, SLH-DSA-128s):** [template](templates/pq-vault-v4-slhdsa-128s.template.json) · [digest verifier](templates/pq-vault-v4-slhdsa-128s.template.check.mjs) · [`BCH_2026_05` VM tests & benchmarks](templates/pq-vault-v4-slhdsa-128s.template.test.mjs)
- **Standalone MMR `M`-of-`N` Multisig (`router_ms`, [Appendix D](#appendix-d--scheme-agnostic-mmr-m-of-n-multisig-profile-router_ms)):** [template](templates/pq-vault-v4-mmr-multisig.template.json) · [verifier](templates/pq-vault-v4-mmr-multisig.template.check.mjs) · [VM tests & `(M, N)` benchmark](templates/pq-vault-v4-mmr-multisig.template.test.mjs)
- **Production Deployment & Formal Verification (`rev3.0`):** **[PQVault](https://pqvault.cash)** ([Overview](https://about.pqvault.cash) · [GitHub](https://github.com/mainnet-pat/pq-vault) · [Formal Verification](https://pqvault.cash/docs/formal-verification)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7)) by `mainnet_pat` — non-custodial, RAM-only Web Worker wallet deploying [`rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0)'s `317B` wrapper (`P2SH20`/`P2SH32`, BCH + CashTokens), formally verified across Lean 4 (143 theorems, 0 `sorry`, 0 custom axioms), Z3 SMT (38,347/38,347 BCHN vectors, 56/56 contract proofs), and a BCHN C++20 differential oracle (212/212 vectors). Mainnet `rev3.0` vectors: [Hybrid `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732) · [Escape `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535).

**Live `v4.1` BCH Mainnet Spend Vectors** (dev build; each consolidates 2 aggregated inputs—1 BCH + 1 CashToken+dust—via a `59B` follower under the identical `57B` shell on zero-script-change `P2SH20`):

| Profile & Vault (P2SH20) | Path & Mode | Mainnet TX | TX Size | Leader Unlock |
| --- | --- | --- | --- | --- |
| Profile A (pzckql5d...tykr6) | Hybrid — Mode 1 (cs_cds_tail, F=800) | [192260fc...6664](https://bchexplorer.cash/tx/192260fc8e2460757bec0833d7019cb38e04233e9c008da6b8629db745326664) | 10,167B | 9,844B |
| Profile A (pzckql5d...tykr6) | Escape — Mode 2 (tx_builder, 0-CS, F=896) | [726fd6c0...71b4](https://bchexplorer.cash/tx/726fd6c010a79284460e58df71272d5bc58301f7281fb91754f36d9df67b71b4) | 10,327B | 10,000B |
| Profile B (pqzl2uym...uxgt) | Classical — Schnorr 0x61 | [59277f6e...2b57](https://bchexplorer.cash/tx/59277f6e5e1f16617a62fa8d7ce11a7682edea22dc98f2e04a9f6be74ef32b57) | 619B | 315B |
| Profile B (pqzl2uym...uxgt) | Escape — Mode 2 (tx_builder, 0-CS, F=912, secp_pk hidden) | [2adeff27...6d2f](https://bchexplorer.cash/tx/2adeff27125602aade9f31a1dcfc3ec85c925256efccfe375fa05a0a74536d2f) | 10,304B | 10,000B |
| Profile C (pz0eysmh...fyvd) | Pure-PQ — Mode 1 (eph cs_cds_tail, F=800) | [62c91f73...faf8](https://bchexplorer.cash/tx/62c91f7319d2f34c16daea1784165d4a930d2c3b8dcff78644f7350a7591faf8) | 9,917B | 9,589B |
| Profile C (pz0eysmh...fyvd) | Pure-PQ — Mode 2 (tx_builder, 0-CS, F=1010) | [d02e4919...315e](https://bchexplorer.cash/tx/d02e4919060edf2b3c892ad756c50360ba44e89902bf9ac0e528ae3e938e315e) | 10,328B | 10,000B |

## Operational Boundaries, VM Budgets, and Fan-In Benchmarks

Under `BCH_2026_05` standard relay rules, each input with `L = len(unlockingBytecode) <= 10,000` receives `opCostLimit = (L + 41) * 800`, `hashLimit = floor((L + 41) / 2)`, and `sigChecksLimit = floor((L + 41) / 43)`. Across `7 * 35 = 245` WOTS+ chains, `slhdsa_cds_body` averages `~6,960,000` `opCost` and `4,316` hash iterations (`576` fixed + `3,740` avg WOTS+, standard deviation `~159` iters / `~127k` `opCost`), plus `+1`–`+6` `H_msg` blocks when signing raw `spend_script || curr_txhash || LE5(curr_vout)` longer than 32 bytes.

### Unlocking Size Breakdown (SLH-DSA-128s, Aggregating Mode)

| Input Type | Unlocking Size L | Wire Input Size | Spend-Time Filler F | Notes |
| --- | --- | --- | --- | --- |
| Follower (Profiles A, B, C) | 59B (leader_idx <= 16) | 100B (101B <= 127; 102B <= 32,767) | 0B | 22,186 opCost / 3 hash iters (vs 80,000 / 50 limits) |
| Profile B Classical Leader | 315B (314B w/o <-1>) | 358B (357B w/o <-1>) | 0B | 38,521 opCost; beats P2PKH at N >= 7 inputs |
| Profile A Hybrid Leader (cs_cds_tail) | 9,844B (9,841B single) | 9,887B | 800B | Constant O(1) cost; +596 hash / +814k opCost headroom |
| Profile C Pure-PQ Leader (cs_cds_tail) | 9,589B (9,586B single) | 9,632B | 800B (or 950B) | Constant O(1) cost; +477 hash / +667k opCost (+552 hash at F=950, >99.95%) |
| Profile A Escape Leader (tx_builder) | 10,000B exact | 10,043B | 896B (898B single) | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |
| Profile B Escape Leader (tx_builder) | 10,000B exact | 10,043B | 912B (914B single) | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |
| Profile C Pure-PQ Leader (tx_builder) | 10,000B exact | 10,043B | 1,010B (1,012B single) | Zero OP_CHECKSIG; max 8,032,800 opCost ceiling |

*(If pairing Profile A Hybrid with Mode 2 tx_builder, cap spend-time filler at F <= 755B to stay within L <= 10,000B.)*

### Table 1 — O(1) `cs_cds_tail` and Profile B Classical Fan-In (`BCH_2026_05` Standard Relay)

Measured in [templates/pq-vault-v4-slhdsa-128s.template.test.mjs](templates/pq-vault-v4-slhdsa-128s.template.test.mjs) (BCH-only `P2SH32` inputs, 1 `P2SH32` output, `F = 800`, `leader_idx = 0`). Because `OP_CHECKSIGVERIFY` is O(1) in CashVM cost, leader budgets remain strictly constant for all `N >= 2` (**Profile A:** `9,844B`, `+813,593` `opCost` / `+596` hash headroom, `~3.73` sigma; **Profile C:** `9,589B`, `+667,317` `opCost` / `+477` hash headroom, or `+552` hash / `~3.45` sigma at `F = 950`; **Profile B Classical:** `315B`, `38,521` `opCost`; at `N = 1`, A/C unlocks are 3B shorter with `-2k` `opCost` / `-1`–`2` hash headroom):

| Inputs (N) | Profile A TX Size | Profile C TX Size | Profile B Classical TX Size | Follower opCost / Hash |
| --- | --- | --- | --- | --- |
| 1 | 9,938B | 9,683B | 412B | 0 / 0 |
| 10 | 10,841B | 10,586B | 1,312B | 22,186 / 3 |
| 50 | 14,841B | 14,586B | 5,312B | 22,186 / 3 |
| 100 | 19,841B | 19,586B | 10,312B | 22,186 / 3 |
| 500 | 59,843B | 59,588B | 50,314B | 22,186 / 3 |
| 880 | 97,843B | 97,588B | 88,314B | 22,186 / 3 |

Both **Profile A and Profile C scale to ~900 SLH-DSA-128s inputs per 100 KB TX** with zero VM-budget degradation, and **Profile B Classical** sweeps up to **~995 inputs**.

### Table 2 — O(N) Zero-`OP_CHECKSIG` `tx_builder` Fan-In (`L = 10,000B` Exact)

Measured for Profile A Escape (`F = 896`, `opCostLimit = 8,032,800`, `hashLimit = 5,020`, BCH-only `P2SH32` inputs, 1 `P2SH32` output; Profile B Escape and Profile C match within `< 2k` `opCost`):

| Inputs (N) | Est. TX Size | Wrapper opCost | Wrapper Hash Iters | Proj. SLH Avg opCost | opCost Headroom | Proj. SLH Avg Hash | Hash Headroom |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 10,097B | 52,353 | 35 | 7,012,353 | +1,020,447 | 4,351 | +669 |
| 10 | 10,997B | 137,135 | 47 | 7,097,135 | +935,665 | 4,363 | +657 |
| 24 | 12,397B | 289,460 | 66 | 7,249,460 | +783,340 | 4,382 | +638 |
| 50 | 14,997B | 552,000 | 101 | 7,512,000 | +520,800 | 4,417 | +603 |
| 75 | 17,497B | 807,201 | 134 | 7,767,201 | +265,599 | 4,450 | +570 |
| 95 | 19,497B | 1,014,702 | 161 | 7,974,702 | +58,098 | 4,477 | +543 |
| 100 | 19,997B | 1,062,323 | 169 | 8,022,323 | +10,477 | 4,485 | +535 |

Even under complete `secp256k1` deprecation, **75 pure-PQ inputs** consolidate in `~17.5 KB` with `+266k` `opCost` headroom (~98% first-try pass rate), and **100–110+ inputs** succeed in `~20 KB` with hedged `opt_rand` rerolls. *(Token-bearing inputs—which invoke `tok_in_prefix`, hash `comm`, and emit `114B` records flushing `SHA256-S16` ~2.8x more often—or many outputs add extra `opCost` per input/output and reduce Mode 2's ceiling proportionally; Mode 1 `cs_cds_tail` remains O(1) regardless of tokens or outputs.)*

## Security Analysis

The formal cryptographic proof of CS + CDS binding appears in [Appendix A](#appendix-a--cryptographic-soundness-proof-for-cs--cds-binding).

| Vector | Defense & Bound |
| --- | --- |
| Classical break of PQ_1 (Profile A Hybrid) | hybrid_cds_prefix OP_CHECKDATASIGVERIFY enforces secp256k1 Schnorr EUF-CMA over raw spend_script |
| Quantum break of secp256k1 (Profiles A & C) | FIPS 205 Pure SLH-DSA-128s over raw spend_script + Theorem 1 (128-bit QROM binding in cs_cds_tail) |
| External pre-hash collision attack on spend_script | Eliminated: Pure SLH-DSA hashes raw spend_script internally via randomized H_msg (2^128 quantum TCR) |
| Untrusted spend_script mutating stack before sig check | All routers verify sig via <1> OP_INVOKE OP_VERIFY strictly before executing <2> OP_INVOKE |
| Dangling or injected <-1> passing as truthy | All routers push trailing <1>; CLEANSTACK aborts unless spend_script leaves empty stack [] |
| Paired / self-delegating follower bypass | Follower checks byte 0 == 0x4f; OP_UTXOBYTECODE forbids negative leader_idx (no follower starts with 0x4f) |
| Unauthorized follower attachment on partial sighash | Profile B forbids <-1> when ht not in {0x41, 0x61}; signed spend_scripts put len != 1 arg in slot 0 |
| Dual-leader / mixed-leader follower malleability | Mode 2 tx_builder enforces <64B on all other same-scriptPubKey inputs; Mode 1 wallet puts <= 1 <-1> leader |
| Quantum ECDSA sign-flip forgery (R_1 = -R_2) | Strict 64B Schnorr enforcement in hybrid_cds_prefix (<0x40>) and cs_cds_tail (<64> OP_NUMEQUALVERIFY) |
| Branch-selector malleability (non-MINIMALIF) | OP_DUP OP_SIZE OP_EQUALVERIFY admits only "" (0) and 0x01 (1) |
| Swapping router, key, PQ CDS body, or filler | 32B P2SH32 / OP_HASH256 / OP_SHA256 commitments + exact filler OP_EQUALVERIFY inside signed spend_script |
| Quantum / key-holder TXID malleability | Holder of secp_sk (or ephemeral d_eph in Mode 1) can re-sign same M; transaction effects remain invariant |
| Replay of bugged or loose spend_script across UTXOs | All routers unconditionally append curr_txhash \|\| LE5(curr_vout) (37B) to signed message before <1> OP_INVOKE |

### Malleability Boundaries

- **Against classical third parties:** Every push in Profiles A, B, and C—including fillers, `spend_script`, router, and follower `[leader_idx, prevout_*]`—is cryptographically bound or hash-pinned (assuming Mode 2 signers enforce the CashTokens refusal rule and Mode 1 wallets place at most one `<-1>` leader per `scriptPubKey` per transaction).
- **Under quantum exposure:** On Mode 1 (`cs_cds_tail`), a quantum attacker recovering `d` (or `d_eph`) in the mempool can re-sign the *exact same* `M = SHA256(mid)`, mutating TXID without altering any input, output, or token (workflows requiring unconfirmed child transactions or CPFP under live Q-Day conditions should use Mode 2). On Mode 2 (`tx_builder` on Escape / Profile C), even TXID is post-quantum non-malleable.

## Ecosystem Integration and Limitations

### CoinJoin, CashFusion, and Multi-Address Batching

- **Multi-address batching:** Distinct v4.1 vault addresses (mixing Profiles A, B, C, or MMR multisig) aggregate independently in the same transaction.
- **CoinJoin / CashFusion:** Receiving is a standard `35B` `P2SH32` (or `23B` `P2SH20`) output. Mode 1 (`cs_cds_tail`) scales O(1) and supports every BCH sighash flag; because SLH-DSA is stateless, aborted or retried interactive rounds carry zero key-reuse risk.

### Post-Quantum Migration Readiness (`CHIP-2026-12`)

Draft `CHIP-2026-12`[\[14\]](https://gitlab.com/0353F40E/pqcm) explores deprecating standalone `secp256k1` opcodes after native PQ activation. Every v4.1 profile survives without a consensus carve-out: **Profiles A & B** switch to the hidden Escape branch (`<0>`) with Mode 2 `tx_builder`, and **Profile C** simply switches `spend_script` from Mode 1 to Mode 2 at spend time (zero key rotation).

### Double-Spend Proofs (DSP v2)

Because `prevout_*` does not execute `OP_CHECKSIG` at top level, v4.1 uses a DSP v2 extension matching the exact fixed prefix/suffix bytes of the `57B` shell (never a push-stripped pattern fingerprint), canonical routers (`router_a`/`b`/`c`), and canonical `spend_script` templates:

- **Universal O(1) PQ-leg leader proof (any `spend_script`):** Two valid branch-CDS authentications (full `verifier_body` on Profile A `sel = <1>`, or `esc_cds_body`/`pq_cds_body` on pure-PQ legs) over `(spend_script_1 || U)` and `(spend_script_2 || U)` for the same outpoint `U` with `pq_sig_1 != pq_sig_2` (or `sel_1 != sel_2`). Works for any future custom `spend_script`, fires on key-holder re-signs, and blocks both classical `PQ_1`-break forgeries and quantum `secp_tx_sig`-only bystander alarms.
- **Profile B Classical leader proof (`sel = <1>`):** Verify `OP_HASH256(secp_pk) == param_secp_pk_hash` inside `router_b` and check the `OP_CHECKSIG` signature with `scriptCode = router_b` (paired with either a second `sel = <1>` BIP143 pushdata proof or a conflicting `sel = <0>` Escape branch-CDS proof).
- **Mode 1 (`cs_cds_tail`) O(N) follower proof (`curr_outpoint != U`):**
    1. Verify disputed outpoint `U`'s locking bytecode matches the `P2SH32`/`P2SH20` lock of `prevout_*`.
    2. Verify the leader's full branch-CDS authentication over `spend_script || curr_outpoint` and confirm `spend_script` matches the canonical aggregating `cs_cds_tail` template (`<-1> OP_EQUALVERIFY`, `ht in {0x41, 0x61}`).
    3. Supply all `inCnt` 36-byte outpoints (`hashPrevouts`) with opaque `hashUtxos`/`hashSequence`/`hashOutputs`, verify `SHA256(preimage) == mid`, and verify `U` appears at index `k != leader_idx`.
- **Mode 2 (`tx_builder`, `'HYB-AGG\x01'`) O(N) follower proof (`curr_outpoint != U`):**
    1. Verify `U`'s locking bytecode matches `prevout_*` (blocking unrelated CoinJoin co-participants from being cited).
    2. Verify the leader's full branch-CDS authentication over `spend_script || curr_outpoint` and confirm `spend_script` commits to `<hyb_agg_digest> OP_EQUALVERIFY`.
    3. Check header bounds (`1 <= inCnt < 2^31`, `1 <= outCnt < 2^31`, `0 <= inIdx < inCnt`) and **enforce `tx_flags == 0x01`** (preventing same-TX forgery between coexisting `0x00` spends).
    4. Supply all `inCnt` 42-byte Stream 1 records (keeping `prevout_hash` and `out_hash` opaque), reconstruct `in_hash` in reverse order via `SHA256-S16` (`IV = LE32(1)`), verify `SHA256('HYB-AGG\x01' || ...) == hyb_agg_digest`, verify record `inIdx` equals `curr_outpoint`, and verify `U` appears at index `k != inIdx`.

### Limitations

- **Single-address aggregation only:** Followers must share the exact same `scriptPubKey` as their leader (cross-address aggregation requires a CashToken delegation tier such as Quantumroot).
- **Standalone vault scope:** Not intended for embedding inside composite scripts (relies on `OP_DEPTH`, byte-0 `0x4f`, and `<64B` follower sizing); use `rev3.0` ([Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b)) for inline `OP_CHECKSIG` composability.
- **Mode 2 CashTokens caveat:** Applies only to zero-`OP_CHECKSIG` `tx_builder`; Mode 1 has full native CashTokens commitments.
- **Tail VM-limit retry (<0.05%) & signing latency (~0.6 s in C):** Wallets must evaluate leaders locally against `BCH_2026_05` limits and re-sign with fresh `opt_rand` on rare WOTS+ tail outliers.

## Conclusion

Revision 4.1 delivers stateless, deprecation-proof post-quantum custody on Bitcoin Cash today with zero consensus changes: one immutable `57B` `P2SH` shell, `100B`-wire followers, four pluggable single-owner and MMR multisig profiles, offline-upgradeable `spend_script`s scaling to ~880–900 SLH-DSA inputs/TX (~75–100+ without `OP_CHECKSIG`), and live mainnet verification across all six single-owner spend paths.

## Appendix A — Cryptographic Soundness Proof for CS + CDS Binding

We prove the 128-bit QROM soundness of binding `OP_CHECKSIGVERIFY` (CS) and `OP_CHECKDATASIGVERIFY` (CDS) through a shared 64-byte BCH Schnorr signature in `cs_cds_tail` (as well as in `rev3.0`'s `hybrid_prefix`). Crucially, the quantum binding theorem requires **no secrecy** of the `secp256k1` private key $d$, establishing identical 128-bit PQ soundness for **both** Profile A (persistent `secp_pk`) and Profile C (throwaway ephemeral `P_eph`).

### Adversarial Model

Let $P = dG$ be a compressed `secp256k1` public key on curve $E(\mathbb{F}_p)$ (prime subgroup order $n$, field prime $p \equiv 3 \pmod 4$) pinned inside an authenticated `spend_script` alongside 32-byte `mid`, 1-byte `ht`, and constant `cs_cds_tail`. Consider:

- **Classical Adversary ($\mathcal{A}_{\text{class}}$):** On Profile A, a PPT adversary possessing a total break of `PQ_1` attempting to authorize a spend without `secp_sk`. Blocked directly by `hybrid_cds_prefix`'s `OP_CHECKDATASIGVERIFY` over raw `spend_script` (and `cs_cds_tail`'s `OP_CHECKSIGVERIFY`), reducing to `secp256k1` Schnorr EUF-CMA.
- **Quantum Adversary ($\mathcal{A}_{\text{quant}}$):** A QPT adversary knowing $d = \log_G(P)$ (either via Shor's algorithm on Profile A or even if $d_{\text{eph}}$ were published on Profile C) and observing valid PQ signatures on $q \ge 1$ authorized `spend_script`s committing to digests $M_1, \dots, M_q$, attempting to spend a transaction whose sighash $m_1 = \text{Sighash}(\text{tx}, \text{in}, \text{ht}, \text{cs\_cds\_tail})$ satisfies $m_1 \notin \{M_1, \dots, M_q\}$ without forging the PQ scheme.

### Lemma 1 (Strict BCH Schnorr Dispatch and Unique Nonce Point)

In any execution where `cs_cds_tail` completes without aborting, both `OP_CHECKSIGVERIFY` and `OP_CHECKDATASIGVERIFY` execute BCH Schnorr verification (never ECDSA) and reconstruct the identical curve point $R' \neq \mathcal{O}$.

**Proof.** `cs_cds_tail` enforces `len(secp_tx_sig) = 64` via `<3> OP_PICK OP_SIZE <64> OP_NUMEQUALVERIFY`, appends the 1-byte `ht` (`65B` total) for `OP_CHECKSIGVERIFY`, and passes the identical 64-byte `secp_tx_sig = (r, s)` alongside the same 33-byte `P` to `OP_CHECKDATASIGVERIFY`. Under Bitcoin Cash consensus rules[\[12\]](https://documentation.cash/protocol/forks/2019-05-15-schnorr.html), 65-byte `OP_CHECKSIG` and 64-byte `OP_CHECKDATASIG` signatures are unconditionally parsed as BCH Schnorr.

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

Let $m_1 = \mathrm{Sighash}(\text{tx}, \text{in}, \text{ht}, \text{cs\_cds\_tail})$ be the 256-bit sighash checked by `OP_CHECKSIGVERIFY`, and let $M = \mathrm{SHA256}(\text{mid})$ be the 256-bit digest checked by `OP_CHECKDATASIGVERIFY`. Any adversary—classical or quantum, **even knowing $d$**—that passes `cs_cds_tail` with $m_1 \neq M$ must produce $(r, m_1)$ satisfying:

$$
\mathrm{SHA256}(r \parallel P \parallel m_1) \equiv \mathrm{SHA256}(r \parallel P \parallel M) \pmod n
$$

**Proof.** By Lemma 1, passing both `OP_CHECKSIGVERIFY` ($m_1$) and `OP_CHECKDATASIGVERIFY` ($M = \mathrm{SHA256}(\text{mid})$) with the same $(r, s, P)$ reconstructs the identical point $R'$:

$$
sG - e_1 P = R' = sG - e_2 P \iff (e_1 - e_2) P = \mathcal{O} \iff e_1 \equiv e_2 \pmod n
$$

where $e_1 = \mathrm{SHA256}(r \parallel P \parallel m_1) \bmod n$ and $e_2 = \mathrm{SHA256}(r \parallel P \parallel M) \bmod n$, because `secp256k1` has prime order $n$ and $P \neq \mathcal{O}$. Because `mid`, `ht`, `P`, and `cs_cds_tail` are authenticated inside `spend_script` by the PQ signature before `cs_cds_tail` runs, $M$ and $P$ are fixed. Q.E.D.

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

    With a fresh ephemeral $P_{\text{eph}}$ per spend (Profile C—or even optionally in Profile A's `cs_cds_tail`), **$q = 1$ strictly**, achieving the full $\Omega(2^{256})$ classical / $\Omega(2^{128})$ quantum Grover bound with zero multi-target degradation.

### Theorem 2 (End-to-End Unforgeability)

Spending any v4.1 `P2SH32` vault (leader or follower) on an unauthorized transaction implies at least one of:

1. **Hash-commitment break:** Breaking 256-bit preimage/second-preimage resistance of `P2SH32`, `router_*_hash`, `OP_HASH256` key commitments, or `OP_SHA256` verifier commitments ($\Omega(2^{128})$ quantum queries; sole-owner `P2SH20` retains practical $\sim 80$-bit quantum preimage security due to poor Grover parallelization).
2. **Profile A classical break ($\mathcal{A}_{\text{class}}$):** Forging BCH Schnorr under `secp_pk` on `spend_script` (holds even under a total break of `PQ_1`).
3. **Post-quantum forgery or binding break ($\mathcal{A}_{\text{quant}}$ on Profiles A/C or Profile B Escape):** Either forging FIPS 205 Pure SLH-DSA-SHA2-128s over raw `spend_script` (128-bit PQ EUF-CMA with randomized $H_{\text{msg}}$ target-collision resistance), breaking Theorem 1's SHA-256 binding in `cs_cds_tail` ($\Omega(2^{128}/\sqrt{q})$ quantum for $m_1 \neq M$), finding a BIP143 double-SHA-256 sighash second-preimage/collision for $m_1 = M$ ($\Omega(2^{128})$ quantum second-preimage / $\Omega(2^{85})$ BHT collision in interactive chosen-TX protocols), or finding a SHA-256 second-preimage/collision in `'HYB-AGG\x01'` ($\Omega(2^{128})$ / $\Omega(2^{85})$).
4. **Profile B classical spend ($\mathcal{A}_{\text{class}}$ only):** Forging BCH Schnorr under `secp_pk` (by design, Profile B trades spend-time PQ safety for classical daily UX and Q-Day escape readiness).

## Appendix B — Signer, Wallet, and Custom Plug-In Obligations

- **Key derivation:** Derive `secp_sk`, primary PQ seed, and independent escape PQ seed from one master seed with distinct domain separators; expand every 48-byte FIPS 205 seed (`SK.seed(16) || SK.prf(16) || PK.seed(16)`) via a KDF/XOF (never zero-pad `PK.seed`).
- **Signing pipeline — Mode 1 (`cs_cds_tail`, Profiles A & C):**
    1. For aggregating spends (`N > 1`), designate **exactly one** `leader_idx` per `scriptPubKey`, set `ht = 0x61`, and place `<-1>` in slot 0; otherwise omit `<-1>` (`64B` `secp_tx_sig` in slot 0).
    2. Compute `mid = SHA256(SighashPreimage(tx, leader_idx, scriptCode = cs_cds_tail, ht))` and sign `SHA256(mid)` with 64B BCH Schnorr (`secp_sk` on Profile A, or fresh `d_eph` on Profile C, discarding `d_eph` immediately).
    3. Assemble `spend_script` (`filler_check || <mid> || <ht> || <secp_pk> || <cs_cds_tail> <7> OP_DEFINE <7> OP_INVOKE [|| <-1> OP_EQUALVERIFY]`) and form `signed_msg = spend_script || curr_txhash (32B) || LE5(curr_vout) (5B)`.
    4. Sign **raw `signed_msg`** (no external pre-hash): on Profile A, pack `0x40 || secp_cds_sig (64B over SHA256(signed_msg)) || slhdsa_sig (raw, ctx = "")`; on Profile C, produce `slhdsa_sig` directly.
    5. Unlock every other same-`scriptPubKey` input as `[pushNum(leader_idx), pushBytes(prevout_*)]`.
- **Signing pipeline — Mode 2 (`tx_builder`, 0-CS):**
    1. Enforce the CashTokens refusal checklist in [Mode 2](#mode-2-tx_builder-316b-hyb-aggx01--zero-op_checksig-full-tx-fallback-75100-inputstx).
    2. Select `tx_flags = 0x01` (aggregating, slot-0 `<-1>`) or exact 1B `0x00` (single-input, no `<-1>`), compute `hyb_agg_digest`, assemble `spend_script`, and set `F` for `L = 10,000B` exact (`896` A Escape, `912` B Escape, `1,010` C).
    3. Sign **raw `spend_script || curr_txhash || LE5(curr_vout)`** with Pure SLH-DSA (`ctx = ""`).
- **Signing pipeline — Profile B Classical (`sel = <1>`):** Sign BIP143 with `scriptCode = router_b` (64B BCH Schnorr or `LOW_S` + `STRICTENC` DER ECDSA `|| ht`), push `secp_pk` (`33B`), and prepend `<-1>` **iff** `(ht & 0xdf) == 0x41` (`0x41` or `0x61`; default to `0x61` `SIGHASH_UTXOS` so offline signers commit to follower values and tokens, treating `0x41` as a legacy fallback).
- **Local VM check & tail retry:** Evaluate the leader locally against `BCH_2026_05` limits before broadcast; re-sign SLH-DSA with fresh `opt_rand` on rare WOTS+ tail outliers (<0.05% in Mode 1; high-fan-in `N >= 75` in Mode 2).
- **Watch-only & multi-call composition:** Replace unused key hashes (`param_esc_pk_hash`, `param_secp_pk_hash`) with literal 32B pushes to keep dormant keys hidden. Custom contracts needing multiple SLH-DSA checks per input should call `slhdsa_init` (`0x76894a2a...0ee7`) once and invoke `slhdsa_cds_core` (`0xd4236ef4...1663`) repeatedly.

## Appendix C — Legacy Inline `OP_CHECKSIG` Wrapper (`rev3.0`, `317B`)

Revision 3.0 ([GitLab `rev3.0`](https://gitlab.com/0353F40E/pqcash/-/tags/rev3.0) · [GitHub `rev3.0`](https://github.com/A60AB5450353F40E/pqcash/releases/tag/rev3.0)), deployed in production on BCH mainnet by [PQVault](https://pqvault.cash)[\[16\]](https://bitcoincashresearch.org/t/universal-post-quantum-vault-architecture-and-slh-dsa-sha2-128s-verifier-in-bitcoin-cash-script/2745/7), remains the recommended specification for three specific use cases:

1. **Byte-for-byte `CHIP-2026-06 v0.2` single-signature wire parity** (`compound_sig = 0x40 || secp_sig (64B) || pq_sig || ht (1B)`, `2` sigChecks instead of `3`, single Schnorr signature).
2. **Unmodified pre-quantum `dsproof-beta` relay** (via its 12-byte `OP_ACTIVEBYTECODE` self-pinning preamble `[0]`, requiring 0 extra DSP wire bytes for non-`SIGHASH_UTXOS` conflicts).
3. **Inline `OP_CHECKSIG` contract composability** (embedding `hybrid_prefix` + `slhdsa_cds_body` directly inside multi-input covenants where `OP_CHECKSIGVERIFY` must sign the outer `redeemScript` as `scriptCode`).

`rev3.0` locks UTXOs to a `317B` `P2SH32`/`P2SH20` router (`9,765B` hybrid / `9,785B` escape with `F = 800`, capped at 10 inputs per 100 KB TX) using the unchanged `slhdsa_cds_body` (`613B`, `0x8ecc835c...5b37`) alongside `hybrid_prefix` (`56B`, `0x17ebc58c78af740a5226a809a2b882c8f021cfbd31e7dffd74283b5a4e0d002a`) and `escape_builder` (`118B`, `'HYB-MIG\x02'`, `0x6c7e005a07012b0720fe2e08c1a928c0f50fc493c1e20fdba286e17bb76931ba`). Full templates, `.check.mjs` verifiers, and mainnet vectors ([Hybrid TX `aebd17ed...7732`](https://bchexplorer.cash/tx/aebd17ed98e54d0175371052c1798bf49a47f300d8d4ae5be00a6949c5987732), [Escape TX `265b690d...4535`](https://bchexplorer.cash/tx/265b690d764ea3ce0a16fd1600335a160d45468b3359b1f982993cdf03e44535)) are preserved under the `rev3.0` release tag.

## Appendix D — Scheme-Agnostic MMR `M`-of-`N` Multisig Profile (`router_ms`)

Because Layer 1 (`prevout_*`, `57B`) decouples aggregation from authorization, arbitrary `M`-of-`N`—and **weighted**—PQ multisig vaults plug straight into the **exact same `57B` shell** and `59B` (`100B`-wire) follower format with zero Layer 1 changes.

Instead of verifying `M` PQ signatures inline, `router_ms` (`169B` for `M <= 16`, `170B` for `17 <= M <= 127`; pattern fingerprint `0x2e47c3753f04dc6605022ddc1a4285437bd9b56a84e35459f121f382916883d2`) delegates authorization to co-spent signer UTXOs in the same transaction, committing to the `N` co-signer `scriptPubKey`s via `SHA256(LE4(N_count) || peaks)` over a **Merkle Mountain Range (MMR)** and verifying `M` proof-to-peak inclusion proofs.

### Why MMR Proof-to-Peak

- **Deterministic and CVE-2012-2459 immune:** An MMR decomposes `N` leaves into `popcount(N)` perfect binary trees ("mountains") ordered from tallest to smallest (one peak per set bit of `N`). Because the accumulator `(N_count, peaks)` maps 1-to-1 to the leaf sequence, proof-to-peak verification has zero duplicate-subtree ambiguity.
- **Explicit domain separation (CVE-2017-12842 immune):** Leaves are hashed as `leaf(bc) = SHA256(0x00 || bc)` and internal merges as `merge(L, R) = SHA256(0x01 || L || R)`—preventing 64-byte `P2S` scripts from colliding with internal nodes at zero extra SHA-256 block cost.
- **Zero-`OP_XOR` CashVM peak walk:** Shifting both `leaf_idx` and `N_count` right at each level stops at the exact mountain height where `(leaf_idx >> (h + 1)) == (N_count >> (h + 1))`, leaving `upper = N_count >> (h + 1)` on the stack so `peak_index = popcount(upper)`.
- **Heterogeneous & weighted co-signers:** Each leaf is an arbitrary locking bytecode (`P2SH32`, `P2SH20`, `P2S`, or `P2PKH`), allowing mixed **Profile A, B, and C** co-signers—or nested multisigs—and cross-vault authorization (one set of `M` co-signer inputs can unlock multiple multisig vaults in the same transaction). Unique leaves yield standard unweighted `M`-of-`N`; intentionally placing a co-signer's `scriptPubKey` at `w` leaf positions yields **weighted** `M`-of-`N` (a single co-signer input can satisfy all `w` proofs by repeating its `sib_idx`).

### Unlocking ABI and `router_ms` Structure (`169B`, Fn `<6>`)

Push `M` interleaved triplets in strictly ascending `leaf_idx` order (`0 <= idx_0 < idx_1 < ... < idx_{M-1} < N_count`, with `idx_0` closest to the top of the stack so each loop iteration pops in O(1)):

```text
// Multisig Leader (depth > 1):
//   [<-1>, sib_{M-1}, proof_{M-1}, idx_{M-1}, ..., sib_0, proof_0, idx_0, mmr_blob, router_ms, prevout_ms]
// Multisig Follower (depth = 1, 59B unlock / 100B wire):
//   [leader_idx, prevout_ms]
//
// Accumulator: mmr_blob = LE4(N_count) || peak_0 || ... || peak_{popcount(N)-1} (1 <= N_count < 2^31)
// Router commits to: param_mmr_hash = SHA256(mmr_blob) and param_threshold_m = M (1 <= M <= N)
```

Making `<-1>` mandatory in `router_ms` (`<-1> OP_EQUALVERIFY <1>`) eliminates single-input `<-1>` malleability while enabling `100B`-wire followers on every spend.

### Zero-Malleability Co-Signer Witness Pin (`ms_witness_pin`, `35B`)

Because `SIGHASH_ALL | SIGHASH_UTXOS` and `tx_builder` do not sign sibling `unlockingBytecode`s, `router_ms` alone locks transaction effects while leaving the multisig witness malleable (slot swaps, duplicate leaders, or `sib_idx` permutations). Spend-script-capable co-signers (Profiles A, B Escape, and C) eliminate this deterministically—with zero `OP_RETURN` outputs and full Mode 1 compatibility—by embedding the parameter-free `35B` `ms_witness_pin` module (`SHA256 = 0x537c2062...c08b`, zero altstack/Fn IDs, `(2 -> 0)`) in their `spend_script`:

```text
// Usage inside co-signer spend_script (Mode 1 cs_cds_tail or Mode 2 tx_builder):
//   <sha256(leader_ss)> <leader_idx> ms_witness_pin   (repeat per multisig vault in TX)
OP_DUP OP_INPUTBYTECODE OP_SHA256
OP_ROT OP_EQUALVERIFY
OP_DUP OP_UTXOBYTECODE OP_TXINPUTCOUNT
OP_BEGIN
  OP_1SUB
  OP_DUP <3> OP_PICK OP_NUMNOTEQUAL OP_IF
    OP_DUP OP_UTXOBYTECODE <2> OP_PICK OP_EQUAL OP_IF
      OP_DUP OP_INPUTBYTECODE OP_SIZE OP_NIP <64> OP_LESSTHAN OP_VERIFY
    OP_ENDIF
  OP_ENDIF
  OP_IFDUP OP_NOT
OP_UNTIL
OP_2DROP
```

- **How it locks every byte:** Pinning `SHA256(OP_INPUTBYTECODE(leader_idx))` fixes the leader's proofs, `sib_idx` values, and slot; requiring `<64B` on all other inputs matching `OP_UTXOBYTECODE(leader_idx)` forces every sibling onto the unique `MINIMALDATA` follower push `[pushNum(leader_idx), prevout_ms]`.
- **Cost & composability:** Adds `69B` (`leader_idx <= 16`) to `spend_script` (fits `L <= 10,000B` at `F = 800` in Mode 1; trim `F` by `69B` in Mode 2) and costs `~2.5k` `opCost` / `0` hashes per follower (supporting **~300–350 followers** in Mode 1 headroom). Multi-vault and nested spends repeat `<h_v> <idx_v> ms_witness_pin`; single-input multisig spends with zero followers can optionally emit `<leader_idx> OP_INPUTBYTECODE OP_SHA256 <h> OP_EQUALVERIFY` in O(1).
- **Non-`spend_script` co-signers:** One pinning co-signer suffices for TX-wide non-malleability, though having all spend-script co-signers include it avoids trusting peers. If all `M` signers use bare `OP_CHECKSIG` (e.g. Profile B Classical / `P2PKH`), transaction effects stay bound by `SIGHASH_ALL | SIGHASH_UTXOS` while the multisig witness remains TXID-malleable.

### Security Obligations

1. **Mandatory full-TX co-signer sighash & dedicated signing addresses:** Every co-signer UTXO committed in the MMR **must** commit to all transaction inputs and outputs (`SIGHASH_ALL | SIGHASH_UTXOS`, `0x61`, or Mode 2 `tx_builder`). Never enroll a signing address that signs partial sighashes (`ANYONECANPAY`, `SINGLE`, `NONE`)—otherwise an attacker collecting `M` partial signatures could bundle them into an unauthorized sweep of the multisig vault. Wallets should dedicate a separate signing address exclusively to MMR co-signing (replenished via a small change output on each spend).
2. **No self-inclusion or cyclic delegation:** Never include `prevout_ms` in its own MMR and never form delegation cycles across nested multisigs (e.g., Vault X enrolling Vault Y while Vault Y enrolls Vault X, which would allow mutual zero-signature unlocks).
3. **Deduplication for unweighted policies:** Vault creation software must deduplicate all `N` co-signer `scriptPubKey`s unless weighted voting is explicitly intended.
4. **`P2SH32` default (or commit-reveal for `P2SH20`):** Multi-party vaults should default to `P2SH32` (128-bit classical and PQ security); if legacy `P2SH20` is required, co-signers must run a commit-reveal setup ceremony before exchanging `scriptPubKey`s (preventing a malicious participant from grinding a $2^{80}$ classical `HASH160` collision on `prevout_ms`).
5. **0-conf / DSP caveat:** Because `router_ms` delegates authorization to co-signer addresses rather than specific outpoints, a quorum can double-spend a multisig UTXO using disjoint co-signer UTXOs without triggering a co-signer double-spend proof; receivers accepting `router_ms` spends should wait for confirmation unless a multisig-level DSP rule is deployed.

### VM Limit Boundary Benchmark (`BCH_2026_05` Standard Relay)

Measured in [templates/pq-vault-v4-mmr-multisig.template.test.mjs](templates/pq-vault-v4-mmr-multisig.template.test.mjs) across worst-case proofs in the tallest mountain (`0B` filler—every `32B` sibling self-funds `+16` hash budget and `+25.6k` `opCost` while consuming only `2` hashes and `~1.2k` `opCost`):

| Policy | Peaks | Router Size | Leader Unlock L | Leader opCost | opCost % of Limit | Leader Hash Iters | Hash % of Limit | Follower opCost / Hash |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 2-of-3 | 2 | 169B | 369B | 41,234 | 12.6% | 14 | 6.8% | 4,412 / 3 |
| 3-of-5 | 2 | 169B | 500B | 72,415 | 16.7% | 23 | 8.5% | 4,674 / 3 |
| 5-of-9 | 2 | 169B | 799B | 140,050 | 20.8% | 43 | 10.2% | 5,272 / 3 |
| 7-of-10 | 2 | 169B | 999B | 193,046 | 23.2% | 57 | 11.0% | 5,672 / 3 |
| 10-of-15 | 4 | 169B | 1,298B | 265,750 | 24.8% | 75 | 11.2% | 6,270 / 3 |
| 20-of-31 | 5 | 170B | 2,917B | 625,428 | 26.4% | 181 | 12.2% | 9,508 / 3 |
| 30-of-63 | 6 | 170B | 5,377B | 1,120,530 | 25.9% | 340 | 12.6% | 14,428 / 3 |
| 30-of-1000 | 6 | 170B | 9,247B | 1,758,452 | 23.7% | 580 | 12.5% | 22,168 / 3 |

In a 100 KB standard transaction, `router_ms` supports up to **9–10 simultaneous SLH-DSA-128s co-signers** (Profiles A or C) or **30+ Profile B classical co-signers** (upgrading smoothly to PQ Q-Day escapes without moving vault UTXOs), alongside hundreds of `100B`-wire multisig followers.

## Revisions

**Revision 4.1**
- Introduced the 3-layer Universal Post-Quantum Vault Architecture: immutable `57B` `P2SH32`/`P2SH20` shell (`0x226a2d23...f8bd`), `59B` (`100B`-wire) followers (`0x4f` sentinel), and four pluggable routers — **Profile A** (`169B`), **Profile B** (`153B`, `P2PKH32` on both legs), **Profile C** (`89B`), and **MMR Multisig** (`169B`, [Appendix D](#appendix-d--scheme-agnostic-mmr-m-of-n-multisig-profile-router_ms)) — with Layer 2 outpoint pinning (`spend_script || curr_txhash || LE5(curr_vout)`), raw-message Pure SLH-DSA (`41B` `hybrid_cds_prefix`), and trailing `<1>` `CLEANSTACK` enforcement.
- Added spend-time Layer 3 modules: `12B` O(1) `cs_cds_tail` (~880–900 SLH-DSA inputs/TX, including Pure-PQ Profile C via ephemeral `P_eph`), `316B` zero-`OP_CHECKSIG` `SHA256-S16` `'HYB-AGG\x01'` `tx_builder` (~75–100+ pure-PQ inputs/TX, `<64B` sole-leader guard), and `35B` `ms_witness_pin` (`0x537c2062...c08b`) for zero-malleability multisig spends.
- Verified all 6 Profile A/B/C aggregated BCH + CashTokens spend paths live on BCH mainnet (`P2SH20`) and consolidated unified `v4.1` templates (`pq-vault-v4-slhdsa-128s.template.*`, `pq-vault-v4-mmr-multisig.template.*`).
- Archived `rev3.0`'s `317B` inline wrapper to [Appendix C](#appendix-c--legacy-inline-op_checksig-wrapper-rev30-317b) and referenced [PQVault](https://pqvault.cash) (`rev3.0` mainnet deployment with Lean 4, Z3 SMT, and BCHN C++20 verification).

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
