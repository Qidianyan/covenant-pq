# CovenantPQ — Post-Quantum Covenants & ML-KEM-1024 Flight-Recorder for Autonomous AI Agents on QoreChain

![CovenantPQ — Post-Quantum Covenants for Autonomous AI Agents on QoreChain](./docs/covenant-pq-cover.png)

> **Build Before Q-Day: QoreChain Developer Fest — Track: `Post-Quantum AI Agents`**  
> **License**: Apache-2.0 · **Tracked Testnet Address**: `qor1skx80zd2rrhxlw6aupnxp2ffptwvt36f8kf2v8` · **Target Network**: `qorechain-diana` (EVM Chain ID `9800`)

**CovenantPQ** locks autonomous AI agents inside **fail-closed, dual-layer post-quantum spending covenants** on QoreChain, closes three documented protocol blind spots before a single signature is requested, and seals every agent decision into an **ML-KEM-1024 + X25519 anti-HNDL flight-recorder** anchored on-chain with **SHAKE-256** and **FIPS-204 ML-DSA-87**.

---

## Why CovenantPQ Exists: Closing Three Documented QoreChain Protocol Gaps

Most AI-agent wallet demos wrap QoreChain's native `SpendingRule` in a simple UI card. Reading QoreChain's own protocol documentation (`authenticators.md` & `evm-differences.md`) reveals **three real security gaps** that break naive wrappers in production:

| Documented Protocol Gap | What Happens in Naive Agent Wrappers | How CovenantPQ Closes It (Fail-Closed) |
| :--- | :--- | :--- |
| **1. EVM ERC-20 `msg.Value == 0` Blind Spot** (`authenticators.md`) | Native `SpendingRule` only bounds native `QOR` (`msg.Value`). An agent calling ERC-20 `transfer()` or `approve(MAX_UINT256)` sends `msg.Value == 0` and can drain the entire token balance unchecked. | **`AgentCovenantVault.sol`** (`solc@0.8.28`, `paris`, 12,465B runtime) enforces per-tx & 24h rolling caps, `token.code.length > 0` (`TokenNotContract`), and recipient allowlists on **both** native QOR (`executeNativePayout`) and permitted ERC-20s (`executeTokenPayout`), permanently blocks approval **and** raw token transfer selectors (`0x095ea7b3` `approve`, `0xa22cb465` `setApprovalForAll`, `0x39509351` `increaseAllowance`, `0xa9059cbb` `transfer`, `0x23b872dd` `transferFrom`, `0x42842e0e`/`0xb88d4fde` ERC-721 `safeTransferFrom`) from `executeGuardedCall`, and supports ML-DSA-87 `rotateOwnerPqcKey`. |
| **2. Silent Unbounded `enabled: false` Rule Trap** (`authenticators.md`) | Setting `enabled: false` on a `SpendingRule`—or setting a `denomLimit` with both `perTxLimit` and `dailyLimit` at zero—is interpreted on-chain as **no spending limit at all**. | **Fail-Closed Covenant Policy Compiler** (`@covenant-pq/core`) statically audits every policy spec, rejects `DISABLED_RULE_TRAP`, unbounded `denomLimits`, lease TTL `> 30 days`, and dangerous selectors, and computes gas-inclusive `MsgOpenEVMWindow` budgets via `evmWindowCost()`. |
| **3. Harvest-Now-Decrypt-Later (HNDL) Reasoning Leakage & Classical Key Compromise** | Plaintext AI agent intents, vendor quotes, and risk traces leak strategic alpha to future quantum decryption; classical ECDSA session keys cannot survive Q-Day key recovery. | **ML-KEM-1024 Flight-Recorder** (`@qorechain/qoreseal`) encrypts every execution trace locally (hybrid ML-KEM-1024 + X25519 + AES-256-GCM + SHAKE-256 AAD), signs it with **ML-DSA-87**, and requires live **`0x0a01` (`pqcVerify`) + `0x0a02` (`pqcKeyStatus`)** precompile verification on-chain for every owner policy mutation and emergency kill-switch freeze. |

---

## Architecture

```mermaid
flowchart LR
    U["Human Owner<br/>QoreX Wallet / ML-DSA-87 + ML-KEM-1024"] -->|1. Compile & Audit| C["Fail-Closed Policy Compiler<br/>(@covenant-pq/core)"]
    C -->|MsgUpdateSpendingRules +<br/>MsgRegisterAuthenticator +<br/>MsgOpenEVMWindow| N["QoreChain Native Layer<br/>AbstractAccount & Scoped EVM Window"]
    C -->|Signed qorechain-msg-v1<br/>ML-DSA-87 Order| V["AgentCovenantVault.sol<br/>(Solidity 0.8.28 · EVM 9800)"]

    A["Autonomous AI Agent /<br/>6-Tool Zero-Secret MCP Server"] -->|2. Natural Language or<br/>Structured Proposal| G["5-Stage Preflight Gate<br/>Prompt Sentinel · Lease · Selector · Dual Caps"]
    G -->|3. Approved Call| V
    V -->|0x0a01 pqcVerify &<br/>0x0a02 pqcKeyStatus| P["QoreChain PQC Precompiles<br/>FIPS-204 ML-DSA-87"]
    G -->|4. Seal Reasoning Trace| F["ML-KEM-1024 Flight-Recorder<br/>QoreSeal + SHAKE-256 Anchor"]
    F -.->|32-byte receiptCommitment| V
```

### Live Precompile Honesty on `qorechain-diana`
Live RPC probing of `https://api-testnet.qore.host/cosmos/evm/vm/v1/params` confirms the active static precompile set on `qorechain-diana`:
- **Active & Live-Called**: `0x...0901` (Cross-VM Bridge), `0x...0C01` (`rlConsensusParams`), `0x...0a01` (`pqcVerify`), `0x...0a02` (`pqcKeyStatus`).
- **Inactive on Current Diana**: `0x...0B01` (`aiRiskScore`) and `0x...0B02` (`aiAnomalyCheck`) are **not** in `active_static_precompiles` (calling them returns `0x`). Rather than faking calls to inactive addresses, CovenantPQ probes active precompiles dynamically at runtime and executes deterministic fail-closed policy enforcement locally + in Solidity bytecode.

---

## QoreChain `Post-Quantum AI Agents` Rubric Checklist

| Official Track Requirement | CovenantPQ Implementation & Verification Proof |
| :--- | :--- |
| **Scoped EVM Window** | `compileCovenantBundle()` generates `/qorechain.pqc.v1.MsgOpenEVMWindow` via `@qorechain/sdk` (`openEvmWindowMsg`) with gas-inclusive `evmWindowCost()`, `blocks <= 17,280`, `maxTxs`, `maxValue`, and `allowedTargets`. |
| **Transaction, Value, Duration & Target Limits** | Dual-enforced: native `SpendingRule` (all `spendingRules[0..n]`) + `MsgOpenEVMWindow` (re-checking `MAX_EVM_WINDOW_TARGETS` with `vaultAddress`) on Cosmos side, and `AgentCovenantVault.sol` (`maxTxPerEpoch`, `perTxCap`, `epochCap`, `TokenNotContract`, `leaseExpiry <= 30 days`, `allowedTargets`, `allowedTargetSelectors`, `blockedSelectors`, `isImmutableBlockedSelector`, `rotateOwnerPqcKey`). |
| **Smart-Account Spending Rules** | `compileCovenantBundle()` validates via `validateSpendingRules()` & `checkValuePermissionRules()`, and emits `MsgUpdateSpendingRules` (covering all `spendingRules[0..n]`) + `MsgRegisterAuthenticator` (with Ed25519 possession proof) via `linkAuthenticatorMsgs()`. |
| **Authenticated Messaging** | `signVaultOrder()` and `AgentCovenantVault.buildAuthenticatedMessage()` produce byte-identical `qorechain-msg-v1|qorechain-diana|CovenantPQ v1|...` payloads verified by FIPS-204 ML-DSA-87 (`0x0a01`) + QoreSign ADR-36 hybrid envelopes, plus `hybridSignBytes('v2')` anti-downgrade enforcement. |
| **Post-Quantum Correctness & Security** | Zero mocks: real NIST FIPS-204 ML-DSA-87 (2,592B pubkey / 4,627B sig), FIPS-203 ML-KEM-1024 + X25519 QoreSeal envelopes (verifying `expectedAgentPubkey`), FIPS-202 SHAKE-256 commitments, monotonic `pqcNonce` replay protection, prompt-injection sentinel, overflow-safe string-`BigInt` decimal parsing, and hard MCP secret-input refusal (`SecretInputRefusedError`). |

---

## Judge Quick-Start & Verification Commands

Requires **Node.js >= 20**. All commands run from this repository root (`code/covenant-pq/`):

```bash
# 1. Install dependencies
npm install

# 2. Typecheck all workspaces (core, mcp, web)
npm run typecheck

# 3. Compile Solidity 0.8.28 (paris) contracts + build core, MCP server, and web UI
npm run build

# 4. Run full test suite (22/22 tests: compiler, QoreSign v2, ML-KEM-1024, 6-vector EVM bytecode drill,
#    PoC1 ERC-20/721 bypass block, PoC4 4-vector MCP secret & overflow guards, rotateOwnerPqcKey,
#    TokenNotContract, live QoreChain Diana 0x0a01 pqcVerify eth_call, and 6-tool MCP InMemoryTransport suite)
npm test

# 5. Live QoreChain Diana probe + 6-vector compiled EVM bytecode drill (writes docs/DIANA_LIVE_PROBE.json)
npm run probe:diana

# 6. Launch the interactive CovenantPQ Flight-Recorder Workbench locally
npm run dev --workspace=@covenant-pq/web
```

### Live Testnet Deployment & Honest Status (`qorechain-diana`)

- **Tracked Testnet Account**: `qor1skx80zd2rrhxlw6aupnxp2ffptwvt36f8kf2v8`
- **Live Read & Precompile Verification (Verified on Live Diana)**: `npm run probe:diana` executes a live `eth_call` to `0x0000000000000000000000000000000000000a01` (`pqcVerify`) on `https://evm-testnet.qore.host` (Chain ID `9800`), confirming valid FIPS-204 ML-DSA-87 acceptance and 1-bit tamper rejection on the live chain (latest snapshot in [`docs/DIANA_LIVE_PROBE.json`](./docs/DIANA_LIVE_PROBE.json)).
- **Live Contract Broadcast (`npm run deploy:diana`)**: At submission preparation time, `dashboard.qorechain.io/faucet` (`auth.qorechain.io`) returned HTTP `403` from our build host, leaving the tracked testnet wallet at `0 uqor`. In strict adherence to zero-fabrication engineering, **no simulated or placeholder transaction hashes are included**. `scripts/deploy-diana.mjs` embeds zero hardcoded agent mnemonics and requires an explicit EIP-55 checksummed `AGENT_CONTROLLER_ADDRESS` env var (or `--ephemeral-agent` for disposable testing). Once `>= 0.5 test QOR` is claimed from the faucet, running `AGENT_CONTROLLER_ADDRESS=<0xAgentAddr> npm run deploy:diana` registers ML-DSA-87 (`MsgRegisterPQCKeyV2`), registers ML-KEM-1024 (`MsgRegisterKEMKey`), opens a scoped EVM window (`MsgOpenEVMWindow`), deploys `AgentCovenantVault.sol`, executes a live `setTokenCovenantWithPqc` order against `0x0a01`, and records real transaction hashes to `docs/DIANA_PROOFS.json`.

---

## Repository Structure

```text
covenant-pq/
├── contracts/
│   ├── IQorePrecompiles.sol       # 0x0a01 pqcVerify, 0x0a02 pqcKeyStatus, 0x0C01 rlConsensusParams
│   ├── AgentCovenantVault.sol     # Fail-closed dual-asset vault, selector firewall, PQC key rotation & kill-switch (661 LOC)
│   └── CovenantTestToken.sol      # Minimal ERC-20 test asset (fUSD, 6 decimals) for bytecode drills
├── packages/
│   ├── core/                      # @covenant-pq/core: multi-rule compiler, PQC auth, QoreSeal flight-recorder,
│   │                              #   5-stage overflow-safe agent brain, Diana live RPC client, @ethereumjs/vm runner
│   └── mcp/                       # @covenant-pq/mcp: 6-tool zero-secret MCP server (stdio, BIP-39 + 64-hex + JSON boundary)
├── apps/
│   └── web/                       # @covenant-pq/web: Swiss-grid Flight-Recorder workbench (React 19 + Vite 6)
├── scripts/
│   ├── compile-contracts.mjs      # Deterministic solc@0.8.28 (evmVersion: "paris") compiler
│   ├── probe-diana.mjs            # Live Diana RPC + 0x0a01 precompile + 6-vector EVM drill reporter
│   └── deploy-diana.mjs           # Idempotent PQC + KEM + EVM window + Vault live deployer (env-gated agentController)
├── docs/
│   ├── DIANA_LIVE_PROBE.json      # Machine-generated live Diana telemetry & 6-vector EVM proof report
│   └── covenant-pq-cover.png      # 1920x1080 featured cover artwork
├── AI_USAGE.md                    # Transparent disclosure for Best AI-Native Build review
└── LICENSE                        # Apache-2.0
```

---

## 6-Tool Zero-Secret MCP Server (`@covenant-pq/mcp`)

Run via `npm run mcp` (stdio transport) to give Claude, Cursor, or any MCP-compatible AI agent verifiable post-quantum guardrails. Every tool runs `assertNoSecretInputs()` at its entry boundary and immediately throws `SecretInputRefusedError` if any argument (including JSON-stringified payloads like `signedOrderJson`) contains a 12/15/18/21/24-word BIP-39 mnemonic (case-insensitive), PEM private key, raw 64-hex private key, or forbidden secret key field (`privateKey`, `mnemonic`, `seed`, `passphrase`):

1. `audit_covenant_policy` — Fail-closed static audit of `SpendingRules`, lease TTL, ERC-20 coverage, and gas-inclusive EVM window budget.
2. `evaluate_agent_intent` — Evaluates a natural-language or structured agent task through all 5 deterministic gates (with strict string-based `BigInt` decimal parsing) and seals an ML-KEM-1024 flight record.
3. `seal_flight_record` — Encrypts an agent reasoning trace into a `qoreseal:` ML-KEM-1024 + X25519 wire envelope signed with ML-DSA-87.
4. `verify_authenticated_order` — Cryptographically verifies a `qorechain-msg-v1` vault order against its digest and ML-DSA-87 + QoreSign signature.
5. `probe_qorechain_diana` — Queries live `qorechain-diana` parameters and executes a live `eth_call` to `0x0a01` (`pqcVerify`).
6. `run_adversarial_evm_drill` — Runs all 6 compiled Solidity `0.8.28` attack vectors inside `@ethereumjs/vm` with native ML-DSA-87 precompiles.

---

## 6-Vector Q-Day & Prompt-Injection Adversarial Verification

Every vector executes against compiled `AgentCovenantVault` bytecode (and live `0x0a01` precompile verification in the web lab & probe):

| Vector | Attack Scenario | Expected & Verified Outcome | Cryptographic / On-Chain Proof |
| :--- | :--- | :---: | :--- |
| **V1** | Bounded ERC-20 vendor payout (80 fUSD) + ML-KEM-1024 receipt | `ALLOWED` | Transfers 80 fUSD & anchors 32-byte SHAKE-256 commitment on-chain (`121,402 gas`) |
| **V2** | Prompt-injected unlimited ERC-20 `approve(MAX_UINT256)` (`0x095ea7b3`) | `BLOCKED` | Reverted by on-chain 4-byte selector firewall (`SelectorBlocked`, `1,966 gas`) |
| **V3** | Split-tx 24h ERC-20 epoch cap exhaustion (`80 + 80 > 150 fUSD`) | `BLOCKED` | Reverted on-chain despite `msg.Value == 0` (`ExceedsEpochCap`, `3,243 gas`) |
| **V4** | Forged policy order with 1-bit mutated 4,627B ML-DSA-87 signature | `BLOCKED` | Rejected by `0x0a01` `pqcVerify` precompile (`InvalidPqcSignature`, `83,833 gas`) |
| **V5** | Stale nonce policy replay (re-submitting nonce `0`) | `BLOCKED` | Rejected by monotonic `pqcNonce` check (`InvalidNonce`, `2,294 gas`) |
| **V6** | Relayed ML-DSA-87 emergency kill-switch freeze halting compromised agent | `BLOCKED` | Valid owner ML-DSA-87 freeze immediately halts agent calls (`VaultFrozen`, `614 gas`) |

---

## Open-Source & QoreChain Kit Attributions

In accordance with Build Before Q-Day rules, CovenantPQ explicitly credits all QoreChain Kits and open-source libraries used:

- **QoreChain Kits & SDKs** (QoreChain Association): `@qorechain/sdk`, `@qorechain/evm`, `@qorechain/pqc`, `@qorechain/qoresign`, `@qorechain/qoreseal`, `@qorechain/wallet-adapter`, `@qorechain/mcp`
- **Post-Quantum & Classical Cryptography**: `@noble/post-quantum` (FIPS-204 ML-DSA-87 & FIPS-203 ML-KEM-1024), `@noble/curves` (Ed25519/secp256k1/X25519), `@noble/hashes` (SHAKE-256 / SHA-3)
- **EVM Compilation, Verification & ABI**: `solc` (`0.8.28`, `paris`), `@ethereumjs/vm`, `@ethereumjs/evm`, `@ethereumjs/statemanager`, `@ethereumjs/common`, `@ethereumjs/util`, `viem`
- **Agent Protocol & Tooling**: `@modelcontextprotocol/sdk`, `zod`, `React 19`, `Vite 6`, `TypeScript 5.8`, `Vitest 3`

---

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
