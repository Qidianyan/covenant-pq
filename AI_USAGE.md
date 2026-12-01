# AI Usage Disclosure (`AI_USAGE.md`)

> **Project**: CovenantPQ — Post-Quantum AI Agent Covenants & ML-KEM-1024 Flight-Recorder  
> **Event**: Build Before Q-Day: QoreChain Developer Fest (`Post-Quantum AI Agents` + `Best AI-Native Build`)  
> **Repository License**: Apache-2.0

CovenantPQ is built as an **AI-native engineering project** where AI coding agents accelerated protocol analysis, contract implementation, test-vector synthesis, and visual verification, while **every cryptographic invariant, Solidity byte layout, live testnet probe, and browser rendering check was verified deterministically by real compilers, real NIST PQC libraries, real EVM bytecode execution, and live QoreChain Diana RPC calls**.

---

## 1. AI Tools & Models Used

| Stage | AI Tool / Agent | Role & Scope | Deterministic Verification Gate |
| :--- | :--- | :--- | :--- |
| **Protocol Gap Discovery & Architecture** | Antigravity CLI (Gemini 4 Neon) | Audited QoreChain's official `@qorechain/sdk`, `authenticators.md`, `evm-differences.md`, and live Diana REST/EVM parameters; surfaced the 3 protocol blind spots (ERC-20 `msg.Value == 0`, `enabled: false` silent bypass, inactive `0x0B01/0x0B02` precompiles). | Verified every endpoint and precompile list directly against live `https://api-testnet.qore.host` & `https://evm-testnet.qore.host` (`npm run probe:diana` -> `docs/DIANA_LIVE_PROBE.json`). |
| **Smart Contract Engineering** | Antigravity CLI (Gemini 4 Neon) | Drafted and refined `contracts/AgentCovenantVault.sol` (562 LOC), `contracts/IQorePrecompiles.sol`, and `contracts/CovenantTestToken.sol`. | Compiled with real `solc@0.8.28` (`evmVersion: "paris"`) and executed all 6 adversarial vectors in `@ethereumjs/vm` wired to real `@qorechain/pqc` FIPS-204 ML-DSA-87 precompile handlers (`npm test`). |
| **TypeScript Core & 6-Tool MCP Server** | Antigravity CLI (Gemini 4 Neon) | Built `@covenant-pq/core` (compiler, QoreSign `v2` anti-downgrade auth, QoreSeal ML-KEM-1024 flight-recorder, 5-stage agent brain, Diana client) and `@covenant-pq/mcp` (`assertNoSecretInputs` boundary + 6 MCP tools). | Verified with `tsc --noEmit` across all workspaces, Vitest `12/12` passing suites (including `InMemoryTransport` MCP round-trips and live `0x0a01` Diana `eth_call`), and static code-hygiene scanning (`0` stubs/mocks/secrets). |
| **Workbench UI & Accessibility QA** | Antigravity CLI (Gemini 4 Neon) | Designed and built `@covenant-pq/web` (Matte Obsidian Swiss-grid UI, native `<dialog>` decapsulation inspector, `:user-invalid` accessible forms, live Diana telemetry). | Audited in headless Chromium across 5 desktop/mobile viewports with `sloplint --render` (`0 FAIL, 0 REFLEX, 0 WARN`) and interactive Playwright E2E checks (`0` console errors, `0` page errors, `0` horizontal/table overflow). |
| **Documentation, Cover & Demo Pipeline** | Antigravity CLI (Gemini 4 Neon) | Authored `README.md`, `AI_USAGE.md`, Swiss-grid 16:9 cover artwork, and automated Playwright + FFmpeg 1080p interactive demo video production. | Verified video resolution (`1920x1080`), duration (`<= 3 min`), and non-silent audio track via `ffprobe`/`ffmpeg` (`zd gate --media`), plus visual frame inspection. |

---

## 2. Human Oversight & Security Boundaries

1. **Zero Secret Access for AI / MCP Agents**: Real testnet wallet mnemonics (`secrets/qorechain_testnet_wallet.json`, `chmod 600`) were kept completely outside the repository and excluded via `.gitignore`. All unit tests and MCP simulation defaults use publicly documented standard BIP-39 test vectors or freshly generated ephemeral keys, and the MCP server enforces `assertNoSecretInputs()` to reject any private key, PEM block, or 12/24-word mnemonic passed by an LLM client.
2. **Honest Live-Chain Evidence (No Hallucinated TX Hashes)**: When `dashboard.qorechain.io/faucet` returned HTTP `403` from the build environment, we explicitly refused to fabricate mock transaction hashes or fake precompile responses. Instead, we proved live `0x0a01` (`pqcVerify`) execution on `qorechain-diana` via read-only `eth_call` and shipped the idempotent `npm run deploy:diana` deployer ready for funded broadcast.
3. **Human Final Review & Submission Control**: All external actions (GitHub remote push, faucet claim, and Build Before Q-Day portal submission) remain strictly human-triggered after inspecting the local repository, demo video, and verification receipts.

---

## 3. Why CovenantPQ Is Authentically AI-Native

CovenantPQ does not merely *use* AI to write code—it solves the **cryptographic safety primitive that autonomous AI agents actually need on-chain**:
- Treats the LLM / agent layer as **untrusted by default** (prompt-injection sentinel + strict schema synthesis + zero-secret MCP boundary).
- Enforces **deterministic, post-quantum fail-closed bounds** both before signing (`auditCovenantSpec`) and inside EVM execution (`AgentCovenantVault.sol` + `0x0a01`/`0x0a02`).
- Protects **agent reasoning privacy** against Harvest-Now-Decrypt-Later adversaries using hybrid **ML-KEM-1024 + X25519** (`@qorechain/qoreseal`) sealed flight records anchored with **SHAKE-256**.
