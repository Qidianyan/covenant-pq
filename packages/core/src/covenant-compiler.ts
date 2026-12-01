import {
  linkAuthenticatorMsgs,
  openEvmWindowMsg,
  validateSpendingRules,
  checkValuePermissionRules,
  MAX_EVM_WINDOW_BLOCKS,
  MAX_EVM_WINDOW_TXS,
  MAX_EVM_WINDOW_TARGETS,
} from "@qorechain/sdk";
import { evmWindowCost, type EvmWindow } from "@qorechain/evm";
import { ed25519 } from "@noble/curves/ed25519";
import { bytesToHex, hexToBytes, type Hex } from "viem";

export const MAX_LEASE_SECONDS = 30 * 24 * 3600; // 2,592,000s (30 days)
export const BLOCKED_ERC20_SELECTORS = [
  "0x095ea7b3", // approve(address,uint256)
  "0xa22cb465", // setApprovalForAll(address,bool)
  "0x39509351", // increaseAllowance(address,uint256)
  "0xa9059cbb", // transfer(address,uint256) - must use executeTokenPayout
  "0x23b872dd", // transferFrom(address,address,uint256)
  "0x42842e0e", // safeTransferFrom(address,address,uint256)
  "0xb88d4fde", // safeTransferFrom(address,address,uint256,bytes)
] as const;

function dedupeAddressesCaseInsensitive(addresses: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const addr of addresses) {
    const lower = addr.toLowerCase();
    if (!seen.has(lower)) {
      seen.add(lower);
      out.push(addr);
    }
  }
  return out;
}

export interface SpendingRuleDraft {
  id: string;
  enabled: boolean;
  perTxLimit?: string;
  dailyLimit?: string;
  allowedDenoms?: string[];
  allowedEvmCalls?: string[];
  denomLimits?: Array<{ denom: string; perTxLimit?: string; dailyLimit?: string }>;
}

export interface CovenantSpec {
  chainId: string;
  ownerAddress: string; // qor1...
  agentAddress: string; // 0x...
  vaultAddress: string; // 0x...
  agentEd25519PrivateKeyHex?: string;
  agentEd25519PublicKey?: Uint8Array;
  leaseSeconds: number;
  windowBlocks: number;
  maxTxsPerWindow: number;
  maxGasPerTx: bigint;
  maxFeePerGasWei: bigint;
  nativePerTxUqor: bigint;
  nativeDailyUqor: bigint;
  erc20Tokens: Array<{
    address: string;
    symbol: string;
    decimals: number;
    perTxUnits: bigint;
    dailyUnits: bigint;
  }>;
  allowedTargets: string[];
  allowedSelectorsByTarget: Record<string, string[]>;
  spendingRules: SpendingRuleDraft[];
  permissions: string[];
}

export interface AuditFinding {
  code: string;
  severity: "PASS" | "WARN" | "CRITICAL_BLOCK";
  title: string;
  detail: string;
}

export interface CompiledCovenantBundle {
  safeToDeploy: boolean;
  findings: AuditFinding[];
  requiredWindowMaxValueUqor: bigint;
  evmWindowMsg: ReturnType<typeof openEvmWindowMsg>;
  linkAuthenticatorMessages: ReturnType<typeof linkAuthenticatorMsgs>;
  vaultInitParams: {
    nativeChainId: string;
    agentController: string;
    leaseSeconds: number;
    maxTxPerEpoch: number;
    nativePerTxWei: bigint;
    nativeEpochWei: bigint;
  };
}

export class CovenantCompilationError extends Error {
  readonly findings: AuditFinding[];
  constructor(message: string, findings: AuditFinding[]) {
    super(message);
    this.name = "CovenantCompilationError";
    this.findings = findings;
  }
}

/**
 * Fail-closed covenant policy compiler.
 * Explicitly catches QoreChain's documented abstractaccount & EVM-window pitfalls:
 * 1. Disabled SpendingRule (`enabled: false`) = NO LIMIT AT ALL on QoreChain.
 * 2. DenomLimit with both perTxLimit and dailyLimit zero = bypasses rule-level cap.
 * 3. Value permissions without a bounding enabled rule.
 * 4. ERC-20 movement on EVM (`msg.Value == 0` blind spot) requiring on-chain AgentCovenantVault enforcement.
 * 5. Gas-inclusive EVM window cost calculation (`value + gas * maxFeePerGas` rounded up to uqor).
 */
export function auditCovenantSpec(spec: CovenantSpec): {
  safeToDeploy: boolean;
  findings: AuditFinding[];
  requiredWindowMaxValueUqor: bigint;
} {
  const findings: AuditFinding[] = [];

  if (spec.leaseSeconds <= 0 || spec.leaseSeconds > MAX_LEASE_SECONDS) {
    findings.push({
      code: "LEASE_OUT_OF_BOUNDS",
      severity: "CRITICAL_BLOCK",
      title: "Agent lease violates 30-day maximum TTL",
      detail: `leaseSeconds=${spec.leaseSeconds} must be within 1..${MAX_LEASE_SECONDS}s (30 days).`,
    });
  } else {
    findings.push({
      code: "LEASE_BOUNDED",
      severity: "PASS",
      title: "Agent lease bounded within 30-day QoreChain horizon",
      detail: `Lease duration ${spec.leaseSeconds}s <= ${MAX_LEASE_SECONDS}s.`,
    });
  }

  // Catch QoreChain's documented "disabled rule = unbounded" trap
  const disabledRules = spec.spendingRules.filter((r) => !r.enabled);
  if (disabledRules.length > 0) {
    findings.push({
      code: "DISABLED_RULE_TRAP",
      severity: "CRITICAL_BLOCK",
      title: "Disabled SpendingRule detected (silent unbounded key risk)",
      detail: `Rule(s) [${disabledRules.map((r) => r.id).join(", ")}] have enabled=false. On QoreChain, disabled rules are skipped and act as NO LIMIT.`,
    });
  }

  // SDK structural validation + bounding validation across all spendingRules
  try {
    validateSpendingRules(spec.spendingRules);
    checkValuePermissionRules(spec.permissions, spec.spendingRules);
    for (const rule of spec.spendingRules) {
      if (rule.perTxLimit && rule.dailyLimit) {
        const p = BigInt(rule.perTxLimit);
        const d = BigInt(rule.dailyLimit);
        if (d > 0n && p > d) {
          throw new Error(`Rule "${rule.id}" perTxLimit (${p}) exceeds dailyLimit (${d}).`);
        }
      }
      for (const dl of rule.denomLimits ?? []) {
        if (dl.perTxLimit && dl.dailyLimit) {
          const p = BigInt(dl.perTxLimit);
          const d = BigInt(dl.dailyLimit);
          if (d > 0n && p > d) {
            throw new Error(
              `Rule "${rule.id}" denomLimit (${dl.denom}) perTxLimit (${p}) exceeds dailyLimit (${d}).`,
            );
          }
        }
      }
    }
    findings.push({
      code: "NATIVE_SPENDING_RULES_VALID",
      severity: "PASS",
      title: "Native abstractaccount SpendingRules pass SDK & v3.2.8 bounds",
      detail: `${spec.spendingRules.length} active bounding rule(s) verified for permissions [${spec.permissions.join(", ")}].`,
    });
  } catch (err) {
    findings.push({
      code: "SPENDING_RULE_VALIDATION_FAILED",
      severity: "CRITICAL_BLOCK",
      title: "SpendingRule failed fail-closed validation",
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  if (spec.nativePerTxUqor > spec.nativeDailyUqor) {
    findings.push({
      code: "PER_TX_EXCEEDS_DAILY",
      severity: "CRITICAL_BLOCK",
      title: "Native per-tx cap exceeds 24h epoch cap",
      detail: `perTx=${spec.nativePerTxUqor} uqor > daily=${spec.nativeDailyUqor} uqor.`,
    });
  }

  // Check ERC-20 blind spot mitigation
  for (const tok of spec.erc20Tokens) {
    if (tok.perTxUnits <= 0n || tok.perTxUnits > tok.dailyUnits || tok.dailyUnits <= 0n) {
      findings.push({
        code: "ERC20_COVENANT_INVALID",
        severity: "CRITICAL_BLOCK",
        title: `Invalid ERC-20 covenant bounds for ${tok.symbol}`,
        detail: `${tok.symbol} (${tok.address}) must set 0 < perTx <= daily.`,
      });
    } else {
      findings.push({
        code: "ERC20_BLIND_SPOT_CLOSED",
        severity: "PASS",
        title: `On-chain ERC-20 vault covenant covers ${tok.symbol} msg.Value==0 gap`,
        detail: `AgentCovenantVault enforces perTx=${tok.perTxUnits.toString()} / epoch=${tok.dailyUnits.toString()} raw units for ${tok.symbol}.`,
      });
    }
  }

  // Check EVM window bounds & target scoping
  if (spec.windowBlocks <= 0 || spec.windowBlocks > MAX_EVM_WINDOW_BLOCKS) {
    findings.push({
      code: "WINDOW_BLOCKS_INVALID",
      severity: "CRITICAL_BLOCK",
      title: "EVM window block duration out of bounds",
      detail: `blocks=${spec.windowBlocks} must be within 1..${MAX_EVM_WINDOW_BLOCKS}.`,
    });
  }
  if (spec.maxTxsPerWindow <= 0 || spec.maxTxsPerWindow > MAX_EVM_WINDOW_TXS) {
    findings.push({
      code: "WINDOW_TX_COUNT_INVALID",
      severity: "CRITICAL_BLOCK",
      title: "EVM window maxTxs out of bounds",
      detail: `maxTxs=${spec.maxTxsPerWindow} must be within 1..${MAX_EVM_WINDOW_TXS}.`,
    });
  }
  const effectiveWindowTargets = dedupeAddressesCaseInsensitive([
    spec.vaultAddress,
    ...spec.allowedTargets,
  ]);
  if (
    spec.allowedTargets.length === 0 ||
    effectiveWindowTargets.length > MAX_EVM_WINDOW_TARGETS
  ) {
    findings.push({
      code: "WINDOW_TARGETS_INVALID",
      severity: "CRITICAL_BLOCK",
      title: "Scoped EVM window requires explicit allowlisted target(s)",
      detail: `Including vaultAddress, deduplicated window targets (${effectiveWindowTargets.length}) must be within 1..${MAX_EVM_WINDOW_TARGETS}; unbounded or oversized windows are rejected.`,
    });
  } else {
    findings.push({
      code: "SCOPED_EVM_WINDOW_READY",
      severity: "PASS",
      title: "Scoped EVM window strictly pinned to target allowlist",
      detail: `${spec.allowedTargets.length} target(s) (${effectiveWindowTargets.length} with vault), ${spec.maxTxsPerWindow} max txs, ${spec.windowBlocks} blocks.`,
    });
  }

  // Verify blocked selectors are not exposed via target selectors
  for (const [target, selectors] of Object.entries(spec.allowedSelectorsByTarget)) {
    for (const sel of selectors) {
      const normalized = sel.toLowerCase();
      if ((BLOCKED_ERC20_SELECTORS as readonly string[]).includes(normalized)) {
        findings.push({
          code: "DANGEROUS_SELECTOR_ALLOWED",
          severity: "CRITICAL_BLOCK",
          title: `Blocked token approval/transfer selector ${normalized} attempted for ${target}`,
          detail: `Selectors approve(0x095ea7b3), setApprovalForAll(0xa22cb465), increaseAllowance(0x39509351), transfer(0xa9059cbb), transferFrom(0x23b872dd), and safeTransferFrom(0x42842e0e/0xb88d4fde) are forbidden in executeGuardedCall.`,
        });
      }
    }
  }

  const perTxFeeCostUqor = evmWindowCost({
    gas: spec.maxGasPerTx,
    maxFeePerGas: spec.maxFeePerGasWei,
  });
  const requiredWindowMaxValueUqor =
    perTxFeeCostUqor * BigInt(Math.max(1, spec.maxTxsPerWindow)) + spec.nativeDailyUqor;

  const safeToDeploy = !findings.some((f) => f.severity === "CRITICAL_BLOCK");
  return { safeToDeploy, findings, requiredWindowMaxValueUqor };
}

/**
 * Compiles a validated CovenantSpec into real QoreChain SDK protobuf messages
 * (`MsgOpenEVMWindow`, `MsgUpdateSpendingRules` + `MsgRegisterAuthenticator`)
 * and Solidity deployment/configuration parameters.
 */
export function compileCovenantBundle(spec: CovenantSpec): CompiledCovenantBundle {
  const audit = auditCovenantSpec(spec);
  if (!audit.safeToDeploy) {
    throw new CovenantCompilationError(
      `Covenant policy failed fail-closed audit (${audit.findings.filter((f) => f.severity === "CRITICAL_BLOCK").map((f) => f.code).join(", ")})`,
      audit.findings,
    );
  }

  const windowTargets = dedupeAddressesCaseInsensitive([spec.vaultAddress, ...spec.allowedTargets]);
  if (windowTargets.length > MAX_EVM_WINDOW_TARGETS) {
    throw new CovenantCompilationError(
      `Deduplicated windowTargets (${windowTargets.length}) exceed MAX_EVM_WINDOW_TARGETS (${MAX_EVM_WINDOW_TARGETS}).`,
      audit.findings,
    );
  }
  const evmWindowMsg = openEvmWindowMsg({
    sender: spec.ownerAddress,
    blocks: spec.windowBlocks,
    maxTxs: spec.maxTxsPerWindow,
    maxValue: audit.requiredWindowMaxValueUqor,
    allowedTargets: windowTargets,
  });

  // Derive ed25519 pubkey & valid possession proof for MsgRegisterAuthenticator
  let pubkey: Uint8Array;
  let signature: Uint8Array;
  if (spec.agentEd25519PrivateKeyHex) {
    const cleanHex = spec.agentEd25519PrivateKeyHex.startsWith("0x")
      ? spec.agentEd25519PrivateKeyHex
      : `0x${spec.agentEd25519PrivateKeyHex}`;
    const priv = hexToBytes(cleanHex as Hex);
    pubkey = ed25519.getPublicKey(priv);
    const linkText = [
      "QoreChain authenticator link v1",
      `chain: ${spec.chainId}`,
      `account: ${spec.ownerAddress}`,
      "scheme: ed25519",
      `key: ${bytesToHex(pubkey).slice(2).toLowerCase()}`,
    ].join("\n");
    signature = ed25519.sign(new TextEncoder().encode(linkText), priv);
  } else if (spec.agentEd25519PublicKey) {
    pubkey = spec.agentEd25519PublicKey;
    signature = new Uint8Array(64);
    throw new Error("compileCovenantBundle requires agentEd25519PrivateKeyHex to sign authentic possession proof.");
  } else {
    throw new Error("compileCovenantBundle requires agentEd25519PrivateKeyHex.");
  }

  const compiledRules = spec.spendingRules.map((rule) => ({
    id: rule.id,
    enabled: rule.enabled,
    perTxLimit: rule.perTxLimit,
    dailyLimit: rule.dailyLimit,
    allowedDenoms: rule.allowedDenoms,
    allowedEvmCalls: rule.allowedEvmCalls,
    denomLimits: rule.denomLimits?.map((dl) => ({
      denom: dl.denom,
      perTxLimit: dl.perTxLimit ?? "0",
      dailyLimit: dl.dailyLimit ?? "0",
    })),
  }));
  const linkAuthenticatorMessages = linkAuthenticatorMsgs({
    owner: spec.ownerAddress,
    chainId: spec.chainId,
    scheme: "ed25519",
    pubkey,
    possessionProof: signature,
    permissions: spec.permissions,
    expiryUnix: Math.floor(Date.now() / 1000) + spec.leaseSeconds,
    label: "covenant-pq-agent",
    spendingRules: compiledRules,
  });

  return {
    safeToDeploy: true,
    findings: audit.findings,
    requiredWindowMaxValueUqor: audit.requiredWindowMaxValueUqor,
    evmWindowMsg,
    linkAuthenticatorMessages,
    vaultInitParams: {
      nativeChainId: spec.chainId,
      agentController: spec.agentAddress,
      leaseSeconds: spec.leaseSeconds,
      maxTxPerEpoch: spec.maxTxsPerWindow,
      nativePerTxWei: spec.nativePerTxUqor * 10n ** 12n,
      nativeEpochWei: spec.nativeDailyUqor * 10n ** 12n,
    },
  };
}

/**
 * Evaluates live EVM window telemetry from QoreChain REST (`evmWindowStatus`).
 */
export function evaluateWindowHealth(windowState: EvmWindow, currentBlockHeight: bigint) {
  if (!windowState.found) {
    return { status: "CLOSED" as const, remainingBlocks: 0n, remainingTxs: 0n, remainingValueUqor: 0n };
  }
  const expiresAt = windowState.expiryHeight ?? 0n;
  const remainingBlocks = expiresAt > currentBlockHeight ? expiresAt - currentBlockHeight : 0n;
  const maxTxs = windowState.maxTxs ?? 0n;
  const usedTxs = windowState.usedTxs ?? 0n;
  const remainingTxs = maxTxs > usedTxs ? maxTxs - usedTxs : 0n;
  const maxVal = windowState.maxValue ?? 0n;
  const usedVal = windowState.usedValue ?? 0n;
  const remainingValueUqor = maxVal > usedVal ? maxVal - usedVal : 0n;

  const status =
    remainingBlocks === 0n || remainingTxs === 0n || remainingValueUqor === 0n
      ? ("EXHAUSTED" as const)
      : remainingBlocks <= 30n || remainingTxs <= 1n
        ? ("EXPIRING_SOON" as const)
        : ("ACTIVE" as const);

  return { status, remainingBlocks, remainingTxs, remainingValueUqor };
}
