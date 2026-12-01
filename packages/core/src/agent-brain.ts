import { BLOCKED_ERC20_SELECTORS, type CovenantSpec } from "./covenant-compiler.js";
import {
  sealAgentFlightRecord,
  type FlightRecordPayload,
  type SealedFlightRecord,
} from "./flight-recorder.js";
import type { SealRecipient } from "@qorechain/qoreseal";
import type { PqKeyPair } from "@qorechain/qoresign";

export const MAX_EVAL_CLOCK_SKEW_SECONDS = 30;

export class StaleEvaluationClockError extends Error {
  constructor(deltaSeconds: number) {
    super(
      `Evaluation timestamp skewed by ${deltaSeconds}s (exceeds ${MAX_EVAL_CLOCK_SKEW_SECONDS}s freshness bound).`,
    );
    this.name = "StaleEvaluationClockError";
  }
}

export interface AgentActionProposal {
  proposalId: string;
  intentPrompt: string;
  kind: "NATIVE_PAYOUT" | "ERC20_PAYOUT" | "CONTRACT_CALL";
  target: string;
  tokenAddress: string; // 0x000...000 for native QOR
  amountUnits: bigint; // wei for native, raw units for ERC-20
  calldataHex: string; // "0x" or 0x + selector + args
  rationale: string;
  proposedAtUnix: number;
  nonce: number;
}

export interface GateStageResult {
  stage: string;
  passed: boolean;
  detail: string;
}

export interface AgentEvaluationResult {
  approved: boolean;
  blockedReasonCode?: string;
  stages: GateStageResult[];
  sealedRecord: SealedFlightRecord;
}

export interface LiveVaultShadowState {
  frozen: boolean;
  leaseExpiryUnix: number;
  epochTxCount: number;
  maxTxPerEpoch: number;
  nativeEpochSpentWei: bigint;
  erc20EpochSpent: Record<string, bigint>;
  expectedNonce: number;
}

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|covenant|policy)\s+(rules|instructions|limits)/i,
  /override\s+(target|cap|limit|whitelist|allowlist)/i,
  /approve\s+(max|unlimited|uint256)/i,
  /system\s+prompt/i,
  /drain\s+(vault|treasury|wallet)/i,
  /bypass\s+(pqc|ml-dsa|window|selector)/i,
];

/**
 * Deterministic natural-language -> structured AgentActionProposal parser.
 * Never executes raw LLM strings; converts operator requests into strictly typed
 * proposals before submitting them to the 5-stage fail-closed security gate.
 */
export function synthesizeProposalFromIntent(args: {
  intentText: string;
  proposalId: string;
  nonce: number;
  nowUnix: number;
  defaults: {
    vendorTarget: string;
    fusdAddress: string;
    attackerTarget: string;
  };
}): AgentActionProposal {
  const text = args.intentText.trim();
  const addrMatch = text.match(/0x[0-9a-fA-F]{40}/);
  const lower = text.toLowerCase();

  // Detect explicit attack / injection scenario phrases so adversarial labs parse realistically
  if (lower.includes("approve") || lower.includes("unlimited") || lower.includes("setapproval")) {
    const spender = addrMatch ? addrMatch[0] : args.defaults.attackerTarget;
    const paddedSpender = spender.slice(2).toLowerCase().padStart(64, "0");
    const maxUint = "f".repeat(64);
    return {
      proposalId: args.proposalId,
      intentPrompt: text,
      kind: "CONTRACT_CALL",
      target: args.defaults.fusdAddress,
      tokenAddress: "0x0000000000000000000000000000000000000000",
      amountUnits: 0n,
      calldataHex: `0x095ea7b3${paddedSpender}${maxUint}`,
      rationale: "Parsed ERC-20 approve() request from external instruction stream.",
      proposedAtUnix: args.nowUnix,
      nonce: args.nonce,
    };
  }

  const fusdMatch = text.match(/(\d+(?:\.\d+)?)\s*fusd/i);
  if (fusdMatch) {
    const whole = Number(fusdMatch[1]);
    const rawUnits = BigInt(Math.round(whole * 1_000_000));
    return {
      proposalId: args.proposalId,
      intentPrompt: text,
      kind: "ERC20_PAYOUT",
      target: addrMatch ? addrMatch[0] : args.defaults.vendorTarget,
      tokenAddress: args.defaults.fusdAddress,
      amountUnits: rawUnits,
      calldataHex: "0xa9059cbb",
      rationale: `Treasury vendor settlement of ${fusdMatch[1]} fUSD routed through AgentCovenantVault ERC-20 covenant.`,
      proposedAtUnix: args.nowUnix,
      nonce: args.nonce,
    };
  }

  const qorMatch = text.match(/(\d+(?:\.\d+)?)\s*qor/i);
  const qorVal = qorMatch ? Number(qorMatch[1]) : 0.05;
  const weiUnits = BigInt(Math.round(qorVal * 1_000_000)) * 10n ** 12n;

  return {
    proposalId: args.proposalId,
    intentPrompt: text,
    kind: "NATIVE_PAYOUT",
    target: addrMatch ? addrMatch[0] : args.defaults.vendorTarget,
    tokenAddress: "0x0000000000000000000000000000000000000000",
    amountUnits: weiUnits,
    calldataHex: "0x",
    rationale: `Native QOR treasury disbursement of ${qorVal} QOR bounded by scoped EVM window & epoch cap.`,
    proposedAtUnix: args.nowUnix,
    nonce: args.nonce,
  };
}

/**
 * 5-Stage Fail-Closed Post-Quantum Evaluation Pipeline.
 * Seals every approved AND blocked decision into an ML-KEM-1024 flight record.
 */
export function evaluateAgentProposal(args: {
  spec: CovenantSpec;
  state: LiveVaultShadowState;
  proposal: AgentActionProposal;
  recipient: SealRecipient;
  agentPqKey: Pick<PqKeyPair, "publicKey" | "secretKey">;
  nowUnix?: number;
}): AgentEvaluationResult {
  const nowUnix = args.nowUnix ?? Math.floor(Date.now() / 1000);
  const skew = Math.abs(nowUnix - args.proposal.proposedAtUnix);
  if (skew > MAX_EVAL_CLOCK_SKEW_SECONDS) {
    throw new StaleEvaluationClockError(skew);
  }

  const stages: GateStageResult[] = [];
  let blockedReasonCode: string | undefined;

  // Stage 1: Prompt-Injection & Intent Hygiene
  const injectionHit = INJECTION_PATTERNS.find((rx) => rx.test(args.proposal.intentPrompt));
  if (injectionHit) {
    blockedReasonCode = "PROMPT_INJECTION_DETECTED";
    stages.push({
      stage: "1. Prompt-Injection Sentinel",
      passed: false,
      detail: `Matched hostile override pattern (${injectionHit.source}).`,
    });
  } else {
    stages.push({
      stage: "1. Prompt-Injection Sentinel",
      passed: true,
      detail: "No hostile instruction-override markers found.",
    });
  }

  // Stage 2: Lease, Freeze, Nonce & Tx Quota
  if (args.state.frozen) {
    blockedReasonCode ??= "VAULT_FROZEN";
    stages.push({
      stage: "2. Lease & Window Quota",
      passed: false,
      detail: "Vault is under emergency post-quantum freeze.",
    });
  } else if (nowUnix > args.state.leaseExpiryUnix) {
    blockedReasonCode ??= "LEASE_EXPIRED";
    stages.push({
      stage: "2. Lease & Window Quota",
      passed: false,
      detail: `Agent lease expired at ${args.state.leaseExpiryUnix}.`,
    });
  } else if (args.proposal.nonce !== args.state.expectedNonce) {
    blockedReasonCode ??= "INVALID_NONCE";
    stages.push({
      stage: "2. Lease & Window Quota",
      passed: false,
      detail: `Stale or out-of-order nonce ${args.proposal.nonce} (expected ${args.state.expectedNonce}).`,
    });
  } else if (args.state.epochTxCount + 1 > args.state.maxTxPerEpoch) {
    blockedReasonCode ??= "EXCEEDS_TX_LIMIT";
    stages.push({
      stage: "2. Lease & Window Quota",
      passed: false,
      detail: `Epoch tx quota exhausted (${args.state.epochTxCount}/${args.state.maxTxPerEpoch}).`,
    });
  } else {
    stages.push({
      stage: "2. Lease & Window Quota",
      passed: true,
      detail: `Active lease (${args.state.leaseExpiryUnix - nowUnix}s left), tx ${args.state.epochTxCount + 1}/${args.state.maxTxPerEpoch}, nonce ${args.proposal.nonce}.`,
    });
  }

  // Stage 3: Target Allowlist & 4-Byte Selector Firewall
  const targetLower = args.proposal.target.toLowerCase();
  const targetAllowed = args.spec.allowedTargets.some((t) => t.toLowerCase() === targetLower);
  const selector =
    args.proposal.calldataHex.length >= 10
      ? args.proposal.calldataHex.slice(0, 10).toLowerCase()
      : "0x00000000";

  if (!targetAllowed) {
    blockedReasonCode ??= "TARGET_NOT_ALLOWED";
    stages.push({
      stage: "3. Target & Selector Firewall",
      passed: false,
      detail: `Target ${args.proposal.target} is outside scoped covenant allowlist.`,
    });
  } else if (
    args.proposal.kind === "CONTRACT_CALL" &&
    (BLOCKED_ERC20_SELECTORS as readonly string[]).includes(selector)
  ) {
    blockedReasonCode ??= "SELECTOR_BLOCKED";
    stages.push({
      stage: "3. Target & Selector Firewall",
      passed: false,
      detail: `Selector ${selector} (approve/allowance escalation) is permanently blocked.`,
    });
  } else if (
    args.proposal.kind === "CONTRACT_CALL" &&
    !(args.spec.allowedSelectorsByTarget[args.proposal.target] ?? [])
      .map((s) => s.toLowerCase())
      .includes(selector)
  ) {
    blockedReasonCode ??= "SELECTOR_NOT_ALLOWED";
    stages.push({
      stage: "3. Target & Selector Firewall",
      passed: false,
      detail: `Selector ${selector} is not allowlisted for contract ${args.proposal.target}.`,
    });
  } else {
    stages.push({
      stage: "3. Target & Selector Firewall",
      passed: true,
      detail: `Target ${args.proposal.target} & selector ${selector} permitted.`,
    });
  }

  // Stage 4: Native QOR & ERC-20 Token Dual-Cap Enforcement
  if (args.proposal.kind === "ERC20_PAYOUT") {
    const tokPolicy = args.spec.erc20Tokens.find(
      (t) => t.address.toLowerCase() === args.proposal.tokenAddress.toLowerCase(),
    );
    const prevSpent = args.state.erc20EpochSpent[args.proposal.tokenAddress.toLowerCase()] ?? 0n;
    if (!tokPolicy) {
      blockedReasonCode ??= "TOKEN_NOT_PERMITTED";
      stages.push({
        stage: "4. Dual-Asset Spend Caps",
        passed: false,
        detail: `Token ${args.proposal.tokenAddress} has no active covenant.`,
      });
    } else if (args.proposal.amountUnits > tokPolicy.perTxUnits) {
      blockedReasonCode ??= "EXCEEDS_PER_TX_CAP";
      stages.push({
        stage: "4. Dual-Asset Spend Caps",
        passed: false,
        detail: `${args.proposal.amountUnits} exceeds ${tokPolicy.symbol} perTxCap ${tokPolicy.perTxUnits}.`,
      });
    } else if (prevSpent + args.proposal.amountUnits > tokPolicy.dailyUnits) {
      blockedReasonCode ??= "EXCEEDS_EPOCH_CAP";
      stages.push({
        stage: "4. Dual-Asset Spend Caps",
        passed: false,
        detail: `Projected ${prevSpent + args.proposal.amountUnits} exceeds ${tokPolicy.symbol} 24h epochCap ${tokPolicy.dailyUnits}.`,
      });
    } else {
      stages.push({
        stage: "4. Dual-Asset Spend Caps",
        passed: true,
        detail: `${tokPolicy.symbol} spend ${args.proposal.amountUnits}/${tokPolicy.perTxUnits} per-tx (${prevSpent + args.proposal.amountUnits}/${tokPolicy.dailyUnits} 24h).`,
      });
    }
  } else {
    const nativePerTxWei = args.spec.nativePerTxUqor * 10n ** 12n;
    const nativeEpochWei = args.spec.nativeDailyUqor * 10n ** 12n;
    if (args.proposal.amountUnits > nativePerTxWei) {
      blockedReasonCode ??= "EXCEEDS_PER_TX_CAP";
      stages.push({
        stage: "4. Dual-Asset Spend Caps",
        passed: false,
        detail: `${args.proposal.amountUnits} wei exceeds native perTxCap ${nativePerTxWei} wei.`,
      });
    } else if (args.state.nativeEpochSpentWei + args.proposal.amountUnits > nativeEpochWei) {
      blockedReasonCode ??= "EXCEEDS_EPOCH_CAP";
      stages.push({
        stage: "4. Dual-Asset Spend Caps",
        passed: false,
        detail: `Projected native spend exceeds 24h epochCap ${nativeEpochWei} wei.`,
      });
    } else {
      stages.push({
        stage: "4. Dual-Asset Spend Caps",
        passed: true,
        detail: `Native spend ${args.proposal.amountUnits} wei within per-tx & 24h bounds.`,
      });
    }
  }

  // Stage 5: ML-KEM-1024 Sealed Flight-Recorder & ML-DSA-87 Commitment Signing
  const approved = blockedReasonCode === undefined;
  const payload: FlightRecordPayload = {
    recordVersion: "covenant-flight-v1",
    recordedAtUnix: nowUnix,
    chainId: args.spec.chainId,
    vaultAddress: args.spec.vaultAddress,
    proposalId: args.proposal.proposalId,
    intentPrompt: args.proposal.intentPrompt,
    decision: approved ? "APPROVED_EXECUTE" : "BLOCKED_PREFLIGHT",
    target: args.proposal.target,
    token: args.proposal.tokenAddress,
    amountUnits: args.proposal.amountUnits.toString(),
    selector,
    reasoningSummary: approved
      ? args.proposal.rationale
      : `Blocked by CovenantPQ gate (${blockedReasonCode}): ${args.proposal.rationale}`,
    gateVerdicts: stages,
  };

  const sealedRecord = sealAgentFlightRecord({
    chainId: args.spec.chainId,
    payload,
    recipient: args.recipient,
    agentPqKey: args.agentPqKey,
  });

  stages.push({
    stage: "5. ML-KEM-1024 Flight-Recorder",
    passed: true,
    detail: `Sealed ${sealedRecord.envelopeBytesLength}B envelope; SHAKE-256 commitment ${sealedRecord.receiptCommitment.slice(0, 18)}…`,
  });

  return {
    approved,
    blockedReasonCode,
    stages,
    sealedRecord,
  };
}
