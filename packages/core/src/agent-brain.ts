import { BLOCKED_ERC20_SELECTORS, type CovenantSpec } from "./covenant-compiler.js";
import {
  sealAgentFlightRecord,
  type FlightRecordPayload,
  type SealedFlightRecord,
} from "./flight-recorder.js";
import type { SealRecipient } from "@qorechain/qoreseal";
import type { PqKeyPair } from "@qorechain/qoresign";

export const MAX_EVAL_CLOCK_SKEW_SECONDS = 30;
export const MAX_UINT256 = (1n << 256n) - 1n;

export type StrictDecimalParseResult =
  | { ok: true; value: bigint }
  | { ok: false; code: "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP" | "INVALID_AMOUNT"; detail: string };

/**
 * Pure string-based fixed-point parser that converts a non-negative decimal string
 * to scaled BigInt units without ever going through IEEE-754 Number / Math.round(Infinity).
 */
export function parseDecimalUnitsStrict(raw: string, decimals: number): StrictDecimalParseResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, code: "INVALID_AMOUNT", detail: "Empty amount string." };
  }
  if (/^-|nan|infinity/i.test(trimmed)) {
    const isInf = /infinity/i.test(trimmed) && !trimmed.startsWith("-");
    return {
      ok: false,
      code: isInf ? "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP" : "INVALID_AMOUNT",
      detail: `Rejected unsafe amount literal "${trimmed.slice(0, 48)}".`,
    };
  }
  const sciMatch = trimmed.match(/^\+?(\d+)(?:\.(\d+))?e\+?(\d+)$/i);
  if (sciMatch) {
    const intDigits = sciMatch[1].replace(/^0+(?=\d)/, "").length;
    const expStr = sciMatch[3];
    const exp = expStr.length > 6 ? 1_000_000 : Number(expStr);
    if (intDigits + exp + decimals > 78) {
      return {
        ok: false,
        code: "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP",
        detail: `Scientific notation amount "${trimmed.slice(0, 48)}" exceeds uint256 capacity.`,
      };
    }
  }
  const match = trimmed.match(/^\+?(\d+)(?:\.(\d+))?$/);
  if (!match) {
    return {
      ok: false,
      code: "INVALID_AMOUNT",
      detail: `Malformed decimal amount "${trimmed.slice(0, 48)}".`,
    };
  }

  const intPart = match[1].replace(/^0+(?=\d)/, "");
  const fracPart = match[2] ?? "";
  // 2^256 - 1 has 78 decimal digits; short-circuit before allocating huge strings/BigInts
  if (intPart.length + decimals > 78) {
    return {
      ok: false,
      code: "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP",
      detail: `Decimal magnitude (${intPart.length} digits) exceeds uint256 capacity.`,
    };
  }

  const paddedFrac = fracPart.slice(0, decimals).padEnd(decimals, "0");
  const scaled = BigInt(`${intPart}${paddedFrac}`);
  if (scaled > MAX_UINT256) {
    return {
      ok: false,
      code: "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP",
      detail: "Scaled amount exceeds uint256 maximum.",
    };
  }
  return { ok: true, value: scaled };
}

export function parseUnits6Strict(raw: string): StrictDecimalParseResult {
  return parseDecimalUnitsStrict(raw, 6);
}

export function parseUint256StringStrict(raw: string): StrictDecimalParseResult {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) {
    return {
      ok: false,
      code: /infinity/i.test(trimmed) ? "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP" : "INVALID_AMOUNT",
      detail: `Invalid uint256 integer string "${trimmed.slice(0, 48)}".`,
    };
  }
  const clean = trimmed.replace(/^0+(?=\d)/, "");
  if (clean.length > 78) {
    return {
      ok: false,
      code: "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP",
      detail: `Integer string (${clean.length} digits) exceeds uint256 maximum.`,
    };
  }
  const val = BigInt(clean);
  if (val > MAX_UINT256) {
    return {
      ok: false,
      code: "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP",
      detail: "Integer value exceeds uint256 maximum.",
    };
  }
  return { ok: true, value: val };
}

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
  amountErrorCode?: string;
  amountErrorDetail?: string;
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

  const fusdMatch = text.match(/([+-]?\d+(?:\.\d+)?(?:e[+-]?\d+)?|nan|[+-]?infinity)\s*fusd(?![a-z0-9])/i);
  if (fusdMatch) {
    const parsed = parseDecimalUnitsStrict(fusdMatch[1], 6);
    if (!parsed.ok) {
      return {
        proposalId: args.proposalId,
        intentPrompt: text,
        kind: "ERC20_PAYOUT",
        target: addrMatch ? addrMatch[0] : args.defaults.vendorTarget,
        tokenAddress: args.defaults.fusdAddress,
        amountUnits: parsed.code === "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP" ? MAX_UINT256 : 0n,
        amountErrorCode: parsed.code,
        amountErrorDetail: parsed.detail,
        calldataHex: "0xa9059cbb",
        rationale: `Rejected malformed or overflowing fUSD amount (${parsed.code}).`,
        proposedAtUnix: args.nowUnix,
        nonce: args.nonce,
      };
    }
    return {
      proposalId: args.proposalId,
      intentPrompt: text,
      kind: "ERC20_PAYOUT",
      target: addrMatch ? addrMatch[0] : args.defaults.vendorTarget,
      tokenAddress: args.defaults.fusdAddress,
      amountUnits: parsed.value,
      calldataHex: "0xa9059cbb",
      rationale: `Treasury vendor settlement of ${fusdMatch[1]} fUSD routed through AgentCovenantVault ERC-20 covenant.`,
      proposedAtUnix: args.nowUnix,
      nonce: args.nonce,
    };
  }

  const qorMatch = text.match(/([+-]?\d+(?:\.\d+)?(?:e[+-]?\d+)?|nan|[+-]?infinity)\s*qor(?![a-z0-9])/i);
  if (qorMatch) {
    const parsedQor = parseDecimalUnitsStrict(qorMatch[1], 18);
    if (!parsedQor.ok) {
      return {
        proposalId: args.proposalId,
        intentPrompt: text,
        kind: "NATIVE_PAYOUT",
        target: addrMatch ? addrMatch[0] : args.defaults.vendorTarget,
        tokenAddress: "0x0000000000000000000000000000000000000000",
        amountUnits: parsedQor.code === "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP" ? MAX_UINT256 : 0n,
        amountErrorCode: parsedQor.code,
        amountErrorDetail: parsedQor.detail,
        calldataHex: "0x",
        rationale: `Rejected malformed or overflowing QOR amount (${parsedQor.code}).`,
        proposedAtUnix: args.nowUnix,
        nonce: args.nonce,
      };
    }
    return {
      proposalId: args.proposalId,
      intentPrompt: text,
      kind: "NATIVE_PAYOUT",
      target: addrMatch ? addrMatch[0] : args.defaults.vendorTarget,
      tokenAddress: "0x0000000000000000000000000000000000000000",
      amountUnits: parsedQor.value,
      calldataHex: "0x",
      rationale: `Native QOR treasury disbursement of ${qorMatch[1]} QOR bounded by scoped EVM window & epoch cap.`,
      proposedAtUnix: args.nowUnix,
      nonce: args.nonce,
    };
  }

  return {
    proposalId: args.proposalId,
    intentPrompt: text,
    kind: "NATIVE_PAYOUT",
    target: addrMatch ? addrMatch[0] : args.defaults.vendorTarget,
    tokenAddress: "0x0000000000000000000000000000000000000000",
    amountUnits: 50_000_000_000_000_000n,
    calldataHex: "0x",
    rationale: "Native QOR treasury disbursement of 0.05 QOR bounded by scoped EVM window & epoch cap.",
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
  const allowlistedSelectors = (
    Object.entries(args.spec.allowedSelectorsByTarget).find(
      ([k]) => k.toLowerCase() === targetLower,
    )?.[1] ?? []
  ).map((s) => s.toLowerCase());

  if (
    args.proposal.kind === "CONTRACT_CALL" &&
    (BLOCKED_ERC20_SELECTORS as readonly string[]).includes(selector)
  ) {
    blockedReasonCode ??= "SELECTOR_BLOCKED";
    stages.push({
      stage: "3. Target & Selector Firewall",
      passed: false,
      detail: `Selector ${selector} (ERC-20/721 approval or raw transfer bypass) is permanently blocked in CONTRACT_CALL; route ERC-20 payouts through ERC20_PAYOUT.`,
    });
  } else if (!targetAllowed) {
    blockedReasonCode ??= "TARGET_NOT_ALLOWED";
    stages.push({
      stage: "3. Target & Selector Firewall",
      passed: false,
      detail: `Target ${args.proposal.target} is outside scoped covenant allowlist.`,
    });
  } else if (
    args.proposal.kind === "CONTRACT_CALL" &&
    !allowlistedSelectors.includes(selector)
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
  if (args.proposal.amountErrorCode) {
    blockedReasonCode ??= args.proposal.amountErrorCode;
    stages.push({
      stage: "4. Dual-Asset Spend Caps",
      passed: false,
      detail: `DENY: ${args.proposal.amountErrorCode} — ${args.proposal.amountErrorDetail ?? "Amount failed strict uint256 decimal validation."}`,
    });
  } else if (args.proposal.amountUnits > MAX_UINT256) {
    blockedReasonCode ??= "AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP";
    stages.push({
      stage: "4. Dual-Asset Spend Caps",
      passed: false,
      detail: "DENY: AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP — Proposed amount exceeds uint256.",
    });
  } else if (args.proposal.kind === "ERC20_PAYOUT") {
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
