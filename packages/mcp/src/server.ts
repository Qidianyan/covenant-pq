import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import {
  auditCovenantSpec,
  createEphemeralQoreIdentity,
  createRecipientSealBundle,
  evaluateAgentProposal,
  probeDianaLive,
  runAdversarialDrillSuite,
  sealAgentFlightRecord,
  synthesizeProposalFromIntent,
  verifySignedVaultOrder,
  type CovenantSpec,
  type SignedVaultOrder,
} from "@covenant-pq/core";

const FORBIDDEN_KEY_NAMES = new Set([
  "mnemonic",
  "seedphrase",
  "privatekey",
  "secretkey",
  "privkey",
  "seed",
  "passphrase",
]);

/**
 * Hard security boundary: MCP tools MUST NEVER receive private keys, mnemonics,
 * or raw secret seeds in tool parameters.
 */
export function assertNoSecretInputs(value: unknown, path = "args"): void {
  if (typeof value === "string") {
    if (/BEGIN\s+(RSA|EC|PRIVATE|OPENSSH)\s+KEY/i.test(value)) {
      throw new Error(`SecretInputRefusedError at ${path}: PEM private keys are forbidden.`);
    }
    const words = value.trim().split(/\s+/);
    if ((words.length === 12 || words.length === 24) && words.every((w) => /^[a-z]{3,10}$/.test(w))) {
      throw new Error(`SecretInputRefusedError at ${path}: BIP-39 mnemonics are forbidden in MCP arguments.`);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => assertNoSecretInputs(item, `${path}[${idx}]`));
    return;
  }
  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (FORBIDDEN_KEY_NAMES.has(k.toLowerCase().replace(/[_-]/g, ""))) {
        throw new Error(`SecretInputRefusedError: field "${k}" is forbidden in MCP tool arguments.`);
      }
      assertNoSecretInputs(v, `${path}.${k}`);
    }
  }
}

function serializeBigInt(obj: unknown): string {
  return JSON.stringify(obj, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2);
}

export function createCovenantMcpServer(): McpServer {
  const server = new McpServer({
    name: "covenant-pq-mcp",
    version: "1.0.0",
  });

  server.tool(
    "audit_covenant_policy",
    "Fail-closed audit of QoreChain SpendingRules, lease TTL, ERC-20 blind-spot coverage, and gas-inclusive EVM window size.",
    {
      chainId: z.string().default("qorechain-diana"),
      ownerAddress: z.string(),
      agentAddress: z.string(),
      vaultAddress: z.string(),
      leaseSeconds: z.number().int().positive(),
      windowBlocks: z.number().int().positive(),
      maxTxsPerWindow: z.number().int().positive(),
      nativePerTxUqor: z.string(),
      nativeDailyUqor: z.string(),
      allowedTargets: z.array(z.string()),
      spendingRules: z.array(
        z.object({
          id: z.string(),
          enabled: z.boolean(),
          perTxLimit: z.string().optional(),
          dailyLimit: z.string().optional(),
          allowedDenoms: z.array(z.string()).optional(),
          allowedEvmCalls: z.array(z.string()).optional(),
          denomLimits: z
            .array(
              z.object({
                denom: z.string(),
                perTxLimit: z.string().optional(),
                dailyLimit: z.string().optional(),
              }),
            )
            .optional(),
        }),
      ),
      permissions: z.array(z.string()).default(["evm"]),
    },
    async (args) => {
      assertNoSecretInputs(args);
      const spec: CovenantSpec = {
        chainId: args.chainId,
        ownerAddress: args.ownerAddress,
        agentAddress: args.agentAddress,
        vaultAddress: args.vaultAddress,
        leaseSeconds: args.leaseSeconds,
        windowBlocks: args.windowBlocks,
        maxTxsPerWindow: args.maxTxsPerWindow,
        maxGasPerTx: 500_000n,
        maxFeePerGasWei: 112_500_000_000n,
        nativePerTxUqor: BigInt(args.nativePerTxUqor),
        nativeDailyUqor: BigInt(args.nativeDailyUqor),
        erc20Tokens: [],
        allowedTargets: args.allowedTargets,
        allowedSelectorsByTarget: {},
        spendingRules: args.spendingRules,
        permissions: args.permissions,
      };
      const result = auditCovenantSpec(spec);
      return {
        content: [{ type: "text", text: serializeBigInt(result) }],
      };
    },
  );

  server.tool(
    "evaluate_agent_intent",
    "Runs an AI agent intent through the 5-stage fail-closed CovenantPQ gate and produces an ML-KEM-1024 sealed flight record.",
    {
      intentText: z.string(),
      vendorTarget: z.string().default("0x3333333333333333333333333333333333333333"),
      fusdAddress: z.string().default("0x97143B771D34ddb9130b807b135Ae675A5a963CA"),
      nativePerTxUqor: z.string().default("200000"),
      nativeDailyUqor: z.string().default("400000"),
      fusdPerTxUnits: z.string().default("100000000"),
      fusdDailyUnits: z.string().default("150000000"),
      nonce: z.number().int().nonnegative().default(0),
    },
    async (args) => {
      assertNoSecretInputs(args);
      const owner = createEphemeralQoreIdentity(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      );
      const agent = createEphemeralQoreIdentity(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
      );
      const sealBundle = createRecipientSealBundle({
        chainId: "qorechain-diana",
        accountAddress: owner.address.bech32,
        classicalKey: owner.classical,
        pqKey: owner.pq,
      });
      const nowUnix = Math.floor(Date.now() / 1000);
      const spec: CovenantSpec = {
        chainId: "qorechain-diana",
        ownerAddress: owner.address.bech32,
        agentAddress: agent.address.hex,
        vaultAddress: "0x4444444444444444444444444444444444444444",
        leaseSeconds: 86_400,
        windowBlocks: 600,
        maxTxsPerWindow: 5,
        maxGasPerTx: 500_000n,
        maxFeePerGasWei: 112_500_000_000n,
        nativePerTxUqor: BigInt(args.nativePerTxUqor),
        nativeDailyUqor: BigInt(args.nativeDailyUqor),
        erc20Tokens: [
          {
            address: args.fusdAddress,
            symbol: "fUSD",
            decimals: 6,
            perTxUnits: BigInt(args.fusdPerTxUnits),
            dailyUnits: BigInt(args.fusdDailyUnits),
          },
        ],
        allowedTargets: [args.vendorTarget, args.fusdAddress],
        allowedSelectorsByTarget: { [args.fusdAddress]: ["0xa9059cbb"] },
        spendingRules: [
          {
            id: "covenant-primary",
            enabled: true,
            perTxLimit: args.nativePerTxUqor,
            dailyLimit: args.nativeDailyUqor,
          },
        ],
        permissions: ["evm"],
      };
      const proposal = synthesizeProposalFromIntent({
        intentText: args.intentText,
        proposalId: `mcp-${nowUnix}`,
        nonce: args.nonce,
        nowUnix,
        defaults: {
          vendorTarget: args.vendorTarget,
          fusdAddress: args.fusdAddress,
          attackerTarget: "0x9999999999999999999999999999999999999999",
        },
      });
      const evaluation = evaluateAgentProposal({
        spec,
        state: {
          frozen: false,
          leaseExpiryUnix: nowUnix + 86_400,
          epochTxCount: 0,
          maxTxPerEpoch: 5,
          nativeEpochSpentWei: 0n,
          erc20EpochSpent: {},
          expectedNonce: args.nonce,
        },
        proposal,
        recipient: sealBundle.recipient,
        agentPqKey: agent.pq,
        nowUnix,
      });
      return {
        content: [{ type: "text", text: serializeBigInt({ proposal, evaluation }) }],
      };
    },
  );

  server.tool(
    "seal_flight_record",
    "Seals an agent reasoning summary into an ML-KEM-1024 QoreSeal envelope with SHAKE-256 commitment and ML-DSA-87 agent signature.",
    {
      chainId: z.string().default("qorechain-diana"),
      vaultAddress: z.string(),
      proposalId: z.string(),
      intentPrompt: z.string(),
      reasoningSummary: z.string(),
      decision: z.enum(["APPROVED_EXECUTE", "BLOCKED_PREFLIGHT", "EMERGENCY_FREEZE"]).default("APPROVED_EXECUTE"),
    },
    async (args) => {
      assertNoSecretInputs(args);
      const owner = createEphemeralQoreIdentity(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      );
      const agent = createEphemeralQoreIdentity(
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
      );
      const sealBundle = createRecipientSealBundle({
        chainId: args.chainId,
        accountAddress: owner.address.bech32,
        classicalKey: owner.classical,
        pqKey: owner.pq,
      });
      const sealed = sealAgentFlightRecord({
        chainId: args.chainId,
        payload: {
          recordVersion: "covenant-flight-v1",
          recordedAtUnix: Math.floor(Date.now() / 1000),
          chainId: args.chainId,
          vaultAddress: args.vaultAddress,
          proposalId: args.proposalId,
          intentPrompt: args.intentPrompt,
          decision: args.decision,
          target: "0x3333333333333333333333333333333333333333",
          token: "0x0000000000000000000000000000000000000000",
          amountUnits: "50000000000000000",
          selector: "0x00000000",
          reasoningSummary: args.reasoningSummary,
          gateVerdicts: [{ stage: "MCP Seal", passed: true, detail: "Sealed via ML-KEM-1024" }],
        },
        recipient: sealBundle.recipient,
        agentPqKey: agent.pq,
      });
      return {
        content: [{ type: "text", text: serializeBigInt(sealed) }],
      };
    },
  );

  server.tool(
    "verify_authenticated_order",
    "Verifies a signed qorechain-msg-v1 ML-DSA-87 + QoreSign order envelope against its vault parameters.",
    {
      nativeChainId: z.string().default("qorechain-diana"),
      signedOrderJson: z.string(),
      signerBech32: z.string().optional(),
    },
    async (args) => {
      assertNoSecretInputs(args);
      const parsed = JSON.parse(args.signedOrderJson) as SignedVaultOrder;
      const result = verifySignedVaultOrder({
        nativeChainId: args.nativeChainId,
        signed: parsed,
        signerBech32: args.signerBech32,
      });
      return {
        content: [{ type: "text", text: serializeBigInt(result) }],
      };
    },
  );

  server.tool(
    "probe_qorechain_diana",
    "Probes live QoreChain Diana testnet endpoints, active precompiles, and executes a live eth_call to 0x0a01 pqcVerify.",
    {},
    async () => {
      const result = await probeDianaLive();
      return {
        content: [{ type: "text", text: serializeBigInt(result) }],
      };
    },
  );

  server.tool(
    "run_adversarial_evm_drill",
    "Executes the 6-vector post-quantum & prompt-injection attack drill against compiled Solidity 0.8.28 AgentCovenantVault bytecode inside @ethereumjs/vm.",
    {},
    async () => {
      const report = await runAdversarialDrillSuite();
      return {
        content: [{ type: "text", text: serializeBigInt(report) }],
      };
    },
  );

  return server;
}
