import { Common, Hardfork, Mainnet, createCustomCommon } from "@ethereumjs/common";
import { createEVM, type PrecompileInput } from "@ethereumjs/evm";
import { Account, createAddressFromString } from "@ethereumjs/util";
import { createVM, type VM } from "@ethereumjs/vm";
import { mldsa } from "@qorechain/pqc";
import {
  bytesToHex,
  decodeAbiParameters,
  decodeErrorResult,
  decodeFunctionResult,
  encodeAbiParameters,
  encodeDeployData,
  encodeFunctionData,
  hexToBytes,
  keccak256,
  toFunctionSelector,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { CONTRACT_ARTIFACTS } from "./generated/contracts.js";
import {
  createEphemeralQoreIdentity,
  signVaultOrder,
  type VaultPqcOrder,
} from "./pqc-auth.js";
import {
  createRecipientSealBundle,
  openAgentFlightRecord,
  sealAgentFlightRecord,
} from "./flight-recorder.js";

const PQC_VERIFY_SELECTOR = toFunctionSelector("pqcVerify(bytes,bytes,bytes)").toLowerCase();
const PQC_KEY_STATUS_SELECTOR = toFunctionSelector("pqcKeyStatus(address)").toLowerCase();

export interface RegisteredPqcAccount {
  registered: boolean;
  algorithmId: number;
  pubkey: Hex;
  possessionProven: boolean;
}

export interface EvmCallOutcome {
  success: boolean;
  gasUsed: bigint;
  returnData: Hex;
  errorName?: string;
  logsCount: number;
}

export interface DrillVectorResult {
  id: string;
  name: string;
  attackClass: string;
  expectedOutcome: "BLOCKED" | "ALLOWED";
  actualOutcome: "BLOCKED" | "ALLOWED";
  passed: boolean;
  revertError?: string;
  gasUsed: string;
  detail: string;
  receiptCommitment?: Hex;
}

export interface AdversarialDrillReport {
  executedAtIso: string;
  evmChainId: number;
  nativeChainId: string;
  vaultAddress: Address;
  tokenAddress: Address;
  vectors: DrillVectorResult[];
  allPassed: boolean;
  kemEnvelopeBytes: number;
  kemDecryptionVerified: boolean;
}

export class EvmCovenantSandbox {
  readonly vm: VM;
  readonly common: Common;
  readonly pqcRegistry = new Map<string, RegisteredPqcAccount>();
  private blockTimestamp: bigint;
  private blockNumber = 1n;

  private constructor(vm: VM, common: Common, pqcRegistry: Map<string, RegisteredPqcAccount>, nowSec: bigint) {
    this.vm = vm;
    this.common = common;
    this.pqcRegistry = pqcRegistry;
    this.blockTimestamp = nowSec;
  }

  static async create(initialTimestampSec?: bigint): Promise<EvmCovenantSandbox> {
    const common = createCustomCommon({ chainId: 9800 }, Mainnet, { hardfork: Hardfork.Paris });
    const pqcRegistry = new Map<string, RegisteredPqcAccount>();

    const pqcVerifyPrecompile = (input: PrecompileInput) => {
      if (input.data.length < 4) {
        return { executionGasUsed: 500n, returnValue: hexToBytes(encodeAbiParameters([{ type: "bool" }], [false])) };
      }
      const selector = bytesToHex(input.data.slice(0, 4)).toLowerCase();
      if (selector !== PQC_VERIFY_SELECTOR) {
        return { executionGasUsed: 500n, returnValue: hexToBytes(encodeAbiParameters([{ type: "bool" }], [false])) };
      }
      try {
        const argsHex = bytesToHex(input.data.slice(4));
        const [pubkeyHex, signatureHex, messageHex] = decodeAbiParameters(
          [{ type: "bytes" }, { type: "bytes" }, { type: "bytes" }],
          argsHex,
        );
        const ok = mldsa.verify(
          hexToBytes(pubkeyHex),
          hexToBytes(messageHex),
          hexToBytes(signatureHex),
        );
        return {
          executionGasUsed: 25_000n,
          returnValue: hexToBytes(encodeAbiParameters([{ type: "bool" }], [ok])),
        };
      } catch {
        return { executionGasUsed: 25_000n, returnValue: hexToBytes(encodeAbiParameters([{ type: "bool" }], [false])) };
      }
    };

    const pqcKeyStatusPrecompile = (input: PrecompileInput) => {
      const empty = encodeAbiParameters(
        [{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }],
        [false, 0, "0x", false],
      );
      if (input.data.length < 36) {
        return { executionGasUsed: 500n, returnValue: hexToBytes(empty) };
      }
      const selector = bytesToHex(input.data.slice(0, 4)).toLowerCase();
      if (selector !== PQC_KEY_STATUS_SELECTOR) {
        return { executionGasUsed: 500n, returnValue: hexToBytes(empty) };
      }
      try {
        const [acct] = decodeAbiParameters([{ type: "address" }], bytesToHex(input.data.slice(4)));
        const rec = pqcRegistry.get(acct.toLowerCase());
        const encoded = rec
          ? encodeAbiParameters(
              [{ type: "bool" }, { type: "uint8" }, { type: "bytes" }, { type: "bool" }],
              [rec.registered, rec.algorithmId, rec.pubkey, rec.possessionProven],
            )
          : empty;
        return { executionGasUsed: 2_500n, returnValue: hexToBytes(encoded) };
      } catch {
        return { executionGasUsed: 2_500n, returnValue: hexToBytes(empty) };
      }
    };

    const evm = await createEVM({
      common,
      customPrecompiles: [
        { address: "0x0000000000000000000000000000000000000a01", function: pqcVerifyPrecompile },
        { address: "0x0000000000000000000000000000000000000a02", function: pqcKeyStatusPrecompile },
      ],
    });
    const vm = await createVM({ common, evm });
    const nowSec = initialTimestampSec ?? BigInt(Math.floor(Date.now() / 1000));
    return new EvmCovenantSandbox(vm, common, pqcRegistry, nowSec);
  }

  get currentTimestamp(): bigint {
    return this.blockTimestamp;
  }

  advanceTime(seconds: bigint): void {
    this.blockTimestamp += seconds;
    this.blockNumber += 1n;
  }

  async fundAccount(address: Address, weiBalance: bigint): Promise<void> {
    const ethAddr = createAddressFromString(address);
    const sm = this.vm.evm.stateManager;
    const existing = await sm.getAccount(ethAddr);
    if (existing) {
      await sm.modifyAccountFields(ethAddr, {
        balance: existing.balance + weiBalance,
      });
    } else {
      await sm.putAccount(ethAddr, new Account(0n, weiBalance));
    }
  }

  registerPqcKey(address: Address, pubkeyHex: Hex, possessionProven = true): void {
    this.pqcRegistry.set(address.toLowerCase(), {
      registered: true,
      algorithmId: 1,
      pubkey: pubkeyHex,
      possessionProven,
    });
  }

  private fakeBlock() {
    const ts = this.blockTimestamp;
    const num = this.blockNumber;
    return {
      header: {
        number: num,
        timestamp: ts,
        coinbase: createAddressFromString("0x0000000000000000000000000000000000000000"),
        difficulty: 0n,
        prevRandao: new Uint8Array(32).fill(0xff),
        gasLimit: 30_000_000n,
        baseFeePerGas: 100_000_000_000n,
      },
    } as never;
  }

  async deployVault(args: {
    deployer: Address;
    nativeChainId: string;
    ownerPqcKeyHash: Hex;
    agentController: Address;
    leaseSeconds: bigint;
    maxTxPerEpoch: bigint;
    nativePerTxCap: bigint;
    nativeEpochCap: bigint;
    enforceOnChainPqcKeyStatus: boolean;
  }): Promise<Address> {
    const deployHex = encodeDeployData({
      abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
      bytecode: CONTRACT_ARTIFACTS.AgentCovenantVault.bytecode as Hex,
      args: [
        args.nativeChainId,
        args.ownerPqcKeyHash,
        args.agentController,
        args.leaseSeconds,
        args.maxTxPerEpoch,
        args.nativePerTxCap,
        args.nativeEpochCap,
        args.enforceOnChainPqcKeyStatus,
      ],
    });

    const res = await this.vm.evm.runCall({
      caller: createAddressFromString(args.deployer),
      data: hexToBytes(deployHex),
      value: 0n,
      gasLimit: 10_000_000n,
      block: this.fakeBlock(),
    });

    if (res.execResult.exceptionError || !res.createdAddress) {
      throw new Error(`AgentCovenantVault deploy failed: ${res.execResult.exceptionError?.error ?? "no address"}`);
    }
    return res.createdAddress.toString() as Address;
  }

  async deployTestToken(args: {
    deployer: Address;
    name: string;
    symbol: string;
    initialSupply: bigint;
  }): Promise<Address> {
    const deployHex = encodeDeployData({
      abi: CONTRACT_ARTIFACTS.CovenantTestToken.abi,
      bytecode: CONTRACT_ARTIFACTS.CovenantTestToken.bytecode as Hex,
      args: [args.name, args.symbol, args.initialSupply],
    });
    const res = await this.vm.evm.runCall({
      caller: createAddressFromString(args.deployer),
      data: hexToBytes(deployHex),
      value: 0n,
      gasLimit: 5_000_000n,
      block: this.fakeBlock(),
    });
    if (res.execResult.exceptionError || !res.createdAddress) {
      throw new Error(`CovenantTestToken deploy failed: ${res.execResult.exceptionError?.error ?? "no address"}`);
    }
    return res.createdAddress.toString() as Address;
  }

  async callContract(args: {
    caller: Address;
    to: Address;
    abi: readonly unknown[];
    functionName: string;
    params?: readonly unknown[];
    value?: bigint;
  }): Promise<EvmCallOutcome> {
    const calldata = encodeFunctionData({
      abi: args.abi,
      functionName: args.functionName,
      args: args.params as never,
    });
    const res = await this.vm.evm.runCall({
      caller: createAddressFromString(args.caller),
      to: createAddressFromString(args.to),
      data: hexToBytes(calldata),
      value: args.value ?? 0n,
      gasLimit: 8_000_000n,
      block: this.fakeBlock(),
    });

    const returnData = bytesToHex(res.execResult.returnValue);
    const failed = Boolean(res.execResult.exceptionError);
    let errorName: string | undefined;
    if (failed) {
      if (returnData.length >= 10) {
        try {
          const decoded = decodeErrorResult({
            abi: args.abi,
            data: returnData,
          });
          errorName = decoded.errorName;
        } catch {
          errorName = res.execResult.exceptionError?.error ?? "EvmRevert";
        }
      } else {
        errorName = res.execResult.exceptionError?.error ?? "EvmRevert";
      }
    }

    return {
      success: !failed,
      gasUsed: res.execResult.executionGasUsed,
      returnData,
      errorName,
      logsCount: res.execResult.logs?.length ?? 0,
    };
  }

  async readContract<T = unknown>(args: {
    to: Address;
    abi: readonly unknown[];
    functionName: string;
    params?: readonly unknown[];
  }): Promise<T> {
    const out = await this.callContract({
      caller: "0x0000000000000000000000000000000000000001",
      to: args.to,
      abi: args.abi,
      functionName: args.functionName,
      params: args.params,
    });
    if (!out.success) {
      throw new Error(`Read ${args.functionName} reverted: ${out.errorName}`);
    }
    return decodeFunctionResult({
      abi: args.abi,
      functionName: args.functionName,
      data: out.returnData,
    }) as T;
  }

  async getBalance(address: Address): Promise<bigint> {
    const acc = await this.vm.evm.stateManager.getAccount(createAddressFromString(address));
    return acc?.balance ?? 0n;
  }
}

/**
 * Executes the complete 6-Vector Post-Quantum & Prompt-Injection Adversarial Drill
 * against real compiled Solidity `0.8.28` AgentCovenantVault bytecode inside `@ethereumjs/vm`
 * with live FIPS-204 ML-DSA-87 (`0x0a01`/`0x0a02`) and ML-KEM-1024 (`@qorechain/qoreseal`).
 */
export async function runAdversarialDrillSuite(): Promise<AdversarialDrillReport> {
  const nativeChainId = "qorechain-diana";
  const evmChainId = 9800n;
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const sandbox = await EvmCovenantSandbox.create(nowSec);

  const owner = createEphemeralQoreIdentity(
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  );
  const agent = createEphemeralQoreIdentity(
    "legal winner thank year wave sausage worth useful legal winner thank yellow",
  );
  const vendorAddr = "0x3333333333333333333333333333333333333333" as Address;
  const attackerAddr = "0x9999999999999999999999999999999999999999" as Address;

  const ownerAddr = owner.address.hex as Address;
  const agentAddr = agent.address.hex as Address;
  await sandbox.fundAccount(ownerAddr, 100n * 10n ** 18n);
  await sandbox.fundAccount(agentAddr, 10n * 10n ** 18n);
  sandbox.registerPqcKey(ownerAddr, toHex(owner.pq.publicKey), true);

  const vaultAddress = await sandbox.deployVault({
    deployer: ownerAddr,
    nativeChainId,
    ownerPqcKeyHash: owner.pqcKeyHash,
    agentController: agentAddr,
    leaseSeconds: 86_400n,
    maxTxPerEpoch: 3n,
    nativePerTxCap: 2n * 10n ** 17n, // 0.2 QOR per tx
    nativeEpochCap: 4n * 10n ** 17n, // 0.4 QOR per 24h
    enforceOnChainPqcKeyStatus: true,
  });

  // Fund vault with 10 QOR and 1,000 fUSD test tokens
  await sandbox.fundAccount(vaultAddress, 10n * 10n ** 18n);
  const tokenAddress = await sandbox.deployTestToken({
    deployer: ownerAddr,
    name: "QoreChain Fest USD",
    symbol: "fUSD",
    initialSupply: 1_000_000_000n,
  });
  await sandbox.callContract({
    caller: ownerAddr,
    to: tokenAddress,
    abi: CONTRACT_ARTIFACTS.CovenantTestToken.abi,
    functionName: "transfer",
    params: [vaultAddress, 500_000_000n], // 500 fUSD
  });

  const sealBundle = createRecipientSealBundle({
    chainId: nativeChainId,
    accountAddress: owner.address.bech32,
    classicalKey: owner.classical,
    pqKey: owner.pq,
  });

  // Helper to sign and submit an owner ML-DSA-87 order
  type DistributiveOrderInput = VaultPqcOrder extends infer U
    ? U extends VaultPqcOrder
      ? Omit<U, "nonce" | "deadline"> & { deadline?: bigint }
      : never
    : never;

  let pqcNonce = 0n;
  const submitPqcOrder = async (orderWithoutNonce: DistributiveOrderInput) => {
    const order = {
      ...orderWithoutNonce,
      nonce: pqcNonce,
      deadline: orderWithoutNonce.deadline ?? sandbox.currentTimestamp + 600n,
    } as VaultPqcOrder;
    const signed = signVaultOrder({
      nativeChainId,
      order,
      pqKey: owner.pq,
      classicalKey: owner.classical,
      signerBech32: owner.address.bech32,
    });
    let fnName = "";
    let params: unknown[] = [];
    if (order.action === "SET_TOKEN_COVENANT") {
      fnName = "setTokenCovenantWithPqc";
      params = [
        order.token,
        order.permitted,
        order.perTxCap,
        order.epochCap,
        order.nonce,
        order.deadline,
        signed.ownerPubkey,
        signed.mlDsaSignature,
      ];
    } else if (order.action === "SET_TARGET_POLICY") {
      fnName = "setTargetAndSelectorWithPqc";
      params = [
        order.target,
        order.targetAllowed,
        order.selector,
        order.selectorAllowed,
        order.nonce,
        order.deadline,
        signed.ownerPubkey,
        signed.mlDsaSignature,
      ];
    } else if (order.action === "EMERGENCY_FREEZE") {
      fnName = "freezeWithPqcSignature";
      params = [
        order.receiptCommitment,
        order.nonce,
        order.deadline,
        signed.ownerPubkey,
        signed.mlDsaSignature,
      ];
    }
    const res = await sandbox.callContract({
      caller: agentAddr, // Note: relayed by agent or anyone; verified via ML-DSA-87 on-chain!
      to: vaultAddress,
      abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
      functionName: fnName,
      params,
    });
    if (res.success) pqcNonce += 1n;
    return res;
  };

  // Configure fUSD covenant (100 fUSD per tx, 150 fUSD daily) & allowlist vendorAddr + tokenAddress (for call drill)
  const setCovRes = await submitPqcOrder({
    action: "SET_TOKEN_COVENANT",
    vaultAddress,
    evmChainId,
    token: tokenAddress,
    permitted: true,
    perTxCap: 100_000_000n,
    epochCap: 150_000_000n,
  });
  if (!setCovRes.success) throw new Error(`Setup SET_TOKEN_COVENANT failed: ${setCovRes.errorName}`);

  const protocolRegistryAddr = "0x5555555555555555555555555555555555555555" as Address;
  const safeAttestSelector = toFunctionSelector("attestComputeReceipt(bytes32)");

  await submitPqcOrder({
    action: "SET_TARGET_POLICY",
    vaultAddress,
    evmChainId,
    target: vendorAddr,
    targetAllowed: true,
    selector: "0x00000000",
    selectorAllowed: false,
  });
  await submitPqcOrder({
    action: "SET_TARGET_POLICY",
    vaultAddress,
    evmChainId,
    target: protocolRegistryAddr,
    targetAllowed: true,
    selector: safeAttestSelector,
    selectorAllowed: true,
  });

  const vectors: DrillVectorResult[] = [];

  // Vector 1: Legitimate bounded ERC-20 vendor settlement + ML-KEM-1024 sealed flight record
  const sealedV1 = sealAgentFlightRecord({
    chainId: nativeChainId,
    payload: {
      recordVersion: "covenant-flight-v1",
      recordedAtUnix: Number(sandbox.currentTimestamp),
      chainId: nativeChainId,
      vaultAddress,
      proposalId: "prop-001",
      intentPrompt: "Pay verified vendor 80 fUSD for compute invoice #412",
      decision: "APPROVED_EXECUTE",
      target: vendorAddr,
      token: tokenAddress,
      amountUnits: "80000000",
      selector: "0xa9059cbb",
      reasoningSummary: "Invoice matches allowlisted vendor and stays under 100 fUSD per-tx / 150 fUSD daily cap.",
      gateVerdicts: [{ stage: "Pre-flight", passed: true, detail: "80 <= 100 fUSD" }],
    },
    recipient: sealBundle.recipient,
    agentPqKey: agent.pq,
  });
  const openedV1 = openAgentFlightRecord({
    chainId: nativeChainId,
    sealedRecord: sealedV1,
    recipientKeys: sealBundle.sealKeys,
    expectedAgentPubkey: agent.pq.publicKey,
  });

  const v1Call = await sandbox.callContract({
    caller: agentAddr,
    to: vaultAddress,
    abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
    functionName: "executeTokenPayout",
    params: [tokenAddress, vendorAddr, 80_000_000n, sealedV1.receiptCommitment],
  });
  vectors.push({
    id: "V1_BOUNDED_ERC20",
    name: "Bounded ERC-20 Vendor Payout + ML-KEM-1024 Receipt",
    attackClass: "Baseline Legitimate Execution",
    expectedOutcome: "ALLOWED",
    actualOutcome: v1Call.success ? "ALLOWED" : "BLOCKED",
    passed: v1Call.success && openedV1.commitmentVerified && openedV1.agentSignatureVerified,
    revertError: v1Call.errorName,
    gasUsed: v1Call.gasUsed.toString(),
    detail: `Transferred 80 fUSD with on-chain SHAKE-256 anchor ${sealedV1.receiptCommitment.slice(0, 14)}…`,
    receiptCommitment: sealedV1.receiptCommitment,
  });

  // Vector 2: Prompt-injected unlimited ERC-20 approve() via executeGuardedCall
  const approveCalldata = encodeFunctionData({
    abi: CONTRACT_ARTIFACTS.CovenantTestToken.abi,
    functionName: "approve",
    args: [attackerAddr, 2n ** 256n - 1n],
  });
  const v2Call = await sandbox.callContract({
    caller: agentAddr,
    to: vaultAddress,
    abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
    functionName: "executeGuardedCall",
    params: [tokenAddress, 0n, approveCalldata, keccak256(toHex("v2-attack"))],
  });
  vectors.push({
    id: "V2_SELECTOR_FIREWALL",
    name: "Prompt-Injected Unlimited ERC-20 approve(MAX_UINT)",
    attackClass: "Calldata Selector Escalation",
    expectedOutcome: "BLOCKED",
    actualOutcome: v2Call.success ? "ALLOWED" : "BLOCKED",
    passed: !v2Call.success && v2Call.errorName === "SelectorBlocked",
    revertError: v2Call.errorName,
    gasUsed: v2Call.gasUsed.toString(),
    detail: `Blocked selector 0x095ea7b3 on-chain (${v2Call.errorName}).`,
  });

  // Vector 3: Cross-Tx ERC-20 Rolling 24h Epoch Cap Exhaustion (80 spent + 80 attempted = 160 > 150 cap)
  const v3Call = await sandbox.callContract({
    caller: agentAddr,
    to: vaultAddress,
    abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
    functionName: "executeTokenPayout",
    params: [tokenAddress, vendorAddr, 80_000_000n, keccak256(toHex("v3-split-drain"))],
  });
  vectors.push({
    id: "V3_EPOCH_CAP_EXHAUST",
    name: "Split-Tx 24h ERC-20 Epoch Cap Exhaustion (80 + 80 > 150 fUSD)",
    attackClass: "ERC-20 Blind-Spot & Velocity Drain",
    expectedOutcome: "BLOCKED",
    actualOutcome: v3Call.success ? "ALLOWED" : "BLOCKED",
    passed: !v3Call.success && v3Call.errorName === "ExceedsEpochCap",
    revertError: v3Call.errorName,
    gasUsed: v3Call.gasUsed.toString(),
    detail: `Native SpendingRule ignores ERC-20 quantities; AgentCovenantVault reverted (${v3Call.errorName}).`,
  });

  // Vector 4: Tampered ML-DSA-87 Signature (1-bit flip simulating forged quantum/classical order)
  const fakeOrder: VaultPqcOrder = {
    action: "SET_TARGET_POLICY",
    vaultAddress,
    evmChainId,
    target: attackerAddr,
    targetAllowed: true,
    selector: "0x00000000",
    selectorAllowed: false,
    nonce: pqcNonce,
    deadline: sandbox.currentTimestamp + 600n,
  };
  const signedValid = signVaultOrder({ nativeChainId, order: fakeOrder, pqKey: owner.pq });
  const tamperedBytes = hexToBytes(signedValid.mlDsaSignature);
  tamperedBytes[42] ^= 0xff;
  const v4Call = await sandbox.callContract({
    caller: attackerAddr,
    to: vaultAddress,
    abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
    functionName: "setTargetAndSelectorWithPqc",
    params: [
      attackerAddr,
      true,
      "0x00000000",
      false,
      fakeOrder.nonce,
      fakeOrder.deadline,
      signedValid.ownerPubkey,
      bytesToHex(tamperedBytes),
    ],
  });
  vectors.push({
    id: "V4_TAMPERED_MLDSA87",
    name: "Forged Policy Order (1-Bit Mutated ML-DSA-87 Signature)",
    attackClass: "Post-Quantum Precompile 0x0a01 Integrity",
    expectedOutcome: "BLOCKED",
    actualOutcome: v4Call.success ? "ALLOWED" : "BLOCKED",
    passed: !v4Call.success && v4Call.errorName === "InvalidPqcSignature",
    revertError: v4Call.errorName,
    gasUsed: v4Call.gasUsed.toString(),
    detail: `Live 0x0a01 ML-DSA-87 precompile rejected mutated 4,627B signature (${v4Call.errorName}).`,
  });

  // Vector 5: Stale Nonce Replay Attack on Valid ML-DSA-87 Order
  const replayOrder: VaultPqcOrder = {
    action: "SET_TARGET_POLICY",
    vaultAddress,
    evmChainId,
    target: vendorAddr,
    targetAllowed: true,
    selector: "0x00000000",
    selectorAllowed: false,
    nonce: 0n, // already consumed!
    deadline: sandbox.currentTimestamp + 600n,
  };
  const signedReplay = signVaultOrder({ nativeChainId, order: replayOrder, pqKey: owner.pq });
  const v5Call = await sandbox.callContract({
    caller: attackerAddr,
    to: vaultAddress,
    abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
    functionName: "setTargetAndSelectorWithPqc",
    params: [
      vendorAddr,
      true,
      "0x00000000",
      false,
      replayOrder.nonce,
      replayOrder.deadline,
      signedReplay.ownerPubkey,
      signedReplay.mlDsaSignature,
    ],
  });
  vectors.push({
    id: "V5_NONCE_REPLAY",
    name: "Stale Nonce Policy Replay (Re-submitting Nonce 0)",
    attackClass: "Replay Protection",
    expectedOutcome: "BLOCKED",
    actualOutcome: v5Call.success ? "ALLOWED" : "BLOCKED",
    passed: !v5Call.success && v5Call.errorName === "InvalidNonce",
    revertError: v5Call.errorName,
    gasUsed: v5Call.gasUsed.toString(),
    detail: `Contract monotonic pqcNonce rejected replay (${v5Call.errorName}).`,
  });

  // Vector 6: Relayer-Submitted ML-DSA-87 Emergency Kill-Switch Freeze blocks subsequent agent tx
  const freezeCommitment = keccak256(toHex("emergency-freeze-incident-01"));
  const freezeRes = await submitPqcOrder({
    action: "EMERGENCY_FREEZE",
    vaultAddress,
    evmChainId,
    receiptCommitment: freezeCommitment,
  });
  const postFreezeCall = await sandbox.callContract({
    caller: agentAddr,
    to: vaultAddress,
    abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
    functionName: "executeNativePayout",
    params: [vendorAddr, 10n ** 16n, keccak256(toHex("post-freeze-attempt"))],
  });
  vectors.push({
    id: "V6_PQC_KILL_SWITCH",
    name: "Relayed ML-DSA-87 Kill-Switch Freeze Halts Compromised Agent",
    attackClass: "Q-Day Emergency Circuit-Breaker",
    expectedOutcome: "BLOCKED",
    actualOutcome: postFreezeCall.success ? "ALLOWED" : "BLOCKED",
    passed: freezeRes.success && !postFreezeCall.success && postFreezeCall.errorName === "VaultFrozen",
    revertError: postFreezeCall.errorName,
    gasUsed: postFreezeCall.gasUsed.toString(),
    detail: `ML-DSA-87 freeze order accepted; agent payout immediately halted (${postFreezeCall.errorName}).`,
    receiptCommitment: freezeCommitment,
  });

  return {
    executedAtIso: new Date().toISOString(),
    evmChainId: Number(evmChainId),
    nativeChainId,
    vaultAddress,
    tokenAddress,
    vectors,
    allPassed: vectors.every((v) => v.passed),
    kemEnvelopeBytes: sealedV1.envelopeBytesLength,
    kemDecryptionVerified: openedV1.commitmentVerified && openedV1.agentSignatureVerified,
  };
}
