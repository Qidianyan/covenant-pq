import {
  createEvmClient,
  evmWindowStatus,
  pqcVerify,
  pqcKeyStatus,
  rlConsensusParams,
  type ConsensusParams,
  type EvmWindow,
} from "@qorechain/evm";
import {
  fetchKemKey,
  fetchPqcStatus,
  fetchSpendingRules,
  fetchAuthNonce,
  type KemKeyResult,
  type PqcStatus,
} from "@qorechain/sdk";
import { mldsa } from "@qorechain/pqc";
import { toHex, type Address, type Hex } from "viem";

export const DIANA_DEFAULT_ENDPOINTS = {
  rest: "https://api-testnet.qore.host",
  rpc: "https://rpc-testnet.qore.host",
  evmRpc: "https://evm-testnet.qore.host",
  evmWs: "wss://evm-ws-testnet.qore.host",
} as const;

export const DIANA_BACKUP_ENDPOINTS = {
  rest: "https://api-testnet-2.qore.host",
  rpc: "https://rpc-testnet-2.qore.host",
  evmRpc: "https://evm-testnet-2.qore.host",
  evmWs: "wss://evm-ws-testnet-2.qore.host",
} as const;

export interface DianaLiveProbeResult {
  reachable: boolean;
  checkedAtIso: string;
  chainId: string;
  evmChainId: number;
  evmBlockNumber: bigint;
  activePrecompiles: string[];
  abstractAccountConfig: {
    enabled: boolean;
    maxSessionKeys: number;
    maxSpendingRules: number;
    defaultSessionTtl: string;
  } | null;
  livePrecompileVerify: {
    passed: boolean;
    tamperedRejected: boolean;
    latencyMs: number;
    pubkeyBytes: number;
    signatureBytes: number;
  };
  consensusParams: ConsensusParams | null;
  error?: string;
}

export interface DianaAccountTelemetry {
  bech32Address: string;
  uqorBalance: bigint;
  pqcStatus: PqcStatus;
  kemKey: KemKeyResult;
  evmWindow: EvmWindow;
  spendingRulesCount: number;
  authNonceSample?: bigint;
}

/**
 * Queries live QoreChain Diana testnet REST + EVM JSON-RPC and performs an authentic
 * live `eth_call` against `0x0000000000000000000000000000000000000a01` (`pqcVerify`)
 * with both a valid ML-DSA-87 signature and a 1-bit tampered signature.
 */
export async function probeDianaLive(
  endpoints: { rest: string; evmRpc: string } = DIANA_DEFAULT_ENDPOINTS,
): Promise<DianaLiveProbeResult> {
  const checkedAtIso = new Date().toISOString();
  try {
    const [evmParamsResp, aaResp, clientBundle] = await Promise.all([
      fetch(`${endpoints.rest}/cosmos/evm/vm/v1/params`),
      fetch(`${endpoints.rest}/qorechain/abstractaccount/v1/config`),
      createEvmClient({ endpoints: { evmRpc: endpoints.evmRpc } }),
    ]);

    const evmParamsJson = (await evmParamsResp.json()) as {
      params?: { active_static_precompiles?: string[] };
    };
    const aaJson = (await aaResp.json()) as {
      config?: {
        enabled?: boolean;
        max_session_keys?: number;
        max_spending_rules?: number;
        default_session_ttl?: string;
      };
    };

    const activePrecompiles = evmParamsJson.params?.active_static_precompiles ?? [];
    const evmChainId = await clientBundle.getChainId();
    const evmBlockNumber = await clientBundle.publicClient.getBlockNumber();

    // Generate a real ephemeral FIPS-204 ML-DSA-87 keypair and test live 0x...0a01 precompile
    const kp = mldsa.keygen();
    const msg = new TextEncoder().encode(`qorechain-msg-v1|qorechain-diana|probe:${checkedAtIso}`);
    const sig = mldsa.sign(kp.secretKey, msg);
    const tamperedSig = new Uint8Array(sig);
    tamperedSig[0] ^= 0x01;

    const t0 = performance.now();
    const validRes = await pqcVerify(clientBundle.publicClient, {
      pubkey: toHex(kp.publicKey) as Hex,
      signature: toHex(sig) as Hex,
      message: toHex(msg) as Hex,
    });
    const invalidRes = await pqcVerify(clientBundle.publicClient, {
      pubkey: toHex(kp.publicKey) as Hex,
      signature: toHex(tamperedSig) as Hex,
      message: toHex(msg) as Hex,
    });
    const latencyMs = Math.round(performance.now() - t0);

    let consensusParams: ConsensusParams | null = null;
    try {
      consensusParams = await rlConsensusParams(clientBundle.publicClient);
    } catch {
      consensusParams = null;
    }

    return {
      reachable: true,
      checkedAtIso,
      chainId: "qorechain-diana",
      evmChainId,
      evmBlockNumber,
      activePrecompiles,
      abstractAccountConfig: aaJson.config
        ? {
            enabled: Boolean(aaJson.config.enabled),
            maxSessionKeys: Number(aaJson.config.max_session_keys ?? 0),
            maxSpendingRules: Number(aaJson.config.max_spending_rules ?? 0),
            defaultSessionTtl: String(aaJson.config.default_session_ttl ?? "0"),
          }
        : null,
      livePrecompileVerify: {
        passed: validRes === true,
        tamperedRejected: invalidRes === false,
        latencyMs,
        pubkeyBytes: kp.publicKey.length,
        signatureBytes: sig.length,
      },
      consensusParams,
    };
  } catch (err) {
    return {
      reachable: false,
      checkedAtIso,
      chainId: "qorechain-diana",
      evmChainId: 9800,
      evmBlockNumber: 0n,
      activePrecompiles: [],
      abstractAccountConfig: null,
      livePrecompileVerify: {
        passed: false,
        tamperedRejected: false,
        latencyMs: 0,
        pubkeyBytes: 2592,
        signatureBytes: 4627,
      },
      consensusParams: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export async function inspectAccountOnDiana(args: {
  bech32Address: string;
  evmAddress?: Address;
  agentPubkeyHex?: string;
  endpoints?: { rest: string; evmRpc: string };
}): Promise<DianaAccountTelemetry> {
  const endpoints = args.endpoints ?? DIANA_DEFAULT_ENDPOINTS;
  const [balResp, pqcStatus, kemKey, evmWindow] = await Promise.all([
    fetch(`${endpoints.rest}/cosmos/bank/v1beta1/balances/${encodeURIComponent(args.bech32Address)}`).then(
      (r) => r.json() as Promise<{ balances?: Array<{ denom: string; amount: string }> }>,
    ),
    fetchPqcStatus({ rest: endpoints.rest, address: args.bech32Address }),
    fetchKemKey({ rest: endpoints.rest, address: args.bech32Address }),
    evmWindowStatus({ rest: endpoints.rest, address: args.bech32Address }),
  ]);

  let spendingRulesCount = 0;
  if (pqcStatus.registered || (balResp.balances?.length ?? 0) > 0) {
    const sr = await fetchSpendingRules({ rest: endpoints.rest, address: args.bech32Address }).catch(
      () => ({ rules: [], authenticatorRules: [] }),
    );
    spendingRulesCount = (sr.rules?.length ?? 0) + (sr.authenticatorRules?.length ?? 0);
  }

  let authNonceSample: bigint | undefined;
  if (args.agentPubkeyHex) {
    try {
      const nonceInfo = await fetchAuthNonce({
        rest: endpoints.rest,
        address: args.bech32Address,
        pubkey: args.agentPubkeyHex,
      });
      authNonceSample = nonceInfo.nonce;
    } catch {
      authNonceSample = undefined;
    }
  }

  // Cross-check on-chain EVM precompile pqcKeyStatus if evmAddress provided
  if (args.evmAddress) {
    try {
      const evmClient = await createEvmClient({ endpoints: { evmRpc: endpoints.evmRpc } });
      await pqcKeyStatus(evmClient.publicClient, args.evmAddress);
    } catch {
      // Non-fatal if node throttles or address unregistered
    }
  }

  const uqorStr =
    (balResp.balances ?? []).find((b: { denom: string; amount: string }) => b.denom === "uqor")
      ?.amount ?? "0";
  return {
    bech32Address: args.bech32Address,
    uqorBalance: BigInt(uqorStr),
    pqcStatus,
    kemKey,
    evmWindow,
    spendingRulesCount,
    authNonceSample,
  };
}
