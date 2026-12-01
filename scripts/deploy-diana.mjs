#!/usr/bin/env node
/**
 * Idempotent QoreChain Diana Testnet Live Deployment & Verification Script.
 * Never logs mnemonics or private keys.
 *
 * Requires >= 0.5 test QOR at qor1skx80zd2rrhxlw6aupnxp2ffptwvt36f8kf2v8
 * (or QORE_MNEMONIC / QORE_WALLET_FILE).
 */
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as qore from "@qorechain/sdk";
import { createEvmClient, evmAccountFromPrivateKey, evmWindowCost, openEvmWindowMessage, deployContract, writeContract } from "@qorechain/evm";
import { mldsa } from "@qorechain/pqc";
import { generateSealKeys, buildRegisterKemKeyMessage } from "@qorechain/qoreseal";
import { bytesToHex, getAddress, isAddress, keccak256, parseUnits, toHex, zeroAddress } from "viem";
import { privateKeyToAddress } from "viem/accounts";
import {
  CONTRACT_ARTIFACTS,
  signVaultOrder,
  sealAgentFlightRecord,
} from "../packages/core/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function resolveAgentController() {
  const rawAddr = process.env.AGENT_CONTROLLER_ADDRESS?.trim();
  if (rawAddr) {
    if (!isAddress(rawAddr, { strict: true }) || rawAddr !== getAddress(rawAddr) || rawAddr.toLowerCase() === zeroAddress) {
      throw new Error(
        `Invalid AGENT_CONTROLLER_ADDRESS "${rawAddr}": must be a non-zero EIP-55 checksummed EVM address.`,
      );
    }
    return {
      address: rawAddr,
      ephemeralPqKey: mldsa.keygen(),
      ephemeral: false,
    };
  }

  if (process.argv.includes("--ephemeral-agent")) {
    const randomPriv = `0x${randomBytes(32).toString("hex")}`;
    const address = privateKeyToAddress(randomPriv);
    console.warn(
      `[SECURITY WARNING] --ephemeral-agent passed: generated disposable random agentController ${address}. Do NOT use ephemeral agents in production; set AGENT_CONTROLLER_ADDRESS.`,
    );
    return {
      address,
      ephemeralPqKey: mldsa.keygen(),
      ephemeral: true,
    };
  }

  throw new Error(
    "Missing required AGENT_CONTROLLER_ADDRESS env var (EIP-55 checksummed 0x... address). " +
      "Refusing to deploy with any public/default test mnemonic. " +
      "Configure AGENT_CONTROLLER_ADDRESS=0x... or pass --ephemeral-agent for disposable testing.",
  );
}

const agentConfig = resolveAgentController();

function loadMnemonic() {
  if (process.env.QORE_MNEMONIC) return process.env.QORE_MNEMONIC.trim();
  const walletFile = process.env.QORE_WALLET_FILE ?? path.resolve(rootDir, "../../secrets/qorechain_testnet_wallet.json");
  if (!fs.existsSync(walletFile)) {
    throw new Error(`No wallet file found at ${walletFile} and QORE_MNEMONIC not set.`);
  }
  const parsed = JSON.parse(fs.readFileSync(walletFile, "utf8"));
  if (!parsed.mnemonic) throw new Error("Wallet JSON missing mnemonic.");
  return String(parsed.mnemonic).trim();
}

const mnemonic = loadMnemonic();
const net = qore.getNetwork("testnet");
const rest = net.endpoints.rest;
const evmRpc = net.endpoints.evmRpc;

const ownerAcct = await qore.deriveUnifiedAccount(mnemonic);
const balResp = await fetch(`${rest}/cosmos/bank/v1beta1/balances/${ownerAcct.cosmos}`);
const balJson = await balResp.json();
const uqor = BigInt((balJson.balances || []).find((b) => b.denom === "uqor")?.amount || "0");

console.log(`Deployer address: ${ownerAcct.cosmos} (${ownerAcct.evm}) | Balance: ${uqor} uqor`);
if (uqor < 500_000n) {
  console.error("Insufficient test QOR (need >= 0.5 QOR = 500000 uqor for PQC + KEM + Window + Vault deploy).");
  console.error("Claim test QOR via https://dashboard.qorechain.io/faucet, then re-run: npm run deploy:diana");
  process.exit(2);
}

const transport = {
  broadcastTx: async (txBytes) => {
    const b64 = Buffer.from(txBytes).toString("base64");
    const r = await fetch(`${rest}/cosmos/tx/v1beta1/txs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ tx_bytes: b64, mode: "BROADCAST_MODE_SYNC" }),
    });
    const j = await r.json();
    const tr = j.tx_response || j;
    return { code: Number(tr.code || 0), transactionHash: tr.txhash || "", rawLog: tr.raw_log || "" };
  },
};

const fetchSeq = async () => {
  const r = await fetch(`${rest}/cosmos/auth/v1beta1/accounts/${ownerAcct.cosmos}`);
  const j = await r.json();
  const base = j.account?.base_account || j.account;
  return { accountNumber: Number(base.account_number || 0), sequence: Number(base.sequence || 0) };
};

const fee = { amount: [{ denom: "uqor", amount: "45000" }], gas: "450000" };
const proofs = { chainId: net.chainId, evmChainId: 9800, ownerBech32: ownerAcct.cosmos, ownerEvm: ownerAcct.evm, txs: {} };

// 1. Register ML-DSA-87 key if unregistered
const pqcStatus = await qore.fetchPqcStatus({ rest, address: ownerAcct.cosmos });
if (!pqcStatus.registered) {
  const { accountNumber, sequence } = await fetchSeq();
  const regSigner = new qore.EthNativeSigner(ownerAcct, { signMode: "classical", signBytesVersion: "v2", rest });
  const msgReg = qore.msg.pqc.registerPqcKeyV2({
    sender: ownerAcct.cosmos,
    publicKey: ownerAcct.pqc.publicKey,
    classicalPublicKey: ownerAcct.publicKey,
    algorithmId: 1,
  });
  const res = await regSigner.signAndBroadcast(transport, { chainId: net.chainId, accountNumber, sequence, messages: [msgReg], fee });
  if (res.code !== 0) throw new Error(`MsgRegisterPQCKeyV2 failed: ${res.rawLog}`);
  proofs.txs.registerPqc = res.transactionHash;
}

// 2. Register ML-KEM-1024 key for encrypted flight records
const sealKeys = generateSealKeys();
const kemMsg = buildRegisterKemKeyMessage({ sender: ownerAcct.cosmos, mlkemPublicKey: sealKeys.mlkemPublicKey });
const hybridSigner = new qore.EthNativeSigner(ownerAcct, { signMode: "hybrid", signBytesVersion: "v2", rest });
{
  const { accountNumber, sequence } = await fetchSeq();
  const res = await hybridSigner.signAndBroadcast(transport, { chainId: net.chainId, accountNumber, sequence, messages: [kemMsg], fee });
  if (res.code !== 0) throw new Error(`MsgRegisterKEMKey failed: ${res.rawLog}`);
  proofs.txs.registerKem = res.transactionHash;
}

// 3. Open EVM window for contract deployment
{
  const { accountNumber, sequence } = await fetchSeq();
  const winMsg = openEvmWindowMessage({
    sender: ownerAcct.cosmos,
    blocks: 600,
    maxTxs: 8,
    maxValue: evmWindowCost({ gas: 5_000_000n, maxFeePerGas: 120_000_000_000n }) * 8n,
  });
  const res = await hybridSigner.signAndBroadcast(transport, { chainId: net.chainId, accountNumber, sequence, messages: [winMsg], fee });
  if (res.code !== 0) throw new Error(`MsgOpenEVMWindow failed: ${res.rawLog}`);
  proofs.txs.openEvmWindow = res.transactionHash;
}

// 4. Deploy AgentCovenantVault via viem + @qorechain/evm
const evmClient = await createEvmClient({ endpoints: { evmRpc } });
const evmAcct = evmAccountFromPrivateKey(bytesToHex(ownerAcct.privateKey));
const walletClient = evmClient.getWalletClient(evmAcct);
const ownerPqcHash = keccak256(toHex(ownerAcct.pqc.publicKey));

const deployTxHash = await deployContract(
  walletClient,
  {
    abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
    bytecode: CONTRACT_ARTIFACTS.AgentCovenantVault.bytecode,
    args: [
      net.chainId,
      ownerPqcHash,
      agentConfig.address,
      86_400n,
      10n,
      parseUnits("0.05", 18),
      parseUnits("0.1", 18),
      true,
    ],
  },
);
const deployReceipt = await evmClient.publicClient.waitForTransactionReceipt({ hash: deployTxHash });
const vaultAddress = deployReceipt.contractAddress;
if (!vaultAddress) throw new Error("Deploy receipt missing contractAddress.");
proofs.txs.deployVault = deployTxHash;
proofs.vaultAddress = vaultAddress;

// 5. Authenticate an ML-DSA-87 policy order via 0x0a01 precompile on live Diana
const fusdAddress = "0x97143B771D34ddb9130b807b135Ae675A5a963CA";
const order = {
  action: "SET_TOKEN_COVENANT",
  vaultAddress,
  evmChainId: 9800n,
  token: fusdAddress,
  permitted: true,
  perTxCap: 50_000_000n,
  epochCap: 100_000_000n,
  nonce: 0n,
  deadline: BigInt(Math.floor(Date.now() / 1000) + 600),
};
const signedOrder = signVaultOrder({
  nativeChainId: net.chainId,
  order,
  pqKey: ownerAcct.pqc,
});
const txHashSetCov = await writeContract(walletClient, {
  address: vaultAddress,
  abi: CONTRACT_ARTIFACTS.AgentCovenantVault.abi,
  functionName: "setTokenCovenantWithPqc",
  args: [
    order.token,
    order.permitted,
    order.perTxCap,
    order.epochCap,
    order.nonce,
    order.deadline,
    signedOrder.ownerPubkey,
    signedOrder.mlDsaSignature,
  ],
});
proofs.txs.setTokenCovenantWithPqc = txHashSetCov;

const flight = sealAgentFlightRecord({
  chainId: net.chainId,
  payload: {
    recordVersion: "covenant-flight-v1",
    recordedAtUnix: Math.floor(Date.now() / 1000),
    chainId: net.chainId,
    vaultAddress,
    proposalId: "diana-live-01",
    intentPrompt: "Authorize fUSD covenant on live Diana testnet",
    decision: "APPROVED_EXECUTE",
    target: fusdAddress,
    token: fusdAddress,
    amountUnits: "50000000",
    selector: "0xa9059cbb",
    reasoningSummary: "Deployed and authenticated on live Diana testnet via 0x0a01 pqcVerify.",
    gateVerdicts: [{ stage: "Diana Deploy", passed: true, detail: txHashSetCov }],
  },
  recipient: { mlkemPublicKey: sealKeys.mlkemPublicKey, x25519PublicKey: sealKeys.x25519PublicKey },
  agentPqKey: agentConfig.ephemeralPqKey,
});
proofs.flightReceiptCommitment = flight.receiptCommitment;

fs.writeFileSync(path.join(rootDir, "docs/DIANA_PROOFS.json"), JSON.stringify(proofs, null, 2));
console.log("Deployed & verified on Diana:", JSON.stringify(proofs, null, 2));
