import { encodeAbiParameters, hexToBytes, keccak256, toHex, type Address, type Hex } from "viem";
import { mldsa, hybridSignBytes, signBytesVersionForApplied, SIGN_BYTES_V2_UPGRADES } from "@qorechain/pqc";
import {
  messagePqSignBytes,
  pqSign,
  pqVerify,
  signMessage,
  verifyMessage,
  deriveCanonicalPqKey,
  deriveClassicalKey,
  addressFromPublicKey,
  type ClassicalKey,
  type MessageSignature,
  type PqKeyPair,
} from "@qorechain/qoresign";

export type VaultActionLabel =
  | "SET_TOKEN_COVENANT"
  | "SET_TARGET_POLICY"
  | "UPDATE_AGENT_LEASE"
  | "ROTATE_OWNER_PQC_KEY"
  | "EMERGENCY_FREEZE"
  | "UNFREEZE_VAULT";

export interface SetTokenCovenantOrder {
  action: "SET_TOKEN_COVENANT";
  vaultAddress: Address;
  evmChainId: bigint;
  token: Address;
  permitted: boolean;
  perTxCap: bigint;
  epochCap: bigint;
  nonce: bigint;
  deadline: bigint;
}

export interface SetTargetPolicyOrder {
  action: "SET_TARGET_POLICY";
  vaultAddress: Address;
  evmChainId: bigint;
  target: Address;
  targetAllowed: boolean;
  selector: Hex; // bytes4, e.g. "0x00000000"
  selectorAllowed: boolean;
  nonce: bigint;
  deadline: bigint;
}

export interface UpdateAgentLeaseOrder {
  action: "UPDATE_AGENT_LEASE";
  vaultAddress: Address;
  evmChainId: bigint;
  newAgentController: Address;
  leaseSeconds: bigint;
  newMaxTxPerEpoch: bigint;
  nonce: bigint;
  deadline: bigint;
}

export interface RotateOwnerPqcKeyOrder {
  action: "ROTATE_OWNER_PQC_KEY";
  vaultAddress: Address;
  evmChainId: bigint;
  newPqcPubkey: Hex;
  scheme: number;
  nonce: bigint;
  deadline: bigint;
}

export interface EmergencyFreezeOrder {
  action: "EMERGENCY_FREEZE";
  vaultAddress: Address;
  evmChainId: bigint;
  receiptCommitment: Hex;
  nonce: bigint;
  deadline: bigint;
}

export interface UnfreezeVaultOrder {
  action: "UNFREEZE_VAULT";
  vaultAddress: Address;
  evmChainId: bigint;
  nonce: bigint;
  deadline: bigint;
}

export type VaultPqcOrder =
  | SetTokenCovenantOrder
  | SetTargetPolicyOrder
  | UpdateAgentLeaseOrder
  | RotateOwnerPqcKeyOrder
  | EmergencyFreezeOrder
  | UnfreezeVaultOrder;

export interface SignedVaultOrder {
  order: VaultPqcOrder;
  digest: Hex;
  commandPayload: string;
  qoreMessageBytes: Uint8Array;
  mlDsaSignature: Hex;
  ownerPubkey: Hex;
  qoreSignEnvelope?: MessageSignature;
}

/**
 * Matches AgentCovenantVault.sol's keccak256(abi.encode(...)) digest calculation byte-for-byte.
 */
export function computeVaultOrderDigest(order: VaultPqcOrder): Hex {
  switch (order.action) {
    case "SET_TOKEN_COVENANT":
      return keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint256" },
            { type: "address" },
            { type: "bool" },
            { type: "uint256" },
            { type: "uint256" },
            { type: "uint256" },
            { type: "uint256" },
          ],
          [
            order.action,
            order.vaultAddress,
            order.evmChainId,
            order.token,
            order.permitted,
            order.perTxCap,
            order.epochCap,
            order.nonce,
            order.deadline,
          ],
        ),
      );
    case "SET_TARGET_POLICY":
      return keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint256" },
            { type: "address" },
            { type: "bool" },
            { type: "bytes4" },
            { type: "bool" },
            { type: "uint256" },
            { type: "uint256" },
          ],
          [
            order.action,
            order.vaultAddress,
            order.evmChainId,
            order.target,
            order.targetAllowed,
            order.selector,
            order.selectorAllowed,
            order.nonce,
            order.deadline,
          ],
        ),
      );
    case "UPDATE_AGENT_LEASE":
      return keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint256" },
            { type: "address" },
            { type: "uint256" },
            { type: "uint256" },
            { type: "uint256" },
            { type: "uint256" },
          ],
          [
            order.action,
            order.vaultAddress,
            order.evmChainId,
            order.newAgentController,
            order.leaseSeconds,
            order.newMaxTxPerEpoch,
            order.nonce,
            order.deadline,
          ],
        ),
      );
    case "ROTATE_OWNER_PQC_KEY":
      return keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint256" },
            { type: "bytes32" },
            { type: "uint8" },
            { type: "uint256" },
            { type: "uint256" },
          ],
          [
            order.action,
            order.vaultAddress,
            order.evmChainId,
            keccak256(order.newPqcPubkey),
            order.scheme,
            order.nonce,
            order.deadline,
          ],
        ),
      );
    case "EMERGENCY_FREEZE":
      return keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint256" },
            { type: "bytes32" },
            { type: "uint256" },
            { type: "uint256" },
          ],
          [
            order.action,
            order.vaultAddress,
            order.evmChainId,
            order.receiptCommitment,
            order.nonce,
            order.deadline,
          ],
        ),
      );
    case "UNFREEZE_VAULT":
      return keccak256(
        encodeAbiParameters(
          [
            { type: "string" },
            { type: "address" },
            { type: "uint256" },
            { type: "uint256" },
            { type: "uint256" },
          ],
          [order.action, order.vaultAddress, order.evmChainId, order.nonce, order.deadline],
        ),
      );
  }
}

/**
 * Matches AgentCovenantVault.buildAuthenticatedMessage() and QoreX signArbitrary format:
 * "qorechain-msg-v1|<nativeChainId>|CovenantPQ v1|<ACTION>|vault=0x...|digest=0x..."
 */
export function buildVaultCommandPayload(
  action: VaultActionLabel,
  vaultAddress: Address,
  digest: Hex,
): string {
  return `CovenantPQ v1|${action}|vault=${vaultAddress.toLowerCase()}|digest=${digest.toLowerCase()}`;
}

export function signVaultOrder(args: {
  nativeChainId: string;
  order: VaultPqcOrder;
  pqKey: Pick<PqKeyPair, "publicKey" | "secretKey">;
  classicalKey?: ClassicalKey;
  signerBech32?: string;
}): SignedVaultOrder {
  const digest = computeVaultOrderDigest(args.order);
  const commandPayload = buildVaultCommandPayload(args.order.action, args.order.vaultAddress, digest);
  const qoreMessageBytes = messagePqSignBytes(args.nativeChainId, commandPayload);
  const sig = pqSign(args.pqKey.secretKey, qoreMessageBytes);

  let qoreSignEnvelope: MessageSignature | undefined;
  if (args.classicalKey && args.signerBech32) {
    qoreSignEnvelope = signMessage({
      chainId: args.nativeChainId,
      signer: args.signerBech32,
      data: commandPayload,
      classicalKey: args.classicalKey,
      pqKey: args.pqKey,
    });
  }

  return {
    order: args.order,
    digest,
    commandPayload,
    qoreMessageBytes,
    mlDsaSignature: toHex(sig),
    ownerPubkey: toHex(args.pqKey.publicKey),
    qoreSignEnvelope,
  };
}

export function verifySignedVaultOrder(args: {
  nativeChainId: string;
  signed: SignedVaultOrder;
  expectedOwnerPubkey?: Uint8Array;
  signerBech32?: string;
}): { mlDsaValid: boolean; hybridEnvelopeValid: boolean; reason?: string } {
  const expectedDigest = computeVaultOrderDigest(args.signed.order);
  if (expectedDigest.toLowerCase() !== args.signed.digest.toLowerCase()) {
    return { mlDsaValid: false, hybridEnvelopeValid: false, reason: "Digest mismatch for order parameters." };
  }

  const expectedPayload = buildVaultCommandPayload(
    args.signed.order.action,
    args.signed.order.vaultAddress,
    expectedDigest,
  );
  if (expectedPayload !== args.signed.commandPayload) {
    return { mlDsaValid: false, hybridEnvelopeValid: false, reason: "Canonical payload mismatch." };
  }

  const pkBytes =
    args.expectedOwnerPubkey ?? hexToBytes((args.signed.ownerPubkey.startsWith("0x") ? args.signed.ownerPubkey : `0x${args.signed.ownerPubkey}`) as Hex);
  const sigBytes = hexToBytes((args.signed.mlDsaSignature.startsWith("0x") ? args.signed.mlDsaSignature : `0x${args.signed.mlDsaSignature}`) as Hex);
  const msgBytes = messagePqSignBytes(args.nativeChainId, expectedPayload);

  const mlDsaValid = pqVerify(pkBytes, msgBytes, sigBytes) && mldsa.verify(pkBytes, msgBytes, sigBytes);
  if (!mlDsaValid) {
    return { mlDsaValid: false, hybridEnvelopeValid: false, reason: "ML-DSA-87 signature verification failed." };
  }

  let hybridEnvelopeValid = false;
  if (args.signed.qoreSignEnvelope && args.signerBech32) {
    try {
      verifyMessage({
        chainId: args.nativeChainId,
        signer: args.signerBech32,
        data: expectedPayload,
        signature: args.signed.qoreSignEnvelope,
        pqPublicKey: pkBytes,
        requirePq: true,
      });
      hybridEnvelopeValid = true;
    } catch (err) {
      return {
        mlDsaValid: true,
        hybridEnvelopeValid: false,
        reason: err instanceof Error ? err.message : String(err),
      };
    }
  }

  return { mlDsaValid: true, hybridEnvelopeValid };
}

/**
 * Verifies hybrid sign-bytes anti-downgrade posture across QoreChain upgrades (v3.1.98 / v3.2.0).
 */
export function verifyAntiDowngradeEnvelope(args: {
  chainId: string;
  appliedUpgrades: Record<string, number>;
  body0: Uint8Array;
  authInfo: Uint8Array;
  pqPublicKey: Uint8Array;
  pqSignature: Uint8Array;
}): {
  requiredVersion: "v1" | "v2";
  v2Verified: boolean;
  v1RejectedAsDowngrade: boolean;
} {
  const requiredVersion = signBytesVersionForApplied(args.chainId, args.appliedUpgrades);
  const v2Bytes = hybridSignBytes("v2", args.chainId, args.body0, args.authInfo);
  const v1Bytes = hybridSignBytes("v1", args.chainId, args.body0, args.authInfo);

  const v2Verified = mldsa.verify(args.pqPublicKey, v2Bytes, args.pqSignature);
  const v1MatchesSig = mldsa.verify(args.pqPublicKey, v1Bytes, args.pqSignature);

  return {
    requiredVersion,
    v2Verified,
    v1RejectedAsDowngrade: requiredVersion === "v2" && !v1MatchesSig,
  };
}

/**
 * Generates an ephemeral browser/test identity using real QoreSign canonical key derivation.
 */
export function createEphemeralQoreIdentity(seedWords: string) {
  const classical = deriveClassicalKey({ mnemonic: seedWords, type: "eth_secp256k1" });
  const address = addressFromPublicKey(classical.publicKey, "eth_secp256k1");
  const pq = deriveCanonicalPqKey({ mnemonic: seedWords, address: address.bech32 });
  return {
    address,
    classical,
    pq,
    pqcKeyHash: keccak256(toHex(pq.publicKey)),
    upgradePlanNames: SIGN_BYTES_V2_UPGRADES,
  };
}
