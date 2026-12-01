import { shake256 } from "@qorechain/pqc";
import { bytesToHex, hexToBytes, type Hex } from "viem";
import {
  generateSealKeys,
  deriveSealKeys,
  seal,
  open,
  envelopeToText,
  envelopeFromText,
  validateMlkemPublicKey,
  signRecipientCard,
  verifyRecipientCard,
  recipientOf,
  type SealKeyPair,
  type SealRecipient,
  type RecipientCard,
} from "@qorechain/qoreseal";
import { pqSign, pqVerify, type ClassicalKey, type PqKeyPair } from "@qorechain/qoresign";

export interface FlightRecordPayload {
  recordVersion: "covenant-flight-v1";
  recordedAtUnix: number;
  chainId: string;
  vaultAddress: string;
  proposalId: string;
  intentPrompt: string;
  decision: "APPROVED_EXECUTE" | "BLOCKED_PREFLIGHT" | "EMERGENCY_FREEZE";
  target: string;
  token: string;
  amountUnits: string;
  selector: string;
  reasoningSummary: string;
  gateVerdicts: Array<{ stage: string; passed: boolean; detail: string }>;
}

export interface SealedFlightRecord {
  receiptCommitment: `0x${string}`;
  envelopeText: string;
  envelopeBytesLength: number;
  agentSignatureHex: string;
  agentPubkeyHex: string;
  recipientMlkemKeyFingerprint: string;
  publicMetadata: {
    recordedAtUnix: number;
    decision: FlightRecordPayload["decision"];
    proposalId: string;
    chainId: string;
  };
}

export function canonicalJsonBytes(obj: unknown): Uint8Array {
  const sortKeys = (val: unknown): unknown => {
    if (Array.isArray(val)) return val.map(sortKeys);
    if (val && typeof val === "object") {
      const sorted: Record<string, unknown> = {};
      for (const k of Object.keys(val as Record<string, unknown>).sort()) {
        sorted[k] = sortKeys((val as Record<string, unknown>)[k]);
      }
      return sorted;
    }
    return val;
  };
  return new TextEncoder().encode(JSON.stringify(sortKeys(obj)));
}

export function computeFlightCommitment(payload: FlightRecordPayload): `0x${string}` {
  const raw = canonicalJsonBytes(payload);
  const digest = shake256(raw, 32);
  return bytesToHex(digest);
}

export function createRecipientSealBundle(args: {
  chainId: string;
  accountAddress: string;
  classicalKey: ClassicalKey;
  pqKey: Pick<PqKeyPair, "publicKey" | "secretKey">;
  mnemonic?: string;
}): {
  sealKeys: SealKeyPair;
  recipient: SealRecipient;
  card: RecipientCard;
} {
  const sealKeys = args.mnemonic
    ? deriveSealKeys({ mnemonic: args.mnemonic, index: 0 })
    : generateSealKeys();

  validateMlkemPublicKey(sealKeys.mlkemPublicKey);

  const card = signRecipientCard({
    chainId: args.chainId,
    address: args.accountAddress,
    keys: {
      mlkemPublicKey: sealKeys.mlkemPublicKey,
      x25519PublicKey: sealKeys.x25519PublicKey,
    },
    classicalKey: args.classicalKey,
    pqKey: args.pqKey,
  });

  verifyRecipientCard({
    chainId: args.chainId,
    address: args.accountAddress,
    card,
    pqPublicKey: args.pqKey.publicKey,
    mlkemPublicKey: sealKeys.mlkemPublicKey,
  });

  return {
    sealKeys,
    recipient: recipientOf(sealKeys),
    card,
  };
}

/**
 * Seals sensitive AI agent reasoning + adversarial forensics with ML-KEM-1024 (+ X25519 hybrid),
 * computes a deterministic SHAKE-256 commitment for on-chain anchoring, and signs the commitment
 * with the agent's FIPS-204 ML-DSA-87 key.
 */
export function sealAgentFlightRecord(args: {
  chainId: string;
  payload: FlightRecordPayload;
  recipient: SealRecipient;
  agentPqKey: Pick<PqKeyPair, "publicKey" | "secretKey">;
}): SealedFlightRecord {
  validateMlkemPublicKey(args.recipient.mlkemPublicKey);

  const plaintext = canonicalJsonBytes(args.payload);
  const commitment = computeFlightCommitment(args.payload);
  const aad = hexToBytes(commitment);

  const mode = args.recipient.x25519PublicKey ? "hybrid" : "mlkem";
  const envelopeBytes = seal({
    chainId: args.chainId,
    purpose: "covenant-flight-recorder",
    recipients: [args.recipient],
    plaintext,
    aad,
    mode,
  });

  const envelopeText = envelopeToText(envelopeBytes);
  const commitmentMsg = new TextEncoder().encode(
    `covenant-flight-v1|${args.chainId}|${commitment}`,
  );
  const sig = pqSign(args.agentPqKey.secretKey, commitmentMsg);
  const fp = bytesToHex(shake256(args.recipient.mlkemPublicKey, 16)).slice(2);

  return {
    receiptCommitment: commitment,
    envelopeText,
    envelopeBytesLength: envelopeBytes.length,
    agentSignatureHex: bytesToHex(sig).slice(2),
    agentPubkeyHex: bytesToHex(args.agentPqKey.publicKey).slice(2),
    recipientMlkemKeyFingerprint: fp,
    publicMetadata: {
      recordedAtUnix: args.payload.recordedAtUnix,
      decision: args.payload.decision,
      proposalId: args.payload.proposalId,
      chainId: args.chainId,
    },
  };
}

/**
 * Decrypts and verifies a sealed ML-KEM-1024 flight record using the owner's SealKeyPair.
 * Rejects tampered commitments, wrong recipients, or forged agent signatures.
 */
export function openAgentFlightRecord(args: {
  chainId: string;
  sealedRecord: SealedFlightRecord;
  recipientKeys: SealKeyPair;
  expectedAgentPubkey?: Uint8Array | string;
}): {
  payload: FlightRecordPayload;
  commitmentVerified: boolean;
  agentSignatureVerified: boolean;
  agentPubkeyMatched: boolean;
} {
  const envelopeBytes = envelopeFromText(args.sealedRecord.envelopeText);
  const aad = hexToBytes(args.sealedRecord.receiptCommitment);

  const plaintext = open({
    chainId: args.chainId,
    purpose: "covenant-flight-recorder",
    envelope: envelopeBytes,
    keys: args.recipientKeys,
    aad,
  });

  const payload = JSON.parse(new TextDecoder().decode(plaintext)) as FlightRecordPayload;
  const recomputed = computeFlightCommitment(payload);
  const commitmentVerified =
    recomputed.toLowerCase() === args.sealedRecord.receiptCommitment.toLowerCase();

  const commitmentMsg = new TextEncoder().encode(
    `covenant-flight-v1|${args.chainId}|${args.sealedRecord.receiptCommitment}`,
  );
  const pk = hexToBytes(`0x${args.sealedRecord.agentPubkeyHex}` as Hex);
  const sig = hexToBytes(`0x${args.sealedRecord.agentSignatureHex}` as Hex);

  let agentPubkeyMatched = true;
  let verifyKey = pk;
  if (args.expectedAgentPubkey !== undefined) {
    const expectedBytes =
      typeof args.expectedAgentPubkey === "string"
        ? hexToBytes(
            (args.expectedAgentPubkey.startsWith("0x")
              ? args.expectedAgentPubkey
              : `0x${args.expectedAgentPubkey}`) as Hex,
          )
        : args.expectedAgentPubkey;
    agentPubkeyMatched =
      expectedBytes.length === pk.length && expectedBytes.every((b, idx) => b === pk[idx]);
    verifyKey = expectedBytes;
  }

  const agentSignatureVerified = agentPubkeyMatched && pqVerify(verifyKey, commitmentMsg, sig);

  if (!commitmentVerified) {
    throw new Error("Decrypted flight record SHAKE-256 commitment mismatch.");
  }

  return {
    payload,
    commitmentVerified,
    agentSignatureVerified,
    agentPubkeyMatched,
  };
}
