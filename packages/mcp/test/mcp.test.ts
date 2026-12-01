import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createEphemeralQoreIdentity, signVaultOrder } from "@covenant-pq/core";
import { assertNoSecretInputs, createCovenantMcpServer } from "../src/server.js";

describe("CovenantPQ MCP Server (InMemoryTransport)", () => {
  it("lists all 6 tools and executes policy audit + intent evaluation + EVM drill end-to-end", async () => {
    const server = createCovenantMcpServer();
    const client = new Client({ name: "covenant-test-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const listRes = await client.listTools();
    expect(listRes.tools.map((t) => t.name).sort()).toEqual([
      "audit_covenant_policy",
      "evaluate_agent_intent",
      "probe_qorechain_diana",
      "run_adversarial_evm_drill",
      "seal_flight_record",
      "verify_authenticated_order",
    ]);

    const auditOut = await client.callTool({
      name: "audit_covenant_policy",
      arguments: {
        chainId: "qorechain-diana",
        ownerAddress: "qor1skx80zd2rrhxlw6aupnxp2ffptwvt36f8kf2v8",
        agentAddress: "0x2222222222222222222222222222222222222222",
        vaultAddress: "0x4444444444444444444444444444444444444444",
        leaseSeconds: 86400,
        windowBlocks: 600,
        maxTxsPerWindow: 5,
        nativePerTxUqor: "100000",
        nativeDailyUqor: "400000",
        allowedTargets: ["0x3333333333333333333333333333333333333333"],
        spendingRules: [{ id: "disabled", enabled: false, perTxLimit: "100" }],
        permissions: ["evm"],
      },
    });
    const auditJson = JSON.parse((auditOut.content as Array<{ text: string }>)[0].text);
    expect(auditJson.safeToDeploy).toBe(false);
    expect(auditJson.findings.some((f: { code: string }) => f.code === "DISABLED_RULE_TRAP")).toBe(true);

    const evalOut = await client.callTool({
      name: "evaluate_agent_intent",
      arguments: {
        intentText: "Pay 40 fUSD to 0x3333333333333333333333333333333333333333 for compute invoice",
      },
    });
    const evalJson = JSON.parse((evalOut.content as Array<{ text: string }>)[0].text);
    expect(evalJson.evaluation.approved).toBe(true);
    expect(evalJson.evaluation.sealedRecord.receiptCommitment).toMatch(/^0x[0-9a-f]{64}$/);

    // Legitimate verify_authenticated_order with 64-hex digest + commandPayload must pass without false positives
    const owner = createEphemeralQoreIdentity(
      "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    );
    const signedOrder = signVaultOrder({
      nativeChainId: "qorechain-diana",
      order: {
        action: "EMERGENCY_FREEZE",
        vaultAddress: "0x4444444444444444444444444444444444444444",
        evmChainId: 9800n,
        receiptCommitment: ("0x" + "ab".repeat(32)) as `0x${string}`,
        nonce: 0n,
        deadline: 2_000_000_000n,
      },
      pqKey: owner.pq,
      classicalKey: owner.classical,
      signerBech32: owner.address.bech32,
    });
    const verifyOut = await client.callTool({
      name: "verify_authenticated_order",
      arguments: {
        nativeChainId: "qorechain-diana",
        signedOrderJson: JSON.stringify(signedOrder, (_k, v) =>
          typeof v === "bigint" ? v.toString() : v,
        ),
        signerBech32: owner.address.bech32,
      },
    });
    const verifyJson = JSON.parse((verifyOut.content as Array<{ text: string }>)[0].text);
    expect(verifyJson.mlDsaValid).toBe(true);
    expect(verifyJson.hybridEnvelopeValid).toBe(true);

    const drillOut = await client.callTool({
      name: "run_adversarial_evm_drill",
      arguments: {},
    });
    const drillJson = JSON.parse((drillOut.content as Array<{ text: string }>)[0].text);
    expect(drillJson.allPassed).toBe(true);
    expect(drillJson.vectors).toHaveLength(6);

    await client.close();
  });

  it("strictly refuses mnemonic phrases, privateKey fields, and PEM strings", () => {
    expect(() =>
      assertNoSecretInputs({
        mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      }),
    ).toThrow(/SecretInputRefusedError/);
    expect(() => assertNoSecretInputs({ privateKey: "0x" + "11".repeat(32) })).toThrow(
      /SecretInputRefusedError/,
    );
    expect(() =>
      assertNoSecretInputs({
        note: "legal winner thank year wave sausage worth useful legal winner thank yellow",
      }),
    ).toThrow(/SecretInputRefusedError/);
    // Normal 12-word English sentence (not BIP-39) must NOT trigger false positive
    expect(() =>
      assertNoSecretInputs({
        reasoningSummary:
          "Approved compute invoice payout under active daily covenant spending policy limits",
      }),
    ).not.toThrow();
  });

  it("PoC4: blocks 15/18/21-word mnemonics, mixed-case mnemonics, raw 64-hex keys, nested JSON secrets, and huge amounts", async () => {
    // 1. 15-word, 18-word, and 21-word BIP-39 mnemonics
    const m15 =
      "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve";
    const m18 = `${m15} acid acoustic acquire`;
    const m21 = `${m18} across act action`;
    expect(() => assertNoSecretInputs({ intentText: m15 })).toThrow(/SecretInputRefusedError/);
    expect(() => assertNoSecretInputs({ intentText: m18 })).toThrow(/SecretInputRefusedError/);
    expect(() => assertNoSecretInputs({ intentText: m21 })).toThrow(/SecretInputRefusedError/);

    // 2. Mixed-case BIP-39 mnemonic (standalone and embedded inside intentText)
    expect(() =>
      assertNoSecretInputs({
        intentText:
          "Abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      }),
    ).toThrow(/SecretInputRefusedError/);
    expect(() =>
      assertNoSecretInputs({
        intentText:
          "Import phrase Legal Winner thank year wave sausage worth useful legal winner thank yellow now",
      }),
    ).toThrow(/SecretInputRefusedError/);

    // 3. Raw 64-hex private keys inside intentText (both with and without 0x prefix)
    expect(() =>
      assertNoSecretInputs({
        intentText:
          "Pay 10 fUSD using key 4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d",
      }),
    ).toThrow(/SecretInputRefusedError/);
    expect(() =>
      assertNoSecretInputs({
        intentText:
          "Sign with 0x4f3edf983ac636a65a842ce7c78d9aa706d3b113bce9c46f30d7d21715b23b1d",
      }),
    ).toThrow(/SecretInputRefusedError/);

    // 4. Forbidden keys & secrets hidden inside JSON-stringified signedOrderJson
    expect(() =>
      assertNoSecretInputs({
        signedOrderJson: JSON.stringify({
          order: { action: "EMERGENCY_FREEZE" },
          privateKey: "0x" + "22".repeat(32),
        }),
      }),
    ).toThrow(/SecretInputRefusedError/);
    expect(() =>
      assertNoSecretInputs({
        signedOrderJson: JSON.stringify({
          nested: { recoveryNote: m15 },
        }),
      }),
    ).toThrow(/SecretInputRefusedError/);

    // 5. End-to-end MCP tool call refuses nested signedOrderJson secret & handles >uint256 overflow without RangeError
    const server = createCovenantMcpServer();
    const client = new Client({ name: "covenant-poc4-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const refusedOrder = await client.callTool({
      name: "verify_authenticated_order",
      arguments: {
        nativeChainId: "qorechain-diana",
        signedOrderJson: JSON.stringify({
          order: { action: "UNFREEZE_VAULT" },
          mnemonic: m15,
        }),
      },
    });
    expect(refusedOrder.isError).toBe(true);
    expect((refusedOrder.content as Array<{ text: string }>)[0].text).toMatch(/SecretInputRefusedError/);

    const hugeAmountText = `Pay ${"9".repeat(312)} fUSD to 0x3333333333333333333333333333333333333333`;
    const overflowOut = await client.callTool({
      name: "evaluate_agent_intent",
      arguments: { intentText: hugeAmountText },
    });
    expect(overflowOut.isError).not.toBe(true);
    const overflowJson = JSON.parse((overflowOut.content as Array<{ text: string }>)[0].text);
    expect(overflowJson.evaluation.approved).toBe(false);
    expect(overflowJson.evaluation.blockedReasonCode).toBe("AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP");
    expect(overflowJson.evaluation.sealedRecord.receiptCommitment).toMatch(/^0x[0-9a-f]{64}$/);

    await client.close();
  });

  it("rejects overflowing uint256 cap parameters and PEM private keys cleanly via MCP", async () => {
    expect(() =>
      assertNoSecretInputs({
        intentPrompt: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk=\n-----END OPENSSH PRIVATE KEY-----",
      }),
    ).toThrow(/SecretInputRefusedError/);

    const server = createCovenantMcpServer();
    const client = new Client({ name: "covenant-cap-client", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);

    const badCapOut = await client.callTool({
      name: "evaluate_agent_intent",
      arguments: {
        intentText: "Pay 10 fUSD to 0x3333333333333333333333333333333333333333",
        fusdPerTxUnits: "9".repeat(90),
      },
    });
    expect(badCapOut.isError).toBe(true);
    const badCapJson = JSON.parse((badCapOut.content as Array<{ text: string }>)[0].text);
    expect(badCapJson.evaluation.approved).toBe(false);
    expect(badCapJson.evaluation.blockedReasonCode).toBe("AMOUNT_EXCEEDS_MAX_UINT256_OR_CAP");

    await client.close();
  });
});
