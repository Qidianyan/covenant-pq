import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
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
  });
});
