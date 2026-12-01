#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DIANA_BACKUP_ENDPOINTS,
  DIANA_DEFAULT_ENDPOINTS,
  inspectAccountOnDiana,
  probeDianaLive,
  runAdversarialDrillSuite,
} from "../packages/core/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

const TARGET_BECH32 =
  process.env.QORE_ADDRESS ?? "qor1skx80zd2rrhxlw6aupnxp2ffptwvt36f8kf2v8";

let activeEndpoints = DIANA_DEFAULT_ENDPOINTS;
let liveProbe = await probeDianaLive(DIANA_DEFAULT_ENDPOINTS);
if (!liveProbe.reachable || !liveProbe.livePrecompileVerify.passed) {
  activeEndpoints = DIANA_BACKUP_ENDPOINTS;
  liveProbe = await probeDianaLive(DIANA_BACKUP_ENDPOINTS);
}

let account;
try {
  account = await inspectAccountOnDiana({
    bech32Address: TARGET_BECH32,
    endpoints: activeEndpoints,
  });
} catch {
  const fallback =
    activeEndpoints === DIANA_DEFAULT_ENDPOINTS ? DIANA_BACKUP_ENDPOINTS : DIANA_DEFAULT_ENDPOINTS;
  account = await inspectAccountOnDiana({
    bech32Address: TARGET_BECH32,
    endpoints: fallback,
  });
}
const evmDrill = await runAdversarialDrillSuite();

const report = {
  generatedAtIso: new Date().toISOString(),
  networkProbe: liveProbe,
  accountTelemetry: account,
  evmBytecodeDrill: evmDrill,
};

const jsonOut = JSON.stringify(report, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2);
const outPath = process.env.DIANA_PROBE_OUT
  ? path.resolve(process.env.DIANA_PROBE_OUT)
  : path.join(rootDir, "docs/DIANA_LIVE_PROBE.json");
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, jsonOut);

console.log("=== QoreChain Diana Live Probe ===");
console.log(
  JSON.stringify(
    {
      reachable: liveProbe.reachable,
      chainId: liveProbe.chainId,
      evmChainId: liveProbe.evmChainId,
      evmBlockNumber: liveProbe.evmBlockNumber.toString(),
      activePrecompiles: liveProbe.activePrecompiles,
      livePqcVerify0x0a01Passed: liveProbe.livePrecompileVerify.passed,
      tamperedRejected: liveProbe.livePrecompileVerify.tamperedRejected,
      accountAddress: account.bech32Address,
      uqorBalance: account.uqorBalance.toString(),
      pqcRegistered: account.pqcStatus.registered,
      kemRegistered: account.kemKey.found,
      evmDrillAllPassed: evmDrill.allPassed,
      evmDrillVectors: evmDrill.vectors.map((v) => ({ id: v.id, passed: v.passed, revert: v.revertError })),
    },
    null,
    2,
  ),
);
