/**
 * Immunity per-check verify — Chainlink CRE workflow (Tier-3 novel-action verdict).
 *
 * Path B (ON-CHAIN trigger, DON-signed verdict). The mandatory `Registry.check()`
 * fee funds the compute, so EVERY novel (cache-miss) action runs through the CRE
 * TEE — attested — each time. When an agent's `check()` cache-misses, the SDK
 * uploads encrypted evidence to the gateway, then calls
 * `NovelVerification.requestVerification` (own wallet, pays the fee). That emits
 * `VerificationRequested`, which THIS workflow log-triggers on. The workflow
 * fetches + decrypts the evidence in-TEE, classifies it with a SINGLE
 * injection-hardened model, and writes a DON-signed verdict back through the
 * KeystoneForwarder → `NovelVerification.onReport`.
 *
 * This is the SECOND CRE trigger in this repo. The sibling `challenge-jury`
 * (log-triggered by `ChallengeManager.VerdictRequested`, diverse-model panel,
 * writes to `CREVerdictReceiver`) is unchanged and independent. Per-check mirrors
 * its log-trigger + writeReport plumbing exactly, with a new event + address +
 * report shape.
 *
 * Pipeline: log-trigger on `NovelVerification.VerificationRequested` →
 *   reconstruct the Lighthouse CIDs (evidenceCid envelope + contextHash blob) →
 *   fetch + decrypt the action bundle in-TEE with the Vault DON oracle key →
 *   single injection-hardened classify via Confidential HTTP →
 *   writeReport abi.encode(bytes32 checkId, uint8 verdict, uint16 confidence, uint8 severity)
 *     → NovelVerification.onReport (via the KeystoneForwarder).
 *
 * Testnet has no `cre workflow deploy`; `cre workflow simulate ... [--broadcast]`
 * runs the full pipeline and is the deliverable.
 */
import {
  EVMClient,
  getNetwork,
  handler,
  bytesToHex,
  hexToBase64,
  prepareReportRequest,
  type Runtime,
  type EVMLog,
} from "@chainlink/cre-sdk";
import { z } from "zod";
import {
  parseAbi,
  decodeEventLog,
  encodeAbiParameters,
  parseAbiParameters,
  keccak256,
  toBytes,
} from "viem";
import {
  fetchPublicEnvelope,
  summarizeEnvelope,
  fetchEncryptedContext,
  hasEncryptedContext,
} from "./evidence";
import { decryptAsOracle } from "./crypto";
import { analyze, type Verdict } from "./analyze";
import type { Hex32 } from "./cid";

export const configSchema = z.object({
  chainSelectorName: z.string(),
  // NovelVerification — emits VerificationRequested AND is the onReport sink.
  novelVerificationAddress: z.string(),
  // Lighthouse IPFS gateway base, e.g. https://gateway.lighthouse.storage/ipfs/
  lighthouseGateway: z.string(),
});
export type Config = z.infer<typeof configSchema>;

const ABI = parseAbi([
  "event VerificationRequested(bytes32 indexed checkId, address indexed requester, bytes32 evidenceCid, bytes32 contextHash)",
  "function onReport(bytes metadata, bytes report) external",
]);
const VERIFICATION_REQUESTED_SIG = keccak256(
  toBytes("VerificationRequested(bytes32,address,bytes32,bytes32)"),
);

/**
 * The on-chain `NovelVerification.Verdict` enum — BENIGN=0, SUSPICIOUS=1,
 * MALICIOUS=2. NOTE: this is the per-check sink's locked ordering; it DIFFERS
 * from the SDK's publish-side enum (MALICIOUS=0, SUSPICIOUS=1). Encode using
 * THIS ordering — a benign action returns verdict=0.
 */
const VERDICT_CODE: Record<Verdict["verdict"], number> = {
  BENIGN: 0,
  SUSPICIOUS: 1,
  MALICIOUS: 2,
};

/** CRE runtime may deliver protobuf bytes fields as base64 strings (JSON variant). */
const toHex = (v: Uint8Array | string): `0x${string}` =>
  (typeof v === "string"
    ? `0x${Buffer.from(v, "base64").toString("hex")}`
    : bytesToHex(v)) as `0x${string}`;

export const onVerificationRequested = (runtime: Runtime<Config>, log: EVMLog): string => {
  // Step 1 — decode the VerificationRequested log. checkId + requester are
  // indexed; evidenceCid + contextHash ride the data. Unlike the jury, both
  // content anchors come straight off the event — no Registry read.
  const decoded = decodeEventLog({
    abi: ABI,
    data: toHex(log.data),
    topics: log.topics.map(toHex) as [`0x${string}`, ...`0x${string}`[]],
  });
  const { checkId, requester, evidenceCid, contextHash } = decoded.args as {
    checkId: `0x${string}`;
    requester: `0x${string}`;
    evidenceCid: `0x${string}`;
    contextHash: `0x${string}`;
  };
  runtime.log(
    `VerificationRequested checkId=${checkId} requester=${requester} evidenceCid=${evidenceCid} contextHash=${contextHash}`,
  );

  // Step 2 — fetch the public envelope and seed the classify bundle.
  let bundle: string;
  try {
    const envelope = fetchPublicEnvelope(runtime, evidenceCid as Hex32);
    bundle = summarizeEnvelope(envelope);
    runtime.log(`public envelope fetched (${envelope.immId ?? "?"})`);
  } catch {
    // The per-check evidence is the encrypted bundle; a missing/non-JSON
    // envelope is non-fatal — proceed on the decrypted context alone.
    bundle = "PER_CHECK_EVIDENCE: (no public envelope)";
    runtime.log("no public envelope at evidenceCid; using decrypted context only");
  }

  // Step 3 — decrypt the action bundle in-TEE with the Vault DON oracle key. The
  // plaintext (proposed tx + conversation + sources) only ever exists inside the
  // enclave; nobody outside holds ORACLE_PRIVATE_KEY. contextHash is the
  // content-address integrity anchor (the CID self-verifies the bytes fetched).
  if (hasEncryptedContext(contextHash as Hex32)) {
    const oraclePriv = runtime.getSecret({ id: "ORACLE_PRIVATE_KEY" }).result().value;
    const encrypted = fetchEncryptedContext(runtime, contextHash as Hex32);
    const context = decryptAsOracle(encrypted, oraclePriv);
    bundle += `\n\nACTION_BUNDLE (decrypted in-TEE):\n${context}`;
    runtime.log(`decrypted action bundle in-TEE (${context.length} bytes)`);
  } else {
    runtime.log("no encrypted context (zero contextHash); classifying on envelope alone");
  }

  // Step 4 — single injection-hardened classify via Confidential HTTP.
  const verdict = analyze(runtime, bundle);
  runtime.log(
    `verdict=${verdict.verdict} confidence=${verdict.confidence} severity=${verdict.severity}`,
  );

  // Step 5 — encode + write the attested report. The shape MUST match
  // NovelVerification.onReport: abi.decode(report, (bytes32, uint8, uint16, uint8)).
  // checkId is echoed verbatim from the trigger event.
  const net = getNetwork({
    chainFamily: "evm",
    chainSelectorName: runtime.config.chainSelectorName,
    isTestnet: true,
  });
  if (!net) throw new Error(`network not found: ${runtime.config.chainSelectorName}`);
  const evm = new EVMClient(net.chainSelector.selector);

  const report = encodeAbiParameters(parseAbiParameters("bytes32, uint8, uint16, uint8"), [
    checkId,
    VERDICT_CODE[verdict.verdict],
    verdict.confidence,
    verdict.severity,
  ]);
  const signed = runtime.report(prepareReportRequest(report)).result();
  const write = evm
    .writeReport(runtime, {
      receiver: runtime.config.novelVerificationAddress as `0x${string}`,
      report: signed,
      gasConfig: { gasLimit: "300000" },
    })
    .result();
  runtime.log(
    `verdict written: status=${write.txStatus} tx=${write.txHash ? bytesToHex(write.txHash) : "N/A"}`,
  );

  return `verdict checkId=${checkId} verdict=${verdict.verdict} confidence=${verdict.confidence} severity=${verdict.severity}`;
};

export function initWorkflow(config: Config) {
  const net = getNetwork({
    chainFamily: "evm",
    chainSelectorName: config.chainSelectorName,
    isTestnet: true,
  });
  if (!net) throw new Error(`network not found: ${config.chainSelectorName}`);

  const evm = new EVMClient(net.chainSelector.selector);
  const trigger = evm.logTrigger({
    addresses: [hexToBase64(config.novelVerificationAddress as `0x${string}`)],
    topics: [{ values: [hexToBase64(VERIFICATION_REQUESTED_SIG)] }],
  });

  return [handler(trigger, onVerificationRequested)];
}

/** Exported for tests. */
export const __testing = { VERDICT_CODE, VERIFICATION_REQUESTED_SIG };
