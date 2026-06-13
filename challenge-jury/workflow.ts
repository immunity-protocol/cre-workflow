/**
 * Immunity challenge-jury — Chainlink CRE workflow (Layer-1 diverse-model jury).
 *
 * Modeled on the PROVEN enshell-cre-workflow/firewall-analyzer (same toolchain).
 * Pipeline: log-trigger on `ChallengeManager.VerdictRequested` → reconstruct the
 * Lighthouse CID + fetch the antibody evidence → decrypt the sensitive context
 * in-TEE with the Vault DON oracle key → 3 diverse-model LLM evaluations via
 * Confidential HTTP → tally valid/invalid votes → writeReport to CREVerdictReceiver.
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
  type Runtime,
  type EVMLog,
} from "@chainlink/cre-sdk";
import { z } from "zod";
import { parseAbi, decodeEventLog, keccak256, toBytes } from "viem";
import { fetchPublicEnvelope, summarizeEnvelope } from "./evidence";
import type { Hex32 } from "./cid";

export const configSchema = z.object({
  chainSelectorName: z.string(),
  // ChallengeManager — emits VerdictRequested; the log trigger source.
  challengeManagerAddress: z.string(),
  // ImmunityRegistry — read getAntibody(antibodyId) for the contextHash anchor.
  registryAddress: z.string(),
  // CREVerdictReceiver — the writeReport target (onReport decodes the tally).
  creReceiverAddress: z.string(),
  // Lighthouse IPFS gateway base, e.g. https://gateway.lighthouse.storage/ipfs/
  lighthouseGateway: z.string(),
});
export type Config = z.infer<typeof configSchema>;

const ABI = parseAbi([
  "event VerdictRequested(bytes32 indexed antibodyId, bytes32 evidenceCid)",
  "function onReport(bytes metadata, bytes report) external",
]);
const VERDICT_REQUESTED_SIG = keccak256(toBytes("VerdictRequested(bytes32,bytes32)"));

/** CRE runtime may deliver protobuf bytes fields as base64 strings (JSON variant). */
const toHex = (v: Uint8Array | string): `0x${string}` =>
  (typeof v === "string"
    ? `0x${Buffer.from(v, "base64").toString("hex")}`
    : bytesToHex(v)) as `0x${string}`;

export const onVerdictRequested = (runtime: Runtime<Config>, log: EVMLog): string => {
  // Step 1 — decode the VerdictRequested log (antibodyId indexed, evidenceCid in data).
  const decoded = decodeEventLog({
    abi: ABI,
    data: toHex(log.data),
    topics: log.topics.map(toHex) as [`0x${string}`, ...`0x${string}`[]],
  });
  const { antibodyId, evidenceCid } = decoded.args as {
    antibodyId: `0x${string}`;
    evidenceCid: `0x${string}`;
  };
  runtime.log(`VerdictRequested antibodyId=${antibodyId} evidenceCid=${evidenceCid}`);

  // Step 2 — reconstruct the Lighthouse CID and fetch the public evidence envelope.
  const envelope = fetchPublicEnvelope(runtime, evidenceCid as Hex32);
  let bundle = summarizeEnvelope(envelope);
  runtime.log(`evidence fetched: ${envelope.immId ?? "?"} (${envelope.reasonSummary?.slice(0, 80)}…)`);

  // (decrypt → jury → tally → report wired in subsequent steps)
  return `fetched evidence for antibodyId=${antibodyId}; bundle ${bundle.length} bytes`;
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
    addresses: [hexToBase64(config.challengeManagerAddress as `0x${string}`)],
    topics: [{ values: [hexToBase64(VERDICT_REQUESTED_SIG)] }],
  });

  return [handler(trigger, onVerdictRequested)];
}
