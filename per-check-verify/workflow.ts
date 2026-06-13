/**
 * Immunity per-check verify — Chainlink CRE workflow (Tier-3 novel-action verdict).
 *
 * The ENShell firewall model, per-check: the mandatory `Registry.check()` fee
 * funds the compute, so EVERY novel (cache-miss) action runs through the CRE TEE
 * — attested — each time. The SDK triggers this workflow over HTTP with the
 * action bundle (the agent context ECIES-encrypted to the oracle), the TEE
 * decrypts + classifies it with the injection-hardened prompt, and the workflow
 * returns an ATTESTED verdict (DON-signed report) the SDK carries into
 * `publish().attestation` so a confirmed novel threat seeds an attested antibody.
 *
 * Modeled on the PROVEN `enshell-cre-workflow/firewall-analyzer` analyze pattern
 * (Confidential HTTP + Vault DON secret), and on the sibling `challenge-jury`
 * workflow's crypto/transport. The verdict is returned OFF-CHAIN to the caller
 * (mechanism path A) — no on-chain write, no new contract, no redeploy. The
 * jury-shaped CREVerdictReceiver does NOT fit a novel-action verdict, so the
 * attestation rides the HTTP response instead of `writeReport`.
 *
 * Trigger: `http-trigger@1.0.0-alpha`. The SDK signs the request with an
 * authorized key; the JSON payload is `{ "bundle": "0x<ecies>" }`. Testnet has
 * no `cre workflow deploy`; `cre workflow simulate --http-payload <json>` runs
 * the full pipeline and is the deliverable.
 */
import {
  HTTPCapability,
  bytesToHex,
  prepareReportRequest,
  handler,
  type Runtime,
  type HTTPPayload,
} from "@chainlink/cre-sdk";
import { z } from "zod";
import { encodeAbiParameters, parseAbiParameters, keccak256 } from "viem";
import { decryptAsOracle } from "./crypto";
import { analyze, type Verdict } from "./analyze";

export const configSchema = z.object({
  chainSelectorName: z.string(),
});
export type Config = z.infer<typeof configSchema>;

/** Map the MALICIOUS/SUSPICIOUS/BENIGN verdict to the on-chain `Verdict` enum. */
const VERDICT_CODE: Record<Verdict["verdict"], number> = {
  BENIGN: 0,
  SUSPICIOUS: 1,
  MALICIOUS: 2,
};
const ABTYPE_CODE: Record<Verdict["abType"], number> = {
  ADDRESS: 0,
  CALL_PATTERN: 1,
  BYTECODE: 2,
  GRAPH: 3,
  SEMANTIC: 4,
};

/** Decode the HTTP trigger payload (`{ "bundle": "0x<ecies>" }`). */
function readBundleCiphertext(payload: HTTPPayload): string {
  const raw = new TextDecoder().decode(payload.input);
  const parsed = JSON.parse(raw) as { bundle?: unknown };
  if (typeof parsed.bundle !== "string" || parsed.bundle.length === 0) {
    throw new Error("http payload missing `bundle` (ECIES hex string)");
  }
  return parsed.bundle.trim();
}

/**
 * The attested-verdict commitment signed by the DON. We hash the canonical
 * verdict fields into a single bytes32 (`verdictHash`) and sign THAT via
 * `runtime.report`; the SDK recomputes the same hash from the returned verdict
 * and checks it against the report body, so the attestation binds the exact
 * verdict. This is the per-check analogue of the jury's
 * `abi.encode(antibodyId, invalidVotes, validVotes)` report body.
 */
function verdictHash(v: Verdict): `0x${string}` {
  const encoded = encodeAbiParameters(
    parseAbiParameters("uint8, uint8, uint8, uint8, uint8, string"),
    [
      VERDICT_CODE[v.verdict],
      ABTYPE_CODE[v.abType],
      v.flavor ? 1 : 0,
      v.confidence,
      v.severity,
      v.marker ?? "",
    ],
  );
  return keccak256(encoded);
}

export const onVerifyRequested = (runtime: Runtime<Config>, payload: HTTPPayload): string => {
  // Step 1 — decode the HTTP payload (the ECIES-encrypted action bundle).
  const ciphertext = readBundleCiphertext(payload);
  runtime.log(`per-check verify request: ciphertext ${ciphertext.length} chars`);

  // Step 2 — decrypt the bundle in-TEE with the Vault DON oracle key. The
  // plaintext (proposed tx + conversation + sources) only ever exists inside
  // the enclave; nobody outside holds ORACLE_PRIVATE_KEY.
  const oraclePriv = runtime.getSecret({ id: "ORACLE_PRIVATE_KEY" }).result().value;
  const bundle = decryptAsOracle(ciphertext, oraclePriv);
  runtime.log(`decrypted bundle in-TEE (${bundle.length} bytes)`);

  // Step 3 — classify with the injection-hardened prompt via Confidential HTTP.
  const verdict = analyze(runtime, bundle);

  // Step 4 — sign the verdict commitment. `runtime.report` produces the
  // DON-attested report; the SDK verifies the signatures + recomputes the hash.
  const vHash = verdictHash(verdict);
  const reportBody = encodeAbiParameters(parseAbiParameters("bytes32"), [vHash]);
  const signed = runtime.report(prepareReportRequest(reportBody)).result();
  const unwrapped = signed.x_generatedCodeOnly_unwrap();
  runtime.log(`signed verdict hash=${vHash} sigs=${unwrapped.sigs.length}`);

  // Step 5 — return the attested verdict OFF-CHAIN to the SDK caller. The SDK
  // parses `verdict` (its `RawVerdict`), recomputes `verdictHash`, and verifies
  // it equals the signed `rawReport` body before trusting the attestation.
  return JSON.stringify({
    schema: "immunity/per-check-verdict/v1",
    verdict,
    verdictHash: vHash,
    attestation: {
      rawReport: bytesToHex(unwrapped.rawReport),
      reportContext: bytesToHex(unwrapped.reportContext),
      configDigest: bytesToHex(unwrapped.configDigest),
      sigs: unwrapped.sigs.map((s) => ({
        signature: bytesToHex(s.signature),
        signerId: s.signerId,
      })),
    },
  });
};

export function initWorkflow(_config: Config) {
  // HTTP trigger: the SDK invokes this workflow per novel check. `authorizedKeys`
  // is left to the deployed config; on testnet the simulator supplies the payload
  // via `--http-payload`.
  const http = new HTTPCapability();
  const trigger = http.trigger({});

  return [handler(trigger, onVerifyRequested)];
}

/** Exported for the SDK-side attestation check + tests. */
export const __testing = { verdictHash, VERDICT_CODE, ABTYPE_CODE };
