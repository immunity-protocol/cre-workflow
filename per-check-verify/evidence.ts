/**
 * Evidence transport for the per-check (Path B) workflow — keyless READ from
 * Lighthouse (public IPFS), fail-closed.
 *
 * Unlike the jury (whose `VerdictRequested` carries only `evidenceCid`, with the
 * context anchor read from `ImmunityRegistry.getAntibody`), the per-check
 * `VerificationRequested` event carries BOTH `evidenceCid` AND `contextHash`
 * directly — so there is no Registry call. Both 32-byte digests are
 * reconstructed to their CIDv0 `Qm…` and GET from the public gateway, exactly as
 * the jury does (`hex32ToCid` + identical-value DON consensus).
 *
 * The SDK pins TWO separate IPFS objects: the public envelope at `evidenceCid`
 * and the ECIES-encrypted action bundle at `contextHash` (see immunity-sdk
 * storage/client.ts — `evidenceCid = cidToHex32(envelopeCid)`,
 * `contextHash = cidToHex32(contextCid)`). The encrypted bundle decrypts to the
 * SDK's `distillBundle` output; `contextHash` is the content-address integrity
 * anchor (the CID self-verifies the bytes we fetched).
 */
import {
  HTTPClient,
  ok,
  text,
  consensusIdenticalAggregation,
  type Runtime,
  type HTTPSendRequester,
} from "@chainlink/cre-sdk";
import { hex32ToCid, type Hex32 } from "./cid";
import type { Config } from "./workflow";

/** Public per-check envelope — the keyless surface (best-effort context for the model). */
export interface PublicEnvelopeV1 {
  schema?: string;
  immId?: string;
  abType?: string | number;
  flavor?: number | string;
  requester?: string;
  createdAt?: string;
  reasonSummary?: string;
}

const ZERO32 = "0x0000000000000000000000000000000000000000000000000000000000000000";

/** GET a content-addressed object from Lighthouse with identical-value DON consensus. */
function fetchText(runtime: Runtime<Config>, url: string): string {
  const http = new HTTPClient();
  return http
    .sendRequest(
      runtime,
      (sr: HTTPSendRequester, target: string) => {
        const res = sr.sendRequest({ url: target, method: "GET" }).result();
        if (!ok(res)) throw new Error(`lighthouse fetch failed: ${res.statusCode}`);
        return text(res);
      },
      consensusIdenticalAggregation<string>(),
    )(url)
    .result();
}

/** GET the public envelope JSON, reconstructing the CIDv0 from `evidenceCid`. */
export function fetchPublicEnvelope(
  runtime: Runtime<Config>,
  evidenceCid: Hex32,
): PublicEnvelopeV1 {
  const cid = hex32ToCid(evidenceCid);
  const url = `${runtime.config.lighthouseGateway}${cid}`;
  runtime.log(`fetching public envelope: ${url}`);
  return JSON.parse(fetchText(runtime, url)) as PublicEnvelopeV1;
}

/** GET the raw ECIES blob (a `0x…` string), reconstructed from `contextHash`. */
export function fetchEncryptedContext(runtime: Runtime<Config>, contextHash: Hex32): string {
  const cid = hex32ToCid(contextHash);
  const url = `${runtime.config.lighthouseGateway}${cid}`;
  runtime.log(`fetching encrypted context: ${url}`);
  return fetchText(runtime, url).trim();
}

/** True when the request has an encrypted context pinned (contextHash non-zero). */
export function hasEncryptedContext(contextHash: Hex32): boolean {
  return contextHash !== ZERO32;
}

/** Distill the public envelope into a short header for the classify bundle. */
export function summarizeEnvelope(env: PublicEnvelopeV1): string {
  return [
    "PER_CHECK_EVIDENCE (public envelope):",
    `abType=${env.abType ?? "?"} flavor=${env.flavor ?? "?"} requester=${env.requester ?? "?"}`,
    `reasonSummary: ${env.reasonSummary ?? "(none)"}`,
  ].join("\n");
}
