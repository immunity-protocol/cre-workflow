/**
 * Evidence transport — keyless READ from Lighthouse (public IPFS), fail-closed.
 *
 * The gateway pins the public envelope at `evidenceCid` and the encrypted
 * context at `contextCid` as SEPARATE IPFS objects (see immunity-sdk
 * storage/client.ts + the -app GatewayService). The VerdictRequested event
 * carries only `evidenceCid`, so the context anchor (`contextHash`) is read
 * from `ImmunityRegistry.getAntibody(antibodyId)`. Both 32-byte digests are
 * reconstructed to their CIDv0 `Qm…` and GET from the public gateway.
 *
 * HTTP runs through the DON consensus form (`sendRequest(runtime, fn, agg)`):
 * every node fetches the same content-addressed object, so identical-value
 * consensus is the correct aggregation.
 */
import {
  EVMClient,
  HTTPClient,
  getNetwork,
  encodeCallMsg,
  ok,
  text,
  bytesToHex,
  consensusIdenticalAggregation,
  LAST_FINALIZED_BLOCK_NUMBER,
  type Runtime,
  type HTTPSendRequester,
} from "@chainlink/cre-sdk";
import { encodeFunctionData, decodeFunctionResult, parseAbi } from "viem";
import { hex32ToCid, type Hex32 } from "./cid";
import type { Config } from "./workflow";

/** Public antibody envelope (immunity/antibody-envelope/v1) — the keyless surface. */
export interface PublicEnvelopeV1 {
  schema: string;
  keccakId: Hex32;
  immId: string;
  abType: string | number;
  flavor: number;
  publisher: string;
  createdAt: string;
  reasonSummary: string;
  attestation?: Hex32;
  matcher: unknown;
}

const ZERO32 = "0x0000000000000000000000000000000000000000000000000000000000000000";

// getAntibody returns the full Antibody struct; we only need contextHash.
const REGISTRY_ABI = parseAbi([
  "function getAntibody(bytes32 keccakId) view returns ((bytes32 primaryMatcherHash, bytes32 evidenceCid, bytes32 contextHash, bytes32 embeddingHash, bytes32 attestation, address publisher, uint32 immSeq, uint64 createdAt, address reviewer, uint64 expiresAt, uint8 abType, uint8 flavor, uint8 verdict, uint8 confidence, uint96 bondAmount, uint96 escrowedFees, uint64 maturedAt, uint8 severity, uint8 status, uint8 isSeeded, uint8 prominenceTier))",
]);

const asHexAddress = (a: string): `0x${string}` =>
  (a.startsWith("0x") ? a : `0x${Buffer.from(a, "base64").toString("hex")}`) as `0x${string}`;

function returnDataHex(data: Uint8Array | string): `0x${string}` {
  return (typeof data === "string"
    ? `0x${Buffer.from(data, "base64").toString("hex")}`
    : bytesToHex(data)) as `0x${string}`;
}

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

/** GET the public envelope JSON from Lighthouse, reconstructing the CIDv0 from evidenceCid. */
export function fetchPublicEnvelope(runtime: Runtime<Config>, evidenceCid: Hex32): PublicEnvelopeV1 {
  const cid = hex32ToCid(evidenceCid);
  const url = `${runtime.config.lighthouseGateway}${cid}`;
  runtime.log(`fetching public envelope: ${url}`);
  return JSON.parse(fetchText(runtime, url)) as PublicEnvelopeV1;
}

/** Read the encrypted-context anchor (contextHash) for an antibody from the Registry. */
export function readContextHash(runtime: Runtime<Config>, antibodyId: Hex32): Hex32 {
  const net = getNetwork({
    chainFamily: "evm",
    chainSelectorName: runtime.config.chainSelectorName,
    isTestnet: true,
  });
  if (!net) throw new Error(`network not found: ${runtime.config.chainSelectorName}`);
  const evm = new EVMClient(net.chainSelector.selector);

  const data = encodeFunctionData({
    abi: REGISTRY_ABI,
    functionName: "getAntibody",
    args: [antibodyId],
  });
  const call = evm
    .callContract(runtime, {
      call: encodeCallMsg({
        from: "0x0000000000000000000000000000000000000000",
        to: asHexAddress(runtime.config.registryAddress),
        data,
      }),
      blockNumber: LAST_FINALIZED_BLOCK_NUMBER,
    })
    .result();

  const ab = decodeFunctionResult({
    abi: REGISTRY_ABI,
    functionName: "getAntibody",
    data: returnDataHex(call.data),
  }) as unknown as { contextHash: Hex32 };
  return ab.contextHash;
}

/** GET the raw ECIES blob (a `0x…` string) from Lighthouse, reconstructed from contextHash. */
export function fetchEncryptedContext(runtime: Runtime<Config>, contextHash: Hex32): string {
  const cid = hex32ToCid(contextHash);
  const url = `${runtime.config.lighthouseGateway}${cid}`;
  runtime.log(`fetching encrypted context: ${url}`);
  return fetchText(runtime, url).trim();
}

/** True when the antibody has an encrypted context pinned (contextHash non-zero). */
export function hasEncryptedContext(contextHash: Hex32): boolean {
  return contextHash !== ZERO32;
}

/** Distill the public envelope into the classify bundle (matcher + reasonSummary). */
export function summarizeEnvelope(env: PublicEnvelopeV1): string {
  return [
    `ANTIBODY_EVIDENCE (public envelope):`,
    `abType=${env.abType} flavor=${env.flavor} publisher=${env.publisher}`,
    `reasonSummary: ${env.reasonSummary}`,
    `matcher: ${JSON.stringify(env.matcher)}`,
  ].join("\n");
}
