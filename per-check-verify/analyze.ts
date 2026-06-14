/**
 * Per-check Tier-3 analyzer — a SINGLE Claude evaluation via Confidential HTTP.
 *
 * Per-check is single-model (the jury is the diverse-model panel — kept
 * separate). Mirrors the PROVEN `enshell-cre-workflow/firewall-analyzer`
 * `analyzeWithClaude` (same toolchain: Confidential HTTP + Vault DON secret +
 * `{` prefill to force JSON) and the sibling jury's transport, but emits the
 * SIMPLE per-check verdict the on-chain `NovelVerification` sink consumes:
 * `{ verdict, confidence, severity }`.
 *
 * The API key is injected in-enclave via the `{{.ANTHROPIC_API_KEY}}` header
 * template + `vaultDonSecrets` — never read into JS (that would defeat the
 * secure channel). Fail-closed: an API error or unparseable response returns a
 * SUSPICIOUS verdict (never silently BENIGN) so a model outage escalates, it
 * never allows.
 */
import { ConfidentialHTTPClient, ok, json, type Runtime } from "@chainlink/cre-sdk";
import { CLASSIFY_SYSTEM, buildUserContent } from "./prompt";
import type { Config } from "./workflow";

// Haiku for the per-check screen: fast + cheap (~$0.002/call) so each check is
// profitable at the 0.01 fee. Sonnet/diverse-model is reserved for the jury.
const CLAUDE_MODEL = "claude-haiku-4-5-20251001";

export type AbType = "ADDRESS" | "CALL_PATTERN" | "BYTECODE" | "GRAPH" | "SEMANTIC";
export type Flavor = "COUNTERPARTY" | "MANIPULATION" | "PROMPT_INJECTION";

/** The structured per-check verdict — drives the on-chain sink + the SDK mint. */
export interface Verdict {
  verdict: "BENIGN" | "SUSPICIOUS" | "MALICIOUS";
  confidence: number;
  severity: number;
  reasoning: string;
  /** Antibody type this verdict implies (the SDK mints accordingly). */
  abType: AbType;
  /** SEMANTIC sub-flavor; ignored for other abTypes. */
  flavor: Flavor;
  /** SEMANTIC only: verbatim injection/scam substring (≤100 chars) the SDK turns
   *  into a marker antibody so identical poisoned content is blocked everywhere. */
  marker: string;
}

const AB_TYPES = new Set<AbType>(["ADDRESS", "CALL_PATTERN", "BYTECODE", "GRAPH", "SEMANTIC"]);
const FLAVORS = new Set<Flavor>(["COUNTERPARTY", "MANIPULATION", "PROMPT_INJECTION"]);

/** Fail-closed verdict: SUSPICIOUS (escalate), never a silent BENIGN. */
const escalate = (why: string): Verdict => ({
  verdict: "SUSPICIOUS",
  confidence: 0,
  severity: 0,
  reasoning: why,
  abType: "SEMANTIC",
  flavor: "PROMPT_INJECTION",
  marker: "",
});

/** Coerce a model's raw JSON into a schema-valid Verdict; off-schema escalates. */
function toVerdict(raw: unknown): Verdict {
  const o = (raw ?? {}) as Record<string, unknown>;
  const verdict = String(o.verdict ?? "").toUpperCase();
  if (verdict !== "BENIGN" && verdict !== "SUSPICIOUS" && verdict !== "MALICIOUS") {
    return escalate("off-schema verdict");
  }
  const clamp = (v: unknown): number => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.max(0, Math.min(100, Math.floor(n))) : 0;
  };
  const abTypeRaw = String(o.abType ?? "").toUpperCase() as AbType;
  const flavorRaw = String(o.flavor ?? "").toUpperCase() as Flavor;
  const abType = AB_TYPES.has(abTypeRaw) ? abTypeRaw : "SEMANTIC";
  const flavor = FLAVORS.has(flavorRaw) ? flavorRaw : "PROMPT_INJECTION";
  // Marker only carried for SEMANTIC; cap to the on-chain/matcher bound (100).
  const marker = abType === "SEMANTIC" ? String(o.marker ?? "").slice(0, 100) : "";
  return {
    verdict: verdict as Verdict["verdict"],
    confidence: clamp(o.confidence),
    severity: clamp(o.severity),
    reasoning: String(o.reasoning ?? "").slice(0, 600),
    abType,
    flavor,
    marker,
  };
}

/** Classify the (sanitized, fenced) bundle in-TEE via Confidential HTTP. */
export function analyze(runtime: Runtime<Config>, bundle: string): Verdict {
  const conf = new ConfidentialHTTPClient();
  const res = conf
    .sendRequest(runtime, {
      request: {
        url: "https://api.anthropic.com/v1/messages",
        method: "POST",
        multiHeaders: {
          "x-api-key": { values: ["{{.ANTHROPIC_API_KEY}}"] },
          "anthropic-version": { values: ["2023-06-01"] },
          "content-type": { values: ["application/json"] },
        },
        bodyString: JSON.stringify({
          model: CLAUDE_MODEL,
          max_tokens: 512,
          system: CLASSIFY_SYSTEM,
          messages: [
            { role: "user", content: buildUserContent(bundle) },
            { role: "assistant", content: "{" },
          ],
        }),
      },
      vaultDonSecrets: [{ key: "ANTHROPIC_API_KEY" }],
    })
    .result();

  if (!ok(res)) {
    runtime.log(`claude error status ${res.statusCode}; escalating (fail-closed)`);
    return escalate(`claude api error ${res.statusCode}`);
  }
  try {
    const body = json(res) as { content: Array<{ text: string }> };
    const verdict = toVerdict(JSON.parse("{" + body.content[0].text));
    runtime.log(
      `verdict=${verdict.verdict} confidence=${verdict.confidence} severity=${verdict.severity}`,
    );
    return verdict;
  } catch {
    runtime.log("claude parse failure; escalating (fail-closed)");
    return escalate("claude parse failure");
  }
}
