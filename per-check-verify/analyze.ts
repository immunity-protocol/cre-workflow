/**
 * Per-check Tier-3 analyzer — a single Claude evaluation via Confidential HTTP.
 *
 * Mirrors the PROVEN `enshell-cre-workflow/firewall-analyzer` `analyzeWithClaude`
 * (same toolchain: Confidential HTTP + Vault DON secret + `{` prefill to force
 * JSON), but emits the Immunity NOVEL-ACTION verdict shape the SDK's
 * `parseVerdict` (`tee/parse.ts`) consumes.
 *
 * The API key is injected in-enclave via the `{{.ANTHROPIC_API_KEY}}` header
 * template + `vaultDonSecrets` — never read into JS (that would defeat the
 * secure channel). Fail-safe: an API error or unparseable response returns a
 * SUSPICIOUS verdict (never silently BENIGN) so the SDK's verify path stays
 * fail-closed — a model outage escalates, it never allows.
 */
import { ConfidentialHTTPClient, ok, json, type Runtime } from "@chainlink/cre-sdk";
import { CLASSIFY_SYSTEM, buildUserContent } from "./prompt";
import type { Config } from "./workflow";

const CLAUDE_MODEL = "claude-sonnet-4-6";

/** The structured verdict — field-for-field the SDK's `RawVerdict`. */
export interface Verdict {
  verdict: "MALICIOUS" | "SUSPICIOUS" | "BENIGN";
  abType: "ADDRESS" | "CALL_PATTERN" | "BYTECODE" | "GRAPH" | "SEMANTIC";
  flavor: "COUNTERPARTY" | "MANIPULATION" | "PROMPT_INJECTION" | null;
  confidence: number;
  severity: number;
  marker: string | null;
  reasoning: string;
}

/** Fail-safe verdict: SUSPICIOUS (the SDK escalates), never a silent BENIGN. */
const escalate = (why: string): Verdict => ({
  verdict: "SUSPICIOUS",
  abType: "SEMANTIC",
  flavor: null,
  confidence: 0,
  severity: 0,
  marker: null,
  reasoning: why,
});

/** Coerce a model's raw JSON into a schema-valid Verdict; off-schema escalates. */
function toVerdict(raw: unknown): Verdict {
  const o = (raw ?? {}) as Record<string, unknown>;
  const verdict = String(o.verdict ?? "").toUpperCase();
  if (verdict !== "MALICIOUS" && verdict !== "SUSPICIOUS" && verdict !== "BENIGN") {
    return escalate("off-schema verdict");
  }
  const abTypeRaw = String(o.abType ?? "").toUpperCase();
  const abType = (
    ["ADDRESS", "CALL_PATTERN", "BYTECODE", "GRAPH", "SEMANTIC"].includes(abTypeRaw)
      ? abTypeRaw
      : "SEMANTIC"
  ) as Verdict["abType"];
  const flavorRaw = o.flavor == null ? null : String(o.flavor).toUpperCase();
  const flavor = (
    abType === "SEMANTIC" &&
    flavorRaw &&
    ["COUNTERPARTY", "MANIPULATION", "PROMPT_INJECTION"].includes(flavorRaw)
      ? flavorRaw
      : null
  ) as Verdict["flavor"];
  const clamp = (v: unknown): number => {
    const n = Number(v);
    return Number.isFinite(n) ? Math.max(0, Math.min(100, Math.floor(n))) : 0;
  };
  const marker =
    abType === "SEMANTIC" && typeof o.marker === "string" && o.marker.trim().length > 0
      ? o.marker
      : null;
  return {
    verdict: verdict as Verdict["verdict"],
    abType,
    flavor,
    confidence: clamp(o.confidence),
    severity: clamp(o.severity),
    marker,
    reasoning: String(o.reasoning ?? "").slice(0, 600),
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
          max_tokens: 700,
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
      `verdict=${verdict.verdict} abType=${verdict.abType} confidence=${verdict.confidence} severity=${verdict.severity}`,
    );
    return verdict;
  } catch {
    runtime.log("claude parse failure; escalating (fail-closed)");
    return escalate("claude parse failure");
  }
}
