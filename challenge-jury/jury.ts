/**
 * The diverse-model jury. Three independent providers (Claude / GPT / Gemini)
 * each evaluate the (sanitized, fenced) evidence bundle via Confidential HTTP.
 *
 * Provider keys are injected in-enclave via `{{.KEY}}` header templates +
 * `vaultDonSecrets` — NEVER read into JS with getSecret (that would defeat the
 * point: the key would leave the secure channel). Model diversity is the
 * defense: one provider's injection/bias or outage can't swing the panel.
 *
 * Fail-safe: a provider API error or unparseable response ABSTAINS (no vote)
 * rather than guessing — a single outage shrinks the panel, it doesn't zero it.
 */
import {
  ConfidentialHTTPClient,
  ok,
  json,
  type Runtime,
} from "@chainlink/cre-sdk";
import { JURY_SYSTEM, buildUserContent } from "./prompt";
import type { Config } from "./workflow";

export type Verdict = "valid" | "invalid" | "abstain";

export interface Vote {
  model: string;
  verdict: Verdict;
  confidence: number;
  reasoning: string;
}

const CLAUDE_MODEL = "claude-sonnet-4-6";

/** Normalize a model's raw JSON into a Vote; anything off-schema abstains. */
function toVote(model: string, raw: unknown): Vote {
  const o = (raw ?? {}) as { verdict?: string; confidence?: number; reasoning?: string };
  const v = (o.verdict ?? "").toString().toLowerCase();
  const verdict: Verdict = v === "valid" ? "valid" : v === "invalid" ? "invalid" : "abstain";
  const confidence = Number.isFinite(o.confidence as number) ? Number(o.confidence) : 0;
  return { model, verdict, confidence, reasoning: (o.reasoning ?? "").toString().slice(0, 280) };
}

const abstain = (model: string, why: string): Vote => ({
  model,
  verdict: "abstain",
  confidence: 0,
  reasoning: why,
});

/** Claude (Anthropic Messages API) — prefill `{` forces JSON without a schema mode. */
export function evaluateClaude(runtime: Runtime<Config>, bundle: string): Vote {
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
          system: JURY_SYSTEM,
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
    runtime.log(`claude error status ${res.statusCode}; abstaining`);
    return abstain(CLAUDE_MODEL, `api error ${res.statusCode}`);
  }
  try {
    const body = json(res) as { content: Array<{ text: string }> };
    const vote = toVote(CLAUDE_MODEL, JSON.parse("{" + body.content[0].text));
    runtime.log(`claude verdict=${vote.verdict} confidence=${vote.confidence}`);
    return vote;
  } catch {
    return abstain(CLAUDE_MODEL, "parse failure");
  }
}
