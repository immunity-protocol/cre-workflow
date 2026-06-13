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

// Must be a prefill-capable model: the jury forces JSON via an assistant `{`
// prefill, which claude-sonnet-4-6 rejects ("does not support assistant message
// prefill"). Haiku 4.5 supports it and is proven end-to-end.
const CLAUDE_MODEL = "claude-haiku-4-5-20251001";
const GPT_MODEL = "gpt-4o";
const GEMINI_MODEL = "gemini-2.5-flash";

export interface Tally {
  /** models voting the antibody is a false positive. */
  invalidVotes: number;
  /** models voting the antibody is a real threat. */
  validVotes: number;
  votes: Vote[];
}

/** Tally a panel of votes; abstentions count toward neither side. */
export function tally(votes: Vote[]): Tally {
  let invalidVotes = 0;
  let validVotes = 0;
  for (const v of votes) {
    if (v.verdict === "valid") validVotes++;
    else if (v.verdict === "invalid") invalidVotes++;
  }
  return { invalidVotes, validVotes, votes };
}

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

/** GPT (OpenAI Chat Completions) — `response_format: json_object` forces JSON. */
export function evaluateGpt(runtime: Runtime<Config>, bundle: string): Vote {
  const conf = new ConfidentialHTTPClient();
  const res = conf
    .sendRequest(runtime, {
      request: {
        url: "https://api.openai.com/v1/chat/completions",
        method: "POST",
        multiHeaders: {
          authorization: { values: ["Bearer {{.OPENAI_API_KEY}}"] },
          "content-type": { values: ["application/json"] },
        },
        bodyString: JSON.stringify({
          model: GPT_MODEL,
          max_tokens: 512,
          response_format: { type: "json_object" },
          messages: [
            { role: "system", content: JURY_SYSTEM },
            { role: "user", content: buildUserContent(bundle) },
          ],
        }),
      },
      vaultDonSecrets: [{ key: "OPENAI_API_KEY" }],
    })
    .result();

  if (!ok(res)) {
    runtime.log(`gpt error status ${res.statusCode}; abstaining`);
    return abstain(GPT_MODEL, `api error ${res.statusCode}`);
  }
  try {
    const body = json(res) as { choices: Array<{ message: { content: string } }> };
    const vote = toVote(GPT_MODEL, JSON.parse(body.choices[0].message.content));
    runtime.log(`gpt verdict=${vote.verdict} confidence=${vote.confidence}`);
    return vote;
  } catch {
    return abstain(GPT_MODEL, "parse failure");
  }
}

/** Gemini (Google Generative Language) — `responseMimeType: application/json` forces JSON. */
export function evaluateGemini(runtime: Runtime<Config>, bundle: string): Vote {
  const conf = new ConfidentialHTTPClient();
  const res = conf
    .sendRequest(runtime, {
      request: {
        url: `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent`,
        method: "POST",
        multiHeaders: {
          "x-goog-api-key": { values: ["{{.GEMINI_API_KEY}}"] },
          "content-type": { values: ["application/json"] },
        },
        bodyString: JSON.stringify({
          systemInstruction: { parts: [{ text: JURY_SYSTEM }] },
          contents: [{ role: "user", parts: [{ text: buildUserContent(bundle) }] }],
          generationConfig: { responseMimeType: "application/json", maxOutputTokens: 512 },
        }),
      },
      vaultDonSecrets: [{ key: "GEMINI_API_KEY" }],
    })
    .result();

  if (!ok(res)) {
    runtime.log(`gemini error status ${res.statusCode}; abstaining`);
    return abstain(GEMINI_MODEL, `api error ${res.statusCode}`);
  }
  try {
    const body = json(res) as {
      candidates: Array<{ content: { parts: Array<{ text: string }> } }>;
    };
    const vote = toVote(GEMINI_MODEL, JSON.parse(body.candidates[0].content.parts[0].text));
    runtime.log(`gemini verdict=${vote.verdict} confidence=${vote.confidence}`);
    return vote;
  } catch {
    return abstain(GEMINI_MODEL, "parse failure");
  }
}

/** Run the full diverse-model panel over the evidence bundle. */
export function runJury(runtime: Runtime<Config>, bundle: string): Vote[] {
  return [
    evaluateClaude(runtime, bundle),
    evaluateGpt(runtime, bundle),
    evaluateGemini(runtime, bundle),
  ];
}
