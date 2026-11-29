import { validateExternalAiUrl } from "./security.js";

export function classifyAiHttpError(status, body = "") {
  const lower = String(body || "").toLowerCase();
  if (status === 401 || status === 403) return "AUTH_ERROR";
  if (status === 429 || lower.includes("rate limit") || lower.includes("quota")) return "RATE_LIMIT";
  if (status === 408 || status === 504 || lower.includes("timeout")) return "TIMEOUT";
  if (status === 404 || (lower.includes("model") && lower.includes("not found"))) return "MODEL_UNAVAILABLE";
  if (status === 400 && (lower.includes("context") || lower.includes("token"))) return "CONTEXT_LENGTH_EXCEEDED";
  if (status >= 500) return "PROVIDER_UNAVAILABLE";
  return "NETWORK_OR_UNKNOWN";
}

async function defaultHttpExecutor({ baseUrl, modelName, apiKey, messages, timeoutSeconds = 45 }) {
  const check = validateExternalAiUrl(baseUrl);
  if (!check.valid) throw new Error(check.reason);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutSeconds * 1000);
  try {
    const res = await fetch(`${check.url}/chat/completions`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {})
      },
      body: JSON.stringify({
        model: modelName,
        messages,
        temperature: 0.4
      }),
      signal: controller.signal
    });
    const text = await res.text();
    if (!res.ok) {
      throw new Error(`Provider HTTP ${res.status} (${classifyAiHttpError(res.status, text)})`);
    }
    const json = JSON.parse(text);
    const reply = json?.choices?.[0]?.message?.content || "";
    const tokensUsed = Number(json?.usage?.total_tokens || 0);
    return { text: reply, tokensUsed };
  } finally {
    clearTimeout(timer);
  }
}

export async function routeAiWithFallback({ providers = [], messages = [], executor = defaultHttpExecutor }) {
  const active = providers
    .filter((p) => p && p.enabled !== false)
    .sort((a, b) => Number(a.priority || 99) - Number(b.priority || 99));

  if (active.length === 0) {
    throw new Error("No enabled AI providers configured.");
  }

  let lastError = null;
  let attempts = 0;

  for (const provider of active) {
    attempts += 1;
    const start = Date.now();
    try {
      const out = await executor({
        baseUrl: provider.baseUrl,
        modelName: provider.modelName,
        apiKey: provider.apiKey,
        messages,
        timeoutSeconds: provider.timeoutSeconds || 45
      });
      return {
        text: out.text,
        providerUsed: provider.name,
        modelUsed: provider.modelName,
        tokensUsed: Number(out.tokensUsed || 0),
        latencyMs: Date.now() - start,
        fallbackTriggered: attempts > 1
      };
    } catch (err) {
      lastError = err;
    }
  }

  throw lastError || new Error("All AI providers failed.");
}
