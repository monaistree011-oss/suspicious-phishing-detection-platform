import { settings } from '../config.ts';
import { createGeminiClient } from './geminiClient.ts';

export type ByoLlmProviderId =
  | 'gemini'
  | 'openai'
  | 'groq'
  | 'openrouter'
  | 'ollama';

export interface ProviderCatalogEntry {
  id: ByoLlmProviderId;
  label: string;
  envKey: string;
  baseUrl: string;
  defaultModel: string;
  models: string[];
  visionModels: string[];
  requiresApiKey: boolean;
  requiresBaseUrl: boolean;
  external: boolean;
  description: string;
}

export const BYO_PROVIDER_CATALOG: Record<ByoLlmProviderId, ProviderCatalogEntry> = {
  gemini: {
    id: 'gemini',
    label: 'Google Gemini',
    envKey: 'GEMINI_API_KEY',
    baseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    defaultModel: 'gemini-4-hydrogen',
    models: ['gemini-4-hydrogen', 'gemini-3.1-flash-lite', 'gemini-4-neon'],
    visionModels: ['gemini-4-hydrogen', 'gemini-3.1-flash-lite', 'gemini-4-neon'],
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'Google Gemini SDK with multimodal text, URL, and screenshot vision support.',
  },
  openai: {
    id: 'openai',
    label: 'OpenAI',
    envKey: 'OPENAI_API_KEY',
    baseUrl: 'https://api.openai.com/v1',
    defaultModel: 'gpt-4o-mini',
    models: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4o'],
    visionModels: ['gpt-4o-mini', 'gpt-4.1-mini', 'gpt-4o'],
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'OpenAI Chat Completions API with multimodal vision analysis.',
  },
  groq: {
    id: 'groq',
    label: 'Groq',
    envKey: 'GROQ_API_KEY',
    baseUrl: 'https://api.groq.com/openai/v1',
    defaultModel: 'qwen/qwen3.8-27b',
    models: ['qwen/qwen3.8-27b', 'openai/gpt-oss-120b', 'openai/gpt-oss-20b'],
    visionModels: ['qwen/qwen3.8-27b'],
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'Low-latency OpenAI-compatible inference on Groq LPU.',
  },
  openrouter: {
    id: 'openrouter',
    label: 'OpenRouter',
    envKey: 'OPENROUTER_API_KEY',
    baseUrl: 'https://openrouter.ai/api/v1',
    defaultModel: 'google/gemma-4-31b-it:free',
    models: ['google/gemma-4-31b-it:free', 'openrouter/free', 'openai/gpt-4o-mini'],
    visionModels: ['google/gemma-4-31b-it:free', 'openai/gpt-4o-mini'],
    requiresApiKey: true,
    requiresBaseUrl: false,
    external: true,
    description: 'Unified gateway to open-weight and commercial chat/vision models.',
  },
  ollama: {
    id: 'ollama',
    label: 'Ollama',
    envKey: '',
    baseUrl: 'http://127.0.0.1:11434/v1',
    defaultModel: 'llama3.2',
    models: ['llama3.2', 'mistral'],
    visionModels: [],
    requiresApiKey: false,
    requiresBaseUrl: false,
    external: false,
    description: 'Local Ollama runtime on 127.0.0.1:11434 when OLLAMA_ENABLED=true on the server.',
  },
};

export interface UserByoLlmConfig {
  userId: number;
  enabled: boolean;
  provider: ByoLlmProviderId;
  model: string;
  apiKey: string;
  baseUrl: string;
  supportsVision: boolean;
  temperature: number;
  maxTokens: number;
  verifiedAt: string | null;
  updatedAt: string;
}

export interface PublicByoLlmConfig {
  enabled: boolean;
  provider: ByoLlmProviderId;
  model: string;
  baseUrl: string;
  supportsVision: boolean;
  temperature: number;
  maxTokens: number;
  hasApiKey: boolean;
  apiKeyHint: string;
  verifiedAt: string | null;
  updatedAt: string;
}

const userByoStore = new Map<number, UserByoLlmConfig>();

export function isValidProviderId(raw: string): raw is ByoLlmProviderId {
  return Object.prototype.hasOwnProperty.call(BYO_PROVIDER_CATALOG, raw);
}

export function isValidModelId(model: string): boolean {
  return (
    Boolean(model) &&
    model.length <= 160 &&
    /^[A-Za-z0-9_.:/-]+$/.test(model) &&
    !model.includes('..')
  );
}

export function maskApiKey(key: string): string {
  const trimmed = key.trim();
  if (!trimmed) return '';
  if (trimmed.length <= 8) return '••••';
  return `${trimmed.slice(0, 4)}••••${trimmed.slice(-4)}`;
}

export function getServerKeyForProvider(provider: string): string {
  if (provider === 'gemini') return settings.geminiApiKey || (process.env.GEMINI_API_KEY || '').trim();
  if (provider === 'openai') return settings.openaiApiKey || (process.env.OPENAI_API_KEY || '').trim();
  if (provider === 'groq') return settings.groqApiKey || (process.env.GROQ_API_KEY || '').trim();
  if (provider === 'openrouter') return settings.openrouterApiKey || (process.env.OPENROUTER_API_KEY || '').trim();
  return '';
}

export function toPublicByoConfig(cfg: UserByoLlmConfig | null): PublicByoLlmConfig | null {
  if (!cfg) return null;
  return {
    enabled: cfg.enabled,
    provider: cfg.provider,
    model: cfg.model,
    baseUrl: cfg.baseUrl,
    supportsVision: cfg.supportsVision,
    temperature: cfg.temperature,
    maxTokens: cfg.maxTokens,
    hasApiKey: Boolean(cfg.apiKey),
    apiKeyHint: maskApiKey(cfg.apiKey),
    verifiedAt: cfg.verifiedAt,
    updatedAt: cfg.updatedAt,
  };
}

export function getUserByoLlm(userId?: number | null): UserByoLlmConfig | null {
  if (!userId) return null;
  return userByoStore.get(userId) || null;
}

export function saveUserByoLlm(
  userId: number,
  input: {
    enabled: boolean;
    provider: ByoLlmProviderId;
    model: string;
    apiKey?: string;
    clearApiKey?: boolean;
    baseUrl?: string;
    supportsVision?: boolean;
    temperature?: number;
    maxTokens?: number;
  }
): UserByoLlmConfig {
  const existing = userByoStore.get(userId) || null;
  const catalog = BYO_PROVIDER_CATALOG[input.provider];

  const cleanModel = (input.model || catalog.defaultModel).trim();
  if (!isValidModelId(cleanModel)) {
    throw new Error('Invalid model identifier.');
  }
  if (input.provider === 'gemini' && cleanModel.includes('/')) {
    throw new Error('Invalid Gemini model identifier.');
  }

  const normalizedBaseUrl = '';

  let resolvedKey = '';
  if (input.clearApiKey) {
    resolvedKey = '';
  } else if (typeof input.apiKey === 'string' && input.apiKey.trim()) {
    resolvedKey = input.apiKey.trim();
  } else if (existing && existing.provider === input.provider) {
    resolvedKey = existing.apiKey;
  }

  if (resolvedKey.length > 512) {
    throw new Error('API key exceeds maximum allowed length.');
  }

  const rawTemp = Number(input.temperature);
  const temperature = Number.isFinite(rawTemp) ? Math.min(1, Math.max(0, Number(rawTemp.toFixed(2)))) : 0.2;

  const rawTokens = Number(input.maxTokens);
  const maxTokens = Number.isFinite(rawTokens) ? Math.min(4096, Math.max(128, Math.round(rawTokens))) : 700;

  const supportsVision = catalog.visionModels.length > 0;

  const next: UserByoLlmConfig = {
    userId,
    enabled: Boolean(input.enabled),
    provider: input.provider,
    model: cleanModel,
    apiKey: resolvedKey,
    baseUrl: normalizedBaseUrl,
    supportsVision,
    temperature,
    maxTokens,
    verifiedAt:
      existing &&
      existing.provider === input.provider &&
      existing.model === cleanModel &&
      existing.apiKey === resolvedKey &&
      existing.baseUrl === normalizedBaseUrl
        ? existing.verifiedAt
        : null,
    updatedAt: new Date().toISOString(),
  };

  userByoStore.set(userId, next);
  return next;
}

export function markUserByoLlmVerified(
  userId: number,
  provider: ByoLlmProviderId,
  model: string
): UserByoLlmConfig | null {
  const existing = userByoStore.get(userId);
  if (!existing || existing.provider !== provider || existing.model !== model) {
    return existing || null;
  }
  const updated: UserByoLlmConfig = {
    ...existing,
    verifiedAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  userByoStore.set(userId, updated);
  return updated;
}

export function deleteUserByoLlm(userId: number): void {
  userByoStore.delete(userId);
}

const NON_CHAT_TOKENS = [
  'whisper',
  'tts',
  'orpheus',
  'embed',
  'moderation',
  'image',
  'dall-e',
  'realtime',
  'audio',
  'transcribe',
  'guard',
  'babbage',
  'davinci',
  'search',
  'diarize',
  'live',
];

function isChatModel(modelId: string): boolean {
  const low = modelId.toLowerCase();
  return !NON_CHAT_TOKENS.some((tok) => low.includes(tok));
}

async function parseProviderError(resp: Response): Promise<string> {
  let msg = '';
  try {
    let data: unknown = await resp.json();
    if (Array.isArray(data) && data.length > 0) data = data[0];
    if (typeof data === 'object' && data !== null) {
      const obj = data as Record<string, unknown>;
      const err = obj.error ?? obj;
      if (typeof err === 'object' && err !== null) {
        const errObj = err as Record<string, unknown>;
        msg = String(errObj.message || errObj.detail || JSON.stringify(err));
      } else {
        msg = String(err);
      }
    } else {
      msg = String(data);
    }
  } catch {
    msg = await resp.text().catch(() => '');
  }

  const clean = (msg || `HTTP ${resp.status}`).trim();
  const low = clean.toLowerCase();
  if (low.includes('experiencing high demand') || low.includes('unavailable')) {
    return 'This model is currently experiencing high demand upstream. Please try another model or retry shortly.';
  }
  return clean.slice(0, 240);
}

export async function fetchModelsForProvider(params: {
  provider: ByoLlmProviderId;
  apiKey?: string;
  baseUrl?: string;
  userId?: number | null;
}): Promise<{ models: string[]; source: 'provider_api' | 'preset' }> {
  const catalog = BYO_PROVIDER_CATALOG[params.provider];
  const saved = getUserByoLlm(params.userId);
  const resolvedKey =
    (params.apiKey || '').trim() ||
    (saved && saved.provider === params.provider ? saved.apiKey : '') ||
    getServerKeyForProvider(params.provider);

  if (params.provider === 'ollama') {
    if (settings.ollamaEnabled) {
      try {
        const resp = await fetch('http://127.0.0.1:11434/api/tags', {
          signal: AbortSignal.timeout(8000),
        });
        if (resp.ok) {
          const json = (await resp.json()) as { models?: Array<{ name?: string }> };
          const names = Array.from(
            new Set((json.models || []).map((m) => String(m.name || '').trim()).filter(Boolean))
          );
          if (names.length > 0) return { models: names, source: 'provider_api' };
        }
      } catch {
        // fallback to preset
      }
    }
    return { models: catalog.models, source: 'preset' };
  }

  if (!resolvedKey) {
    return { models: catalog.models, source: 'preset' };
  }

  if (params.provider === 'gemini') {
    try {
      const resp = await fetch('https://generativelanguage.googleapis.com/v1beta/models', {
        headers: { 'x-goog-api-key': resolvedKey },
        signal: AbortSignal.timeout(12_000),
      });
      if (resp.ok) {
        const json = (await resp.json()) as {
          models?: Array<{ name?: string; supportedGenerationMethods?: string[] }>;
        };
        const ids = Array.from(
          new Set(
            (json.models || [])
              .filter(
                (m) =>
                  Array.isArray(m.supportedGenerationMethods) &&
                  m.supportedGenerationMethods.includes('generateContent')
              )
              .map((m) => String(m.name || '').replace(/^models\//, '').trim())
              .filter((id) => Boolean(id) && isChatModel(id))
          )
        ).sort((a, b) => a.localeCompare(b));
        if (ids.length > 0) {
          return { models: ids, source: 'provider_api' };
        }
      }
    } catch {
      // fall back to preset
    }
    return { models: catalog.models, source: 'preset' };
  }

  const base = catalog.baseUrl;

  try {
    const resp = await fetch(`${base.replace(/\/+$/, '')}/models`, {
      headers: {
        Authorization: `Bearer ${resolvedKey}`,
        'Content-Type': 'application/json',
      },
      signal: AbortSignal.timeout(15_000),
    });
    if (resp.ok) {
      const json = (await resp.json()) as { data?: Array<{ id?: string }> };
      const dynamicIds = Array.from(
        new Set(
          (json.data || [])
            .map((m) => String(m.id || '').replace(/^models\//, '').trim())
            .filter((id) => Boolean(id) && isChatModel(id))
        )
      ).sort((a, b) => a.localeCompare(b));
      if (dynamicIds.length > 0) {
        return { models: dynamicIds, source: 'provider_api' };
      }
    }
  } catch {
    // fall back to preset
  }

  return { models: catalog.models, source: 'preset' };
}

export async function verifyLlmConnection(params: {
  provider: ByoLlmProviderId;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
  userId?: number | null;
}): Promise<{ ok: boolean; status: number; reason: string; latency_ms: number; model: string }> {
  const startedAt = Date.now();
  const catalog = BYO_PROVIDER_CATALOG[params.provider];
  const saved = getUserByoLlm(params.userId);
  const model = (
    params.model ||
    (saved?.provider === params.provider ? saved.model : '') ||
    catalog.defaultModel
  ).trim();

  if (!isValidModelId(model)) {
    return {
      ok: false,
      status: 400,
      reason: 'Invalid model identifier.',
      latency_ms: Date.now() - startedAt,
      model,
    };
  }
  if (params.provider === 'gemini' && model.includes('/')) {
    return {
      ok: false,
      status: 400,
      reason: 'Invalid Gemini model identifier.',
      latency_ms: Date.now() - startedAt,
      model,
    };
  }

  if (params.provider === 'ollama') {
    if (!settings.ollamaEnabled) {
      return {
        ok: false,
        status: 503,
        reason: 'Ollama is disabled on the server. Set OLLAMA_ENABLED=true to enable it.',
        latency_ms: Date.now() - startedAt,
        model,
      };
    }
    try {
      const resp = await fetch('http://127.0.0.1:11434/api/tags', {
        signal: AbortSignal.timeout(8000),
      });
      return {
        ok: resp.ok,
        status: resp.status,
        reason: resp.ok ? `Ollama reachable (${model})` : `Ollama returned HTTP ${resp.status}`,
        latency_ms: Date.now() - startedAt,
        model,
      };
    } catch (err) {
      return {
        ok: false,
        status: 502,
        reason: err instanceof Error ? err.message : 'Unable to reach local Ollama server.',
        latency_ms: Date.now() - startedAt,
        model,
      };
    }
  }

  const resolvedKey =
    (params.apiKey || '').trim() ||
    (saved && saved.provider === params.provider ? saved.apiKey : '') ||
    getServerKeyForProvider(params.provider);

  if (!resolvedKey) {
    return {
      ok: false,
      status: 400,
      reason: `Enter a ${catalog.label} API key or configure it on the server first.`,
      latency_ms: Date.now() - startedAt,
      model,
    };
  }

  try {
    if (params.provider === 'gemini') {
      const ai = createGeminiClient(resolvedKey);
      const response = await ai.models.generateContent({
        model,
        contents: 'Reply with OK.',
      });
      const text = (response.text ?? '').trim();
      return {
        ok: Boolean(text),
        status: text ? 200 : 502,
        reason: text ? `Verified Gemini model ${model}` : 'Gemini returned an empty response.',
        latency_ms: Date.now() - startedAt,
        model,
      };
    }

    const base = catalog.baseUrl;

    const payload: Record<string, unknown> = {
      model,
      messages: [{ role: 'user', content: 'Reply with OK.' }],
    };
    payload[params.provider === 'openai' ? 'max_completion_tokens' : 'max_tokens'] = 64;

    let resp = await fetch(`${base.replace(/\/+$/, '')}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${resolvedKey}`,
      },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(30_000),
    });

    if (resp.status === 503) {
      await new Promise((resolve) => setTimeout(resolve, 500));
      resp = await fetch(`${base.replace(/\/+$/, '')}/chat/completions`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${resolvedKey}`,
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(30_000),
      });
    }

    if (resp.ok) {
      try {
        let jsonPayload: unknown = await resp.json();
        if (Array.isArray(jsonPayload) && jsonPayload.length > 0) jsonPayload = jsonPayload[0];
        if (typeof jsonPayload === 'object' && jsonPayload !== null && 'error' in jsonPayload) {
          const errVal = (jsonPayload as Record<string, unknown>).error;
          const errMsg =
            typeof errVal === 'object' && errVal !== null
              ? String((errVal as Record<string, unknown>).message || 'Upstream error.')
              : String(errVal);
          return {
            ok: false,
            status: 502,
            reason: `Model error: ${errMsg.slice(0, 200)}`,
            latency_ms: Date.now() - startedAt,
            model,
          };
        }
      } catch {
        // Ignore JSON inspection error on OK response
      }
      return {
        ok: true,
        status: 200,
        reason: `Verified ${catalog.label} model ${model}`,
        latency_ms: Date.now() - startedAt,
        model,
      };
    }

    const provErr = await parseProviderError(resp);
    let reason = provErr;
    if (resp.status === 401) {
      reason = 'The provider rejected the API key.';
    } else if (resp.status === 403) {
      reason = 'This API key is not permitted to access the selected model.';
    } else if (resp.status === 404) {
      reason = 'Model or endpoint not found.';
    } else if (resp.status === 429) {
      reason = 'Provider rate limit reached or quota exhausted.';
    }

    return {
      ok: false,
      status: resp.status,
      reason,
      latency_ms: Date.now() - startedAt,
      model,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    const isAuth = /401|403|api_key_invalid|permission_denied/i.test(msg);
    return {
      ok: false,
      status: isAuth ? 401 : 502,
      reason: isAuth
        ? 'The provider rejected the API key.'
        : 'Could not reach the provider within timeout. Check the key, model, or network.',
      latency_ms: Date.now() - startedAt,
      model,
    };
  }
}
