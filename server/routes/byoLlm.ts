import { Router } from 'express';
import { type AuthedRequest, getCurrentUser } from '../auth.ts';
import {
  BYO_PROVIDER_CATALOG,
  deleteUserByoLlm,
  fetchModelsForProvider,
  getServerKeyForProvider,
  getUserByoLlm,
  isValidProviderId,
  markUserByoLlmVerified,
  saveUserByoLlm,
  toPublicByoConfig,
  verifyLlmConnection,
} from '../services/byoLlm.ts';
import { settings } from '../config.ts';

export const byoLlmRouter = Router();

function buildCatalogList(userId: number) {
  const saved = getUserByoLlm(userId);
  return Object.values(BYO_PROVIDER_CATALOG).map((entry) => {
    const serverReady =
      entry.id === 'ollama' ? settings.ollamaEnabled : Boolean(getServerKeyForProvider(entry.id));
    const byoReady =
      Boolean(saved && saved.provider === entry.id && (entry.id === 'ollama' ? settings.ollamaEnabled : Boolean(saved.apiKey)));
    return {
      ...entry,
      serverConfigured: serverReady,
      byoConfigured: byoReady,
      configured: byoReady || serverReady,
      keySource: byoReady ? 'byo' : serverReady ? 'server' : 'none',
    };
  });
}

byoLlmRouter.get('/api/llm/config', getCurrentUser, (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const saved = getUserByoLlm(userId);
  const providers = buildCatalogList(userId);

  const hasActiveByo =
    Boolean(saved?.enabled) &&
    Boolean(saved && (saved.provider === 'ollama' ? settings.ollamaEnabled : Boolean(saved.apiKey)));
  const hasServerLlm = providers.some((p) => p.serverConfigured);

  res.json({
    config: toPublicByoConfig(saved),
    providers,
    activeSource: hasActiveByo ? 'byo' : hasServerLlm ? 'server' : 'local',
  });
});

byoLlmRouter.put('/api/llm/config', getCurrentUser, (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const body = (req.body || {}) as Record<string, unknown>;
  const rawProvider = String(body.provider || 'gemini').toLowerCase().trim();

  if (!isValidProviderId(rawProvider)) {
    res.status(400).json({ detail: `Unsupported LLM provider '${rawProvider}'.` });
    return;
  }

  try {
    const saved = saveUserByoLlm(userId, {
      enabled: body.enabled !== false,
      provider: rawProvider,
      model: typeof body.model === 'string' ? body.model : BYO_PROVIDER_CATALOG[rawProvider].defaultModel,
      apiKey: typeof body.apiKey === 'string' ? body.apiKey : undefined,
      clearApiKey: body.clearApiKey === true,
      baseUrl: typeof body.baseUrl === 'string' ? body.baseUrl : undefined,
      supportsVision: typeof body.supportsVision === 'boolean' ? body.supportsVision : undefined,
      temperature: typeof body.temperature === 'number' ? body.temperature : Number(body.temperature),
      maxTokens: typeof body.maxTokens === 'number' ? body.maxTokens : Number(body.maxTokens),
    });

    res.json({
      ok: true,
      config: toPublicByoConfig(saved),
      providers: buildCatalogList(userId),
    });
  } catch (err) {
    res.status(400).json({
      detail: err instanceof Error ? err.message : 'Invalid LLM configuration.',
    });
  }
});

byoLlmRouter.delete('/api/llm/config', getCurrentUser, (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  deleteUserByoLlm(userId);
  res.json({
    ok: true,
    config: null,
    providers: buildCatalogList(userId),
  });
});

byoLlmRouter.post('/api/llm/models', getCurrentUser, async (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const body = (req.body || {}) as Record<string, unknown>;
  const rawProvider = String(body.provider || req.query?.provider || 'gemini').toLowerCase().trim();

  if (!isValidProviderId(rawProvider)) {
    res.status(400).json({ ok: false, detail: `Unknown provider '${rawProvider}'.` });
    return;
  }

  try {
    const out = await fetchModelsForProvider({
      provider: rawProvider,
      apiKey: typeof body.apiKey === 'string' ? body.apiKey : undefined,
      baseUrl: typeof body.baseUrl === 'string' ? body.baseUrl : undefined,
      userId,
    });
    res.json({ ok: true, provider: rawProvider, models: out.models, source: out.source });
  } catch (err) {
    res.status(400).json({
      ok: false,
      provider: rawProvider,
      detail: err instanceof Error ? err.message : 'Unable to fetch models for this provider.',
    });
  }
});

byoLlmRouter.post('/api/llm/test', getCurrentUser, async (req: AuthedRequest, res) => {
  const userId = req.currentUser!.id;
  const body = (req.body || {}) as Record<string, unknown>;
  const saved = getUserByoLlm(userId);
  const rawProvider = String(body.provider || saved?.provider || 'gemini').toLowerCase().trim();

  if (!isValidProviderId(rawProvider)) {
    res.status(400).json({ ok: false, status: 400, reason: `Unsupported provider: ${rawProvider}` });
    return;
  }

  const model = typeof body.model === 'string' ? body.model : undefined;
  const result = await verifyLlmConnection({
    provider: rawProvider,
    model,
    apiKey: typeof body.apiKey === 'string' ? body.apiKey : undefined,
    baseUrl: typeof body.baseUrl === 'string' ? body.baseUrl : undefined,
    userId,
  });

  if (result.ok && saved && saved.provider === rawProvider && saved.model === result.model) {
    markUserByoLlmVerified(userId, rawProvider, result.model);
  }

  res.status(result.ok ? 200 : result.status || 400).json(result);
});
