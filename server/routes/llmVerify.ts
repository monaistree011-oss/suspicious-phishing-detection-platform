import { Router } from 'express';
import { type AuthedRequest, getCurrentUser } from '../auth.ts';
import {
  fetchModelsForProvider,
  isValidProviderId,
  markUserByoLlmVerified,
  verifyLlmConnection,
} from '../services/byoLlm.ts';

export const llmVerifyRouter = Router();

llmVerifyRouter.get('/models', getCurrentUser, async (req: AuthedRequest, res) => {
  const provider = String(req.query?.provider || 'gemini').toLowerCase().trim();
  if (!isValidProviderId(provider)) {
    res.status(400).json({ ok: false, detail: `Unknown provider '${provider}'.` });
    return;
  }

  try {
    const out = await fetchModelsForProvider({
      provider,
      userId: req.currentUser?.id,
    });
    res.json({ ok: true, provider, models: out.models, source: out.source });
  } catch (err) {
    res.status(400).json({
      ok: false,
      detail: err instanceof Error ? err.message : 'Unable to fetch provider models.',
    });
  }
});

llmVerifyRouter.post('/verify', getCurrentUser, async (req: AuthedRequest, res) => {
  const body = (req.body || {}) as Record<string, unknown>;
  const provider = String(req.query?.provider || body.provider || 'gemini').toLowerCase().trim();
  const model = String(req.query?.model || body.model || '').trim();

  if (!isValidProviderId(provider)) {
    res.status(400).json({ ok: false, status: 400, reason: `Unsupported provider: ${provider}` });
    return;
  }

  const result = await verifyLlmConnection({
    provider,
    model: model || undefined,
    apiKey: typeof body.apiKey === 'string' ? body.apiKey : undefined,
    baseUrl: typeof body.baseUrl === 'string' ? body.baseUrl : undefined,
    userId: req.currentUser?.id,
  });

  if (result.ok && req.currentUser?.id) {
    markUserByoLlmVerified(req.currentUser.id, provider, result.model);
  }

  res.status(result.ok ? 200 : result.status || 400).json(result);
});
