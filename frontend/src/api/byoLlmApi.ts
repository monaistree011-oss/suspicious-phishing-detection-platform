import { api } from './client';
import { extractApiError, formatErrorMessage } from './multimodalApi';

export type ByoLlmProviderId =
  | 'gemini'
  | 'openai'
  | 'groq'
  | 'openrouter'
  | 'ollama';

export interface ByoLlmCatalogEntry {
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
  serverConfigured: boolean;
  byoConfigured: boolean;
  configured: boolean;
  keySource: 'byo' | 'server' | 'none';
}

export interface ByoLlmConfig {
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

export interface ByoLlmConfigResponse {
  config: ByoLlmConfig | null;
  providers: ByoLlmCatalogEntry[];
  activeSource: 'byo' | 'server' | 'local';
}

export interface ByoLlmSavePayload {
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

export async function getByoLlmConfig(): Promise<ByoLlmConfigResponse> {
  const { data } = await api.get<ByoLlmConfigResponse>('/llm/config');
  return data;
}

export async function saveByoLlmConfig(
  payload: ByoLlmSavePayload
): Promise<{ ok: boolean; config: ByoLlmConfig | null; providers: ByoLlmCatalogEntry[] }> {
  const { data } = await api.put<{
    ok: boolean;
    config: ByoLlmConfig | null;
    providers: ByoLlmCatalogEntry[];
  }>('/llm/config', payload, { timeout: 20_000 });
  return data;
}

export async function deleteByoLlmConfig(): Promise<{
  ok: boolean;
  config: null;
  providers: ByoLlmCatalogEntry[];
}> {
  const { data } = await api.delete<{
    ok: boolean;
    config: null;
    providers: ByoLlmCatalogEntry[];
  }>('/llm/config');
  return data;
}

export async function fetchByoProviderModels(params: {
  provider: ByoLlmProviderId;
  apiKey?: string;
  baseUrl?: string;
}): Promise<{ ok: boolean; models?: string[]; source?: string; reason?: string }> {
  try {
    const { data } = await api.post<{
      ok: boolean;
      models?: string[];
      source?: string;
      detail?: string;
    }>('/llm/models', params, { timeout: 30_000 });
    return { ok: true, models: data.models || [], source: data.source };
  } catch (err) {
    return { ok: false, reason: extractApiError(err) };
  }
}

export async function testByoLlmConnection(params: {
  provider: ByoLlmProviderId;
  model?: string;
  apiKey?: string;
  baseUrl?: string;
}): Promise<{ ok: boolean; status?: number; reason: string; latency_ms?: number; model?: string }> {
  try {
    const { data } = await api.post<{
      ok: boolean;
      status?: number;
      reason: string;
      latency_ms?: number;
      model?: string;
    }>('/llm/test', params, { timeout: 40_000 });
    return {
      ...data,
      reason: data.reason ? formatErrorMessage(data.reason) : 'Connection verified.',
    };
  } catch (err) {
    return {
      ok: false,
      reason: extractApiError(err),
    };
  }
}
