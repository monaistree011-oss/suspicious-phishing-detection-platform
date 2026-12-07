import axios from 'axios';
import {
  AppConfig,
  CampaignsData,
  DashboardData,
  Submission,
  SubmissionStatus,
  User,
  Verdict,
} from '../types';

export const api = axios.create({
  baseURL: '/api',
  withCredentials: true,
  timeout: 8000,
});

export async function fetchHealth(): Promise<AppConfig & { status: string }> {
  const { data } = await api.get('/health');
  return data;
}

export async function fetchConfig(): Promise<AppConfig> {
  const { data } = await api.get('/config');
  return data;
}

export async function apiLoginSSO(): Promise<User> {
  const { data } = await api.post('/auth/sso');
  return data;
}

export async function apiLoginLocal(username: string, password: string): Promise<User> {
  const { data } = await api.post('/auth/login', { username, password });
  return data;
}

export async function apiLogout(): Promise<void> {
  await api.post('/auth/logout');
}

export async function apiGetMe(): Promise<User> {
  const { data } = await api.get('/me');
  return data;
}

export async function apiUpdateMe(payload: { name?: string; country?: string | null }): Promise<User> {
  const { data } = await api.patch('/me', payload);
  return data;
}

export async function apiListSubmissions(limit = 50): Promise<Submission[]> {
  const { data } = await api.get('/submissions', { params: { limit } });
  return data;
}

export async function apiCreateIndicatorSubmission(
  indicatorsText: string,
  context: string
): Promise<Submission> {
  const { data } = await api.post('/submissions', {
    indicators_text: indicatorsText,
    context: context || null,
  }, { timeout: 120000 });
  return data;
}

export async function apiUploadArtifactSubmission(
  file: File,
  context: string
): Promise<Submission> {
  const form = new FormData();
  form.append('file', file);
  if (context) form.append('context', context);
  const { data } = await api.post('/submissions/upload', form, {
    timeout: 120000,
  });
  return data;
}

export async function apiAddComment(
  submissionId: number,
  body: string,
  isInternal: boolean
) {
  const { data } = await api.post(`/submissions/${submissionId}/comments`, {
    body,
    is_internal: isInternal,
  });
  return data;
}

export async function apiListInvestigation(limit = 50): Promise<Submission[]> {
  const { data } = await api.get('/investigation', { params: { limit } });
  return data;
}

export async function apiUpdateInvestigationCase(
  submissionId: number,
  updates: { verdict?: Verdict; status?: SubmissionStatus; context?: string }
): Promise<Submission> {
  const { data } = await api.patch(`/investigation/${submissionId}`, updates);
  return data;
}

export async function apiGetDashboard(
  month: number,
  year: number,
  scope: string
): Promise<DashboardData> {
  const { data } = await api.get('/dashboard', { params: { month, year, scope } });
  return data;
}

export async function apiGetCampaigns(period = 15): Promise<CampaignsData> {
  const { data } = await api.get('/campaigns', { params: { period } });
  return data;
}
