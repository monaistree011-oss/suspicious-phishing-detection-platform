import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import 'dotenv/config';

const envPath = path.resolve(process.cwd(), '.env');

export function getEnvValue(name: string): string {
  const fromEnv = (process.env[name] || '').trim();
  if (fromEnv) return fromEnv;
  try {
    if (fs.existsSync(envPath)) {
      const parsed = dotenv.parse(fs.readFileSync(envPath, 'utf-8'));
      const val = (parsed[name] || '').trim();
      if (val) return val;
    }
  } catch {
    // ignore .env read errors
  }
  return '';
}

export const settings = {
  orgName: process.env.ORG_NAME || 'Meridian Group',
  reportAddress: process.env.REPORT_ADDRESS || 'suspicious@meridian.example',
  appName: process.env.APP_NAME || 'Suspicious',
  appVersion: process.env.APP_VERSION || '2.4.0',
  secretKey: process.env.SECRET_KEY || 'dev-suspicious-secret-key-change-me',
  get vtApiKey(): string {
    return getEnvValue('VT_API_KEY') || getEnvValue('VIRUSTOTAL_API_KEY');
  },
  get abuseIpdbApiKey(): string {
    return getEnvValue('ABUSEIPDB_API_KEY');
  },
  get geminiApiKey(): string {
    return getEnvValue('GEMINI_API_KEY');
  },
  get openaiApiKey(): string {
    return getEnvValue('OPENAI_API_KEY');
  },
  get groqApiKey(): string {
    return getEnvValue('GROQ_API_KEY');
  },
  get openrouterApiKey(): string {
    return getEnvValue('OPENROUTER_API_KEY');
  },
  get ollamaEnabled(): boolean {
    return getEnvValue('OLLAMA_ENABLED').toLowerCase() === 'true';
  },
};
