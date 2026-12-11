import fs from 'node:fs';
import path from 'node:path';
import {
  runAIMailAnalyzer,
  runTextPatternCheck,
  runUrlReputation,
  runYaraRules,
} from './analyzers.ts';
import { analyzerResultsToProbability, extractSingleUrl, fuseAll } from './fusion.ts';

export type DatasetItemType = 'url' | 'email' | 'sms' | 'script';
export type DatasetLabel = 'phishing' | 'benign';

export interface DatasetRecord {
  id: string;
  type: DatasetItemType;
  content: string;
  label: DatasetLabel;
  split: string;
  source: string;
}

export interface DatasetManifestEntry {
  id: string;
  name: string;
  origin: string;
  type: DatasetItemType;
  file: string;
  total: number;
  phishing: number;
  benign: number;
}

export interface DatasetManifest {
  generated_at: string;
  datasets: DatasetManifestEntry[];
  total_records: number;
}

export interface DatasetMatch {
  matched: true;
  id: string;
  type: DatasetItemType;
  ground_truth: DatasetLabel;
  split: string;
  source: string;
}

export interface DatasetQueryOptions {
  type?: 'all' | DatasetItemType;
  label?: 'all' | DatasetLabel;
  split?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

export interface EvaluationItemResult {
  id: string;
  type: DatasetItemType;
  content: string;
  ground_truth: DatasetLabel;
  predicted: DatasetLabel;
  phishing_score: number;
  correct: boolean;
  latency_ms: number;
}

export interface EvaluationReport {
  type: 'all' | DatasetItemType;
  split: string;
  sample_size: number;
  correct: number;
  accuracy: number;
  precision: number;
  recall: number;
  f1_score: number;
  confusion_matrix: {
    tp: number;
    fp: number;
    tn: number;
    fn: number;
  };
  avg_latency_ms: number;
  total_latency_ms: number;
  results: EvaluationItemResult[];
}

function normalizeUrlKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/^www\./, '')
    .replace(/\/+$/, '');
}

function normalizeTextKey(raw: string): string {
  return raw.replace(/\s+/g, ' ').trim().toLowerCase();
}

export class KaggleDatasetService {
  private manifest: DatasetManifest | null = null;
  private urls: DatasetRecord[] = [];
  private emails: DatasetRecord[] = [];
  private sms: DatasetRecord[] = [];
  private scripts: DatasetRecord[] = [];
  private interleavedAll: DatasetRecord[] = [];
  private urlIndex = new Map<string, DatasetRecord>();
  private textIndex = new Map<string, DatasetRecord>();

  constructor(dataDir?: string) {
    const defaultDir = fs.existsSync(path.resolve(process.cwd(), 'server', 'data', 'kaggle_dataset_manifest.json'))
      ? path.resolve(process.cwd(), 'server', 'data')
      : path.resolve(process.cwd(), 'data');
    this.load(dataDir || defaultDir);
  }

  private readJsonSafe<T>(filePath: string, fallback: T): T {
    try {
      if (!fs.existsSync(filePath)) return fallback;
      return JSON.parse(fs.readFileSync(filePath, 'utf8')) as T;
    } catch {
      return fallback;
    }
  }

  private load(dataDir: string): void {
    this.manifest = this.readJsonSafe<DatasetManifest | null>(
      path.join(dataDir, 'kaggle_dataset_manifest.json'),
      null
    );
    this.urls = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_urls.json'), []);
    this.emails = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_emails.json'), []);
    this.sms = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_sms.json'), []);
    this.scripts = this.readJsonSafe<DatasetRecord[]>(path.join(dataDir, 'kaggle_phishing_scripts.json'), []);

    for (const r of this.urls) {
      const key = normalizeUrlKey(r.content);
      if (key) this.urlIndex.set(key, r);
      const rawLower = r.content.trim().toLowerCase();
      if (rawLower) this.urlIndex.set(rawLower, r);
    }

    for (const r of [...this.emails, ...this.sms, ...this.scripts]) {
      const key = normalizeTextKey(r.content);
      if (key) this.textIndex.set(key, r);
    }

    const maxLen = Math.max(this.urls.length, this.emails.length, this.sms.length, this.scripts.length);
    const merged: DatasetRecord[] = [];
    for (let i = 0; i < maxLen; i++) {
      if (i < this.urls.length) merged.push(this.urls[i]);
      if (i < this.emails.length) merged.push(this.emails[i]);
      if (i < this.sms.length) merged.push(this.sms[i]);
      if (i < this.scripts.length) merged.push(this.scripts[i]);
    }
    this.interleavedAll = merged;
  }

  getSummary() {
    const all = this.interleavedAll;
    const totalPhishing = all.filter((x) => x.label === 'phishing').length;
    const totalBenign = all.filter((x) => x.label === 'benign').length;

    return {
      loaded: all.length > 0,
      generated_at: this.manifest?.generated_at || null,
      total_records: all.length,
      breakdown: {
        phishing: totalPhishing,
        benign: totalBenign,
        by_type: {
          url: this.urls.length,
          email: this.emails.length,
          sms: this.sms.length,
          script: this.scripts.length,
        },
      },
      datasets: this.manifest?.datasets || [],
    };
  }

  lookupUrl(url: string): DatasetMatch | null {
    const trimmed = url.trim().toLowerCase();
    const norm = normalizeUrlKey(url);
    const hit = this.urlIndex.get(trimmed) || this.urlIndex.get(norm);
    if (!hit) return null;
    return {
      matched: true,
      id: hit.id,
      type: hit.type,
      ground_truth: hit.label,
      split: hit.split,
      source: hit.source,
    };
  }

  lookupText(text: string): DatasetMatch | null {
    const norm = normalizeTextKey(text);
    if (!norm) return null;
    const hit = this.textIndex.get(norm);
    if (!hit) return null;
    return {
      matched: true,
      id: hit.id,
      type: hit.type,
      ground_truth: hit.label,
      split: hit.split,
      source: hit.source,
    };
  }

  querySamples(opts: DatasetQueryOptions = {}) {
    const type = opts.type || 'all';
    const label = opts.label || 'all';
    const split = (opts.split || 'all').toLowerCase();
    const q = (opts.q || '').trim().toLowerCase();
    const limit = Math.min(100, Math.max(1, Number(opts.limit) || 24));
    const offset = Math.max(0, Number(opts.offset) || 0);

    let pool: DatasetRecord[];
    if (type === 'url') pool = this.urls;
    else if (type === 'email') pool = this.emails;
    else if (type === 'sms') pool = this.sms;
    else if (type === 'script') pool = this.scripts;
    else pool = this.interleavedAll;

    const filtered = pool.filter((item) => {
      if (label !== 'all' && item.label !== label) return false;
      if (split !== 'all' && item.split.toLowerCase() !== split) return false;
      if (q && !item.content.toLowerCase().includes(q) && !item.id.toLowerCase().includes(q)) {
        return false;
      }
      return true;
    });

    const items = filtered.slice(offset, offset + limit);
    return {
      total_dataset: this.interleavedAll.length,
      filtered_total: filtered.length,
      limit,
      offset,
      items,
    };
  }

  async evaluateBatch(
    opts: { type?: 'all' | DatasetItemType; limit?: number; split?: string } = {}
  ): Promise<EvaluationReport> {
    const type = opts.type || 'all';
    const split = opts.split || 'all';
    const targetLimit = Math.min(60, Math.max(4, Number(opts.limit) || 20));

    let pool: DatasetRecord[];
    if (type === 'url') pool = this.urls;
    else if (type === 'email') pool = this.emails;
    else if (type === 'sms') pool = this.sms;
    else if (type === 'script') pool = this.scripts;
    else pool = this.interleavedAll;

    if (split !== 'all') {
      const splitFiltered = pool.filter((r) => r.split.toLowerCase() === split.toLowerCase());
      if (splitFiltered.length > 0) pool = splitFiltered;
    }

    const phishingPool = pool.filter((r) => r.label === 'phishing');
    const benignPool = pool.filter((r) => r.label === 'benign');
    const half = Math.floor(targetLimit / 2);

    const pickSpread = (arr: DatasetRecord[], count: number): DatasetRecord[] => {
      if (arr.length <= count) return arr.slice(0, count);
      const step = Math.max(1, Math.floor(arr.length / count));
      const out: DatasetRecord[] = [];
      for (let i = 0; i < arr.length && out.length < count; i += step) {
        out.push(arr[i]);
      }
      return out;
    };

    const chosenPhish = pickSpread(phishingPool, half);
    const chosenBenign = pickSpread(benignPool, targetLimit - chosenPhish.length);
    const batch: DatasetRecord[] = [];
    const maxN = Math.max(chosenPhish.length, chosenBenign.length);
    for (let i = 0; i < maxN; i++) {
      if (i < chosenPhish.length) batch.push(chosenPhish[i]);
      if (i < chosenBenign.length) batch.push(chosenBenign[i]);
    }

    const totalStart = process.hrtime.bigint();
    const results: EvaluationItemResult[] = [];
    let tp = 0;
    let fp = 0;
    let tn = 0;
    let fn = 0;

    for (const item of batch) {
      const itemStart = process.hrtime.bigint();
      let phishingScore = 0.3;

      if (item.type === 'url') {
        const urlReport = await runUrlReputation({ value: item.content }, { skipExternalLookups: true });
        phishingScore = analyzerResultsToProbability([urlReport]) ?? 0.3;
      } else {
        const textReports = [
          runAIMailAnalyzer({ body: item.content, value: item.content }),
          runTextPatternCheck({ body: item.content, value: item.content }),
          runYaraRules({ body: item.content, value: item.content }),
        ];
        const textP = analyzerResultsToProbability(textReports);
        const embeddedUrl = extractSingleUrl(item.content);
        let urlP: number | null = null;
        if (embeddedUrl) {
          const urlReport = await runUrlReputation({ value: embeddedUrl }, { skipExternalLookups: true });
          urlP = analyzerResultsToProbability([urlReport]);
        }
        const fused = fuseAll(textP, urlP, null, null, 0.75);
        phishingScore = fused.fused_prob;
      }

      const latencyMs = Number((Number(process.hrtime.bigint() - itemStart) / 1e6).toFixed(1));
      const predicted: DatasetLabel = phishingScore >= 0.5 ? 'phishing' : 'benign';
      const correct = predicted === item.label;

      if (item.label === 'phishing' && predicted === 'phishing') tp++;
      else if (item.label === 'benign' && predicted === 'phishing') fp++;
      else if (item.label === 'benign' && predicted === 'benign') tn++;
      else fn++;

      results.push({
        id: item.id,
        type: item.type,
        content: item.content,
        ground_truth: item.label,
        predicted,
        phishing_score: Number(phishingScore.toFixed(4)),
        correct,
        latency_ms: latencyMs,
      });
    }

    const totalLatencyMs = Number((Number(process.hrtime.bigint() - totalStart) / 1e6).toFixed(1));
    const sampleSize = results.length;
    const correctCount = tp + tn;
    const accuracy = sampleSize > 0 ? Number((correctCount / sampleSize).toFixed(4)) : 0;
    const precision = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 1;
    const recall = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 1;
    const f1Score =
      precision + recall > 0 ? Number(((2 * precision * recall) / (precision + recall)).toFixed(4)) : 0;
    const avgLatencyMs = sampleSize > 0 ? Number((totalLatencyMs / sampleSize).toFixed(1)) : 0;

    return {
      type,
      split,
      sample_size: sampleSize,
      correct: correctCount,
      accuracy,
      precision,
      recall,
      f1_score: f1Score,
      confusion_matrix: { tp, fp, tn, fn },
      avg_latency_ms: avgLatencyMs,
      total_latency_ms: totalLatencyMs,
      results,
    };
  }
}

export const datasetService = new KaggleDatasetService();
