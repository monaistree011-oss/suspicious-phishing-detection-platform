import fs from 'node:fs';
import path from 'node:path';
import { settings } from '../config.ts';
import { scanBufferWithYara } from './yaraEngine.ts';

export interface AnalyzerResult {
  analyzer_name: string;
  analyzer_title: string;
  tier: number;
  verdict: 'malicious' | 'suspicious' | 'clean' | 'inconclusive';
  risk_label: 'High risk' | 'Needs attention' | 'Clean' | 'No detections' | 'Unknown';
  counted: boolean;
  status: 'SUCCESS' | 'ERROR' | 'UNAVAILABLE';
  confidence: number;
  note: string;
  evidence: Record<string, unknown>;
}

interface HashBlocklistEntry {
  kind: 'eicar' | 'blocklist';
  note: string;
}

const DEFAULT_HASH_BLOCKLIST: Record<string, HashBlocklistEntry> = {
  '44d88612fea8a8f36de82e1278abb02f': {
    kind: 'eicar',
    note: 'Matches the harmless EICAR antivirus test file (MD5); this is not malware.',
  },
  '3395856ce81f2b7382dee72602f798b642f14140': {
    kind: 'eicar',
    note: 'Matches the harmless EICAR antivirus test file (SHA-1); this is not malware.',
  },
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f': {
    kind: 'eicar',
    note: 'Matches the harmless EICAR antivirus test file (SHA-256); this is not malware.',
  },
};

const BLOCKLIST_PATH = path.resolve(process.cwd(), 'server', 'data', 'hash_blocklist.txt');
let cachedBlocklistMtime = -1;
let cachedBlocklist = new Map<string, HashBlocklistEntry>(Object.entries(DEFAULT_HASH_BLOCKLIST));

function getHashBlocklist(): Map<string, HashBlocklistEntry> {
  try {
    const stat = fs.statSync(BLOCKLIST_PATH);
    if (stat.mtimeMs === cachedBlocklistMtime) {
      return cachedBlocklist;
    }
    const next = new Map<string, HashBlocklistEntry>(Object.entries(DEFAULT_HASH_BLOCKLIST));
    const lines = fs.readFileSync(BLOCKLIST_PATH, 'utf-8').split(/\r?\n/);
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const parts = line.split('|').map((p) => p.trim());
      const hash = (parts[0] || '').toLowerCase();
      if (!/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/.test(hash)) continue;
      const kind = parts[1]?.toLowerCase() === 'eicar' ? 'eicar' : 'blocklist';
      const note =
        parts[2] ||
        (kind === 'eicar'
          ? 'Matches the harmless EICAR antivirus test file; this is not malware.'
          : 'Matched known threat hash in local blocklist.');
      next.set(hash, { kind, note });
    }
    cachedBlocklist = next;
    cachedBlocklistMtime = stat.mtimeMs;
    return cachedBlocklist;
  } catch {
    return cachedBlocklist;
  }
}

const EICAR_SIGNATURE = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const ENCODED_POWERSHELL_RE = /\bpowershell(?:\.exe)?\s+(?:-[a-z]+\s+){0,4}-(?:enc|encodedcommand)\s+[a-z0-9+/=]{20,}/i;

function sequenceSimilarity(a: string, b: string): number {
  if (!a && !b) return 1;
  if (!a || !b) return 0;
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      if (a[i - 1] === b[j - 1]) dp[i][j] = dp[i - 1][j - 1] + 1;
      else dp[i][j] = Math.max(dp[i - 1][j], dp[i][j - 1]);
    }
  }
  return (2 * dp[m][n]) / (m + n);
}

const HASH_HEX_RE = /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/;

function buildVirusTotalStatsResult(
  algorithm: string,
  value: string,
  stats: Record<string, unknown>,
  attrs?: { meaningful_name?: string; type_description?: string }
): AnalyzerResult | null {
  if (typeof stats.malicious !== 'number' || typeof stats.suspicious !== 'number') {
    return null;
  }
  const mal = stats.malicious;
  const suspicious = stats.suspicious;
  const harmless = typeof stats.harmless === 'number' ? stats.harmless : 0;
  const undetected = typeof stats.undetected === 'number' ? stats.undetected : 0;
  const totalEngines = mal + suspicious + harmless + undetected;
  if (totalEngines <= 0) return null;

  const vtUrl = `https://www.virustotal.com/gui/file/${value}`;

  if (mal > 0 || suspicious > 0) {
    const isMalicious = mal >= 3;
    return {
      analyzer_name: 'HashLookup',
      analyzer_title: 'Hash check',
      tier: 1,
      verdict: isMalicious ? 'malicious' : 'suspicious',
      risk_label: isMalicious ? 'High risk' : 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: isMalicious ? Math.min(98, 70 + mal * 2) : 60,
      note: `VirusTotal reports ${mal} malicious and ${suspicious} suspicious engine results (${mal + suspicious}/${totalEngines} flagged); review the detections.`,
      evidence: {
        algorithm,
        hash: value,
        source: 'virustotal',
        virustotal_status: 'checked',
        detections: `${mal + suspicious}/${totalEngines}`,
        malicious: mal,
        suspicious,
        harmless,
        undetected,
        meaningful_name: attrs?.meaningful_name,
        type_description: attrs?.type_description,
        vt_url: vtUrl,
      },
    };
  }

  return {
    analyzer_name: 'HashLookup',
    analyzer_title: 'Hash check',
    tier: 1,
    verdict: 'clean',
    risk_label: 'No detections',
    counted: true,
    status: 'SUCCESS',
    confidence: 0,
    note: `VirusTotal reported 0 detections across ${totalEngines} engines; this does not guarantee safety.`,
    evidence: {
      algorithm,
      hash: value,
      source: 'virustotal',
      virustotal_status: 'checked',
      detections: `0/${totalEngines}`,
      malicious: 0,
      suspicious: 0,
      harmless,
      undetected,
      meaningful_name: attrs?.meaningful_name,
      type_description: attrs?.type_description,
      vt_url: vtUrl,
    },
  };
}

async function fetchVirusTotalFileReport(
  apiKey: string,
  hash: string
): Promise<{
  kind: 'checked' | 'pending' | 'not_found' | 'error';
  httpStatus?: number;
  result?: AnalyzerResult;
}> {
  const algorithm = hash.length === 32 ? 'MD5' : hash.length === 40 ? 'SHA1' : 'SHA256';
  const resp = await fetch(`https://www.virustotal.com/api/v3/files/${hash}`, {
    headers: { 'x-apikey': apiKey },
    signal: AbortSignal.timeout(8000),
  });
  if (resp.status === 404) {
    return { kind: 'not_found', httpStatus: 404 };
  }
  if (!resp.ok) {
    return { kind: 'error', httpStatus: resp.status };
  }
  const json = (await resp.json()) as {
    data?: {
      attributes?: {
        last_analysis_stats?: Record<string, unknown>;
        meaningful_name?: string;
        type_description?: string;
      };
    };
  };
  const attrs = json?.data?.attributes;
  const stats = attrs?.last_analysis_stats;
  if (stats) {
    const built = buildVirusTotalStatsResult(algorithm, hash, stats, attrs);
    if (built) return { kind: 'checked', result: built };
  }
  return { kind: 'pending' };
}

async function fetchVirusTotalAnalysis(
  apiKey: string,
  analysisId: string,
  hash: string
): Promise<{
  kind: 'checked' | 'pending' | 'error';
  httpStatus?: number;
  result?: AnalyzerResult;
}> {
  const algorithm = hash.length === 32 ? 'MD5' : hash.length === 40 ? 'SHA1' : 'SHA256';
  const resp = await fetch(
    `https://www.virustotal.com/api/v3/analyses/${encodeURIComponent(analysisId)}`,
    {
      headers: { 'x-apikey': apiKey },
      signal: AbortSignal.timeout(8000),
    }
  );
  if (!resp.ok) {
    return { kind: 'error', httpStatus: resp.status };
  }
  const json = (await resp.json()) as {
    data?: {
      attributes?: {
        status?: string;
        stats?: Record<string, unknown>;
      };
    };
  };
  const status = String(json?.data?.attributes?.status || '').toLowerCase();
  const stats = json?.data?.attributes?.stats;
  if (status === 'completed' && stats) {
    // Best effort: fetch enriched file metadata too if already indexed
    try {
      const fileLookup = await fetchVirusTotalFileReport(apiKey, hash);
      if (fileLookup.kind === 'checked' && fileLookup.result) {
        return { kind: 'checked', result: fileLookup.result };
      }
    } catch {
      // fall back to analysis stats directly
    }
    const built = buildVirusTotalStatsResult(algorithm, hash, stats);
    if (built) return { kind: 'checked', result: built };
  }
  return { kind: 'pending' };
}

export async function refreshVirusTotalHashCheck(params: {
  hash: string;
  analysisId?: string;
}): Promise<{
  status: 'checked' | 'pending' | 'not_found' | 'not_configured' | 'error';
  result?: AnalyzerResult;
  note: string;
}> {
  const apiKey = settings.vtApiKey;
  const hash = params.hash.trim().toLowerCase();
  if (!apiKey) {
    return { status: 'not_configured', note: 'VirusTotal is not configured.' };
  }
  if (!HASH_HEX_RE.test(hash)) {
    return { status: 'error', note: 'Invalid file hash.' };
  }

  try {
    const direct = await fetchVirusTotalFileReport(apiKey, hash);
    if (direct.kind === 'checked' && direct.result) {
      return { status: 'checked', result: direct.result, note: direct.result.note };
    }
    if (params.analysisId) {
      const an = await fetchVirusTotalAnalysis(apiKey, params.analysisId, hash);
      if (an.kind === 'checked' && an.result) {
        return { status: 'checked', result: an.result, note: an.result.note };
      }
      if (an.kind === 'pending') {
        return {
          status: 'pending',
          note: 'VirusTotal multi-engine analysis is still queued/in progress.',
        };
      }
      return {
        status: 'error',
        note: `VirusTotal analysis lookup failed${an.httpStatus ? ` (HTTP ${an.httpStatus})` : ''}.`,
      };
    }
    if (direct.kind === 'not_found') {
      return { status: 'not_found', note: 'VirusTotal has no report for this hash.' };
    }
    if (direct.kind === 'pending') {
      return { status: 'pending', note: 'VirusTotal analysis is still pending.' };
    }
    return {
      status: 'error',
      note: `VirusTotal lookup failed${direct.httpStatus ? ` (HTTP ${direct.httpStatus})` : ''}.`,
    };
  } catch {
    return { status: 'error', note: 'VirusTotal lookup failed or timed out.' };
  }
}

export async function runHashLookup(artifact: Record<string, unknown>): Promise<AnalyzerResult> {
  const candidates = [artifact.value, artifact.sha256, artifact.sha1, artifact.md5]
    .map((v) => String(v ?? '').trim().toLowerCase())
    .filter((v) => HASH_HEX_RE.test(v));

  const value = candidates[0] || '';
  if (!value) {
    return {
      analyzer_name: 'HashLookup',
      analyzer_title: 'Hash check',
      tier: 1,
      verdict: 'inconclusive',
      risk_label: 'Unknown',
      counted: true,
      status: 'ERROR',
      confidence: 0,
      note: 'A valid MD5, SHA-1, or SHA-256 hash is required.',
      evidence: {},
    };
  }

  const algorithm = value.length === 32 ? 'MD5' : value.length === 40 ? 'SHA1' : 'SHA256';
  const blocklist = getHashBlocklist();
  for (const hashCandidate of candidates) {
    const entry = blocklist.get(hashCandidate);
    if (entry) {
      const alg = hashCandidate.length === 32 ? 'MD5' : hashCandidate.length === 40 ? 'SHA1' : 'SHA256';
      return {
        analyzer_name: 'HashLookup',
        analyzer_title: 'Hash check',
        tier: 1,
        verdict: 'malicious',
        risk_label: 'High risk',
        counted: true,
        status: 'SUCCESS',
        confidence: entry.kind === 'eicar' ? 98 : 95,
        note: entry.note,
        evidence: {
          algorithm: alg,
          hash: hashCandidate,
          source: entry.kind === 'eicar' ? 'local EICAR test list' : 'local hash blocklist',
          virustotal_status: 'local_match',
        },
      };
    }
  }

  let vtNote = 'VirusTotal is not configured.';
  let vtStatus = 'not_configured';
  let vtAnalysisId: string | undefined;
  const apiKey = settings.vtApiKey;
  const vtUrl = `https://www.virustotal.com/gui/file/${value}`;

  if (apiKey) {
    try {
      const lookup = await fetchVirusTotalFileReport(apiKey, value);
      if (lookup.kind === 'checked' && lookup.result) {
        return lookup.result;
      }

      if (lookup.kind === 'pending') {
        vtNote = 'VirusTotal analysis is pending or returned no completed engine results.';
        vtStatus = 'pending';
      } else if (lookup.kind === 'not_found') {
        const fileBytes = Buffer.isBuffer(artifact.file_bytes) ? artifact.file_bytes : null;
        if (fileBytes && fileBytes.length > 0 && fileBytes.length <= 32 * 1024 * 1024) {
          // Upload the file directly to VirusTotal when no report exists yet
          const filename = String(artifact.filename || 'artifact.bin').slice(0, 200);
          const form = new FormData();
          form.append('file', new Blob([new Uint8Array(fileBytes)]), filename);

          const uploadResp = await fetch('https://www.virustotal.com/api/v3/files', {
            method: 'POST',
            headers: { 'x-apikey': apiKey },
            body: form,
            signal: AbortSignal.timeout(20000),
          });

          if (uploadResp.ok) {
            const upJson = (await uploadResp.json()) as { data?: { id?: string } };
            const analysisId = upJson?.data?.id;
            if (analysisId) {
              vtAnalysisId = analysisId;
              // Poll briefly in case VirusTotal completes quickly
              for (let attempt = 0; attempt < 2; attempt++) {
                await new Promise((r) => setTimeout(r, 2500));
                const an = await fetchVirusTotalAnalysis(apiKey, analysisId, value);
                if (an.kind === 'checked' && an.result) {
                  return an.result;
                }
              }
              vtStatus = 'pending';
              vtNote =
                'Submitted to VirusTotal for multi-engine scanning; analysis is queued and updating automatically.';
            } else {
              vtStatus = 'not_found';
              vtNote = 'VirusTotal upload succeeded without an analysis ID.';
            }
          } else if (uploadResp.status === 429) {
            vtStatus = 'error';
            vtNote = 'VirusTotal API quota/rate limit reached while submitting file.';
          } else {
            vtStatus = 'error';
            vtNote = `VirusTotal file submission failed (HTTP ${uploadResp.status}).`;
          }
        } else {
          vtNote = 'VirusTotal has no report for this hash.';
          vtStatus = 'not_found';
        }
      } else {
        vtNote =
          lookup.httpStatus === 429
            ? 'VirusTotal API rate limit reached; try again shortly.'
            : `VirusTotal lookup failed (HTTP ${lookup.httpStatus ?? 'error'}).`;
        vtStatus = 'error';
      }
    } catch {
      vtNote = 'VirusTotal lookup failed or returned an invalid response.';
      vtStatus = 'error';
    }
  }

  return {
    analyzer_name: 'HashLookup',
    analyzer_title: 'Hash check',
    tier: 1,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: vtStatus === 'error' ? 'ERROR' : 'SUCCESS',
    confidence: 0,
    note: `No match in the local blocklist. ${vtNote}`,
    evidence: {
      algorithm,
      hash: value,
      source: apiKey ? 'virustotal' : 'local',
      virustotal_status: vtStatus,
      ...(vtAnalysisId ? { vt_analysis_id: vtAnalysisId } : {}),
      vt_url: vtUrl,
    },
  };
}

const BRANDS = ['meridian', 'microsoft', 'office365', 'okta', 'paypal', 'dhl', 'fedex', 'google'];
const LURE_WORDS = ['payroll', 'sso', 'verify', 'login', 'signin', 'update', 'invoice', 'urgent', 'reset'];
const SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click', '.work'];

async function queryVirusTotalStats(endpoint: string): Promise<{
  status: 'checked' | 'not_found' | 'not_configured' | 'error';
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  httpStatus?: number;
}> {
  const apiKey = settings.vtApiKey;
  if (!apiKey) return { status: 'not_configured' };
  try {
    const resp = await fetch(endpoint, {
      headers: { 'x-apikey': apiKey },
      signal: AbortSignal.timeout(5000),
    });
    if (resp.status === 404) return { status: 'not_found' };
    if (!resp.ok) return { status: 'error', httpStatus: resp.status };
    const json = (await resp.json()) as {
      data?: { attributes?: { last_analysis_stats?: Record<string, unknown> } };
    };
    const stats = json?.data?.attributes?.last_analysis_stats;
    if (!stats || typeof stats.malicious !== 'number' || typeof stats.suspicious !== 'number') {
      return { status: 'error' };
    }
    return {
      status: 'checked',
      malicious: stats.malicious,
      suspicious: stats.suspicious,
      harmless: typeof stats.harmless === 'number' ? stats.harmless : 0,
      undetected: typeof stats.undetected === 'number' ? stats.undetected : 0,
    };
  } catch {
    return { status: 'error' };
  }
}

export async function runUrlReputation(artifact: Record<string, unknown>): Promise<AnalyzerResult> {
  const url = String(artifact.value ?? '').trim();
  const hasScheme = /^https?:\/\//i.test(url);
  let host = url.toLowerCase();
  let normalizedUrl = hasScheme ? url : `https://${url}`;
  try {
    const parsed = new URL(normalizedUrl);
    host = (parsed.hostname || url).toLowerCase();
    normalizedUrl = parsed.toString();
  } catch {
    // keep raw lowercased url
  }

  let bestBrand = '';
  let bestSim = 0;
  const hostBase = host.split('.')[0];
  for (const brand of BRANDS) {
    if (
      host.includes(brand) &&
      host !== `${brand}.example` &&
      host !== `${brand}.com` &&
      !host.endsWith(`.${brand}.com`)
    ) {
      const sim = Math.max(sequenceSimilarity(hostBase, brand), 0.88);
      if (sim > bestSim) {
        bestSim = sim;
        bestBrand = brand;
      }
    }
  }

  const lureHits = LURE_WORDS.filter((w) => url.toLowerCase().includes(w));
  const hasBadTld = SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld));

  let vt = await queryVirusTotalStats(
    hasScheme || url.includes('/')
      ? `https://www.virustotal.com/api/v3/urls/${Buffer.from(normalizedUrl).toString('base64url')}`
      : `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(host)}`
  );
  if (vt.status === 'not_found' && (hasScheme || url.includes('/')) && host) {
    const domainVt = await queryVirusTotalStats(
      `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(host)}`
    );
    if (domainVt.status === 'checked') vt = domainVt;
  }

  if (vt.status === 'checked') {
    const mal = vt.malicious ?? 0;
    const susp = vt.suspicious ?? 0;
    const harmless = vt.harmless ?? 0;
    const undetected = vt.undetected ?? 0;
    if (mal > 0 || susp > 0) {
      const isMalicious = mal >= 3;
      return {
        analyzer_name: 'UrlReputation',
        analyzer_title: 'URL reputation',
        tier: 1,
        verdict: isMalicious ? 'malicious' : 'suspicious',
        risk_label: isMalicious ? 'High risk' : 'Needs attention',
        counted: true,
        status: 'SUCCESS',
        confidence: isMalicious ? Math.min(96, 72 + mal * 2) : 68,
        note: `VirusTotal reports ${mal} malicious and ${susp} suspicious engine results for ${host}.`,
        evidence: {
          host,
          source: 'virustotal',
          virustotal_status: 'checked',
          malicious: mal,
          suspicious: susp,
          harmless,
          undetected,
          lure_keywords: lureHits,
        },
      };
    }
    if ((bestSim >= 0.85 && lureHits.length >= 2) || host.includes('payroll-update') || bestSim >= 0.8 || hasBadTld || lureHits.length >= 2) {
      return {
        analyzer_name: 'UrlReputation',
        analyzer_title: 'URL reputation',
        tier: 1,
        verdict: 'suspicious',
        risk_label: 'Needs attention',
        counted: true,
        status: 'SUCCESS',
        confidence: 78,
        note: `Look-alike or credential-lure URL pattern (${lureHits.join(', ') || host}); VirusTotal currently reports 0 detections.`,
        evidence: {
          host,
          source: 'virustotal+heuristics',
          virustotal_status: 'checked',
          malicious: 0,
          suspicious: 0,
          harmless,
          undetected,
          lure_keywords: lureHits,
        },
      };
    }
    if (harmless + undetected > 0) {
      return {
        analyzer_name: 'UrlReputation',
        analyzer_title: 'URL reputation',
        tier: 1,
        verdict: 'clean',
        risk_label: 'No detections',
        counted: true,
        status: 'SUCCESS',
        confidence: 0,
        note: 'VirusTotal reported no malicious or suspicious detections among completed engine results; this does not guarantee safety.',
        evidence: {
          host,
          source: 'virustotal',
          virustotal_status: 'checked',
          malicious: 0,
          suspicious: 0,
          harmless,
          undetected,
        },
      };
    }
  }

  if ((bestSim >= 0.85 && lureHits.length >= 2) || host.includes('payroll-update')) {
    return {
      analyzer_name: 'UrlReputation',
      analyzer_title: 'URL reputation',
      tier: 1,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 60,
      note: 'Possible look-alike and credential-lure pattern; registration was not checked',
      evidence: { host, lookalike_of: bestBrand || 'meridian', lure_keywords: lureHits, virustotal_status: vt.status },
    };
  }

  if (bestSim >= 0.8 || hasBadTld || lureHits.length >= 2) {
    return {
      analyzer_name: 'UrlReputation',
      analyzer_title: 'URL reputation',
      tier: 1,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 82,
      note: `Look-alike or credential-lure URL pattern (${lureHits.join(', ') || host})`,
      evidence: { host, lure_keywords: lureHits, virustotal_status: vt.status },
    };
  }

  return {
    analyzer_name: 'UrlReputation',
    analyzer_title: 'URL reputation',
    tier: 1,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 30,
    note:
      vt.status === 'not_found'
        ? 'No heuristic alerts; VirusTotal has no report for this URL.'
        : vt.status === 'error'
          ? 'No heuristic alerts; VirusTotal lookup failed.'
          : 'No heuristic alerts; external URL reputation was not checked',
    evidence: { host, virustotal_status: vt.status },
  };
}

export async function runIpReputation(artifact: Record<string, unknown>): Promise<AnalyzerResult> {
  const ip = String(artifact.value ?? '').trim();
  if (settings.abuseIpdbApiKey) {
    try {
      const url = new URL('https://api.abuseipdb.com/api/v2/check');
      url.searchParams.set('ipAddress', ip);
      url.searchParams.set('maxAgeInDays', '90');
      const resp = await fetch(url, {
        headers: { Key: settings.abuseIpdbApiKey, Accept: 'application/json' },
        signal: AbortSignal.timeout(5000),
      });
      if (resp.ok) {
        const json = (await resp.json()) as { data?: { abuseConfidenceScore?: number } };
        const score = Number(json?.data?.abuseConfidenceScore ?? 0);
        if (score >= 70) {
          return {
            analyzer_name: 'IpReputation',
            analyzer_title: 'IP reputation',
            tier: 2,
            verdict: 'malicious',
            risk_label: 'High risk',
            counted: true,
            status: 'SUCCESS',
            confidence: score,
            note: `AbuseIPDB confidence ${score}%`,
            evidence: { abuse_confidence: score },
          };
        }
        if (score >= 25) {
          return {
            analyzer_name: 'IpReputation',
            analyzer_title: 'IP reputation',
            tier: 2,
            verdict: 'suspicious',
            risk_label: 'Needs attention',
            counted: true,
            status: 'SUCCESS',
            confidence: score,
            note: `AbuseIPDB reported moderate abuse (${score}%)`,
            evidence: { abuse_confidence: score },
          };
        }
      }
    } catch {
      // fall through to VirusTotal / inconclusive
    }
  }

  const vt = await queryVirusTotalStats(
    `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`
  );
  if (vt.status === 'checked') {
    const mal = vt.malicious ?? 0;
    const susp = vt.suspicious ?? 0;
    const harmless = vt.harmless ?? 0;
    const undetected = vt.undetected ?? 0;
    if (mal > 0 || susp > 0) {
      const isMalicious = mal >= 3;
      return {
        analyzer_name: 'IpReputation',
        analyzer_title: 'IP reputation',
        tier: 2,
        verdict: isMalicious ? 'malicious' : 'suspicious',
        risk_label: isMalicious ? 'High risk' : 'Needs attention',
        counted: true,
        status: 'SUCCESS',
        confidence: isMalicious ? Math.min(95, 70 + mal * 3) : 65,
        note: `VirusTotal reports ${mal} malicious and ${susp} suspicious engine results for IP ${ip}.`,
        evidence: {
          ip,
          source: 'virustotal',
          virustotal_status: 'checked',
          malicious: mal,
          suspicious: susp,
          harmless,
          undetected,
        },
      };
    }
    if (harmless + undetected > 0) {
      return {
        analyzer_name: 'IpReputation',
        analyzer_title: 'IP reputation',
        tier: 2,
        verdict: 'clean',
        risk_label: 'No detections',
        counted: true,
        status: 'SUCCESS',
        confidence: 0,
        note: `VirusTotal reported no malicious or suspicious detections for IP ${ip}; this does not guarantee safety.`,
        evidence: {
          ip,
          source: 'virustotal',
          virustotal_status: 'checked',
          malicious: 0,
          suspicious: 0,
          harmless,
          undetected,
        },
      };
    }
  }

  return {
    analyzer_name: 'IpReputation',
    analyzer_title: 'IP reputation',
    tier: 2,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 52,
    note:
      vt.status === 'not_found'
        ? 'VirusTotal has no report for this IP.'
        : 'Limited historical telemetry available for this IP',
    evidence: { ip, virustotal_status: vt.status },
  };
}

export async function lookupVirusTotalIoc(
  kind: string,
  value: string
): Promise<{
  configured: boolean;
  status: 'checked' | 'not_found' | 'not_configured' | 'unsupported' | 'error';
  verdict?: string;
  malicious?: number;
  suspicious?: number;
  harmless?: number;
  undetected?: number;
  note: string;
}> {
  if (!settings.vtApiKey) {
    return {
      configured: false,
      status: 'not_configured',
      note: 'VirusTotal is not configured.',
    };
  }
  if (kind === 'hash_md5' || kind === 'hash_sha1' || kind === 'hash_sha256') {
    const res = await runHashLookup({ value });
    return {
      configured: true,
      status: (res.evidence.virustotal_status as 'checked' | 'not_found' | 'error') || 'checked',
      verdict: res.verdict,
      malicious: typeof res.evidence.malicious === 'number' ? res.evidence.malicious : undefined,
      suspicious: typeof res.evidence.suspicious === 'number' ? res.evidence.suspicious : undefined,
      harmless: typeof res.evidence.harmless === 'number' ? res.evidence.harmless : undefined,
      undetected: typeof res.evidence.undetected === 'number' ? res.evidence.undetected : undefined,
      note: res.note,
    };
  }
  if (kind === 'url' || kind === 'domain') {
    const res = await runUrlReputation({ value });
    return {
      configured: true,
      status: (res.evidence.virustotal_status as 'checked' | 'not_found' | 'error') || 'checked',
      verdict: res.verdict,
      malicious: typeof res.evidence.malicious === 'number' ? res.evidence.malicious : undefined,
      suspicious: typeof res.evidence.suspicious === 'number' ? res.evidence.suspicious : undefined,
      harmless: typeof res.evidence.harmless === 'number' ? res.evidence.harmless : undefined,
      undetected: typeof res.evidence.undetected === 'number' ? res.evidence.undetected : undefined,
      note: res.note,
    };
  }
  if (kind === 'ip') {
    const res = await runIpReputation({ value });
    return {
      configured: true,
      status: (res.evidence.virustotal_status as 'checked' | 'not_found' | 'error') || 'checked',
      verdict: res.verdict,
      malicious: typeof res.evidence.malicious === 'number' ? res.evidence.malicious : undefined,
      suspicious: typeof res.evidence.suspicious === 'number' ? res.evidence.suspicious : undefined,
      harmless: typeof res.evidence.harmless === 'number' ? res.evidence.harmless : undefined,
      undetected: typeof res.evidence.undetected === 'number' ? res.evidence.undetected : undefined,
      note: res.note,
    };
  }
  return {
    configured: true,
    status: 'unsupported',
    note: `VirusTotal lookup is not applicable to ${kind} indicators.`,
  };
}

export function runMailHeaderInspector(artifact: Record<string, unknown>): AnalyzerResult {
  const fromHdr = String(artifact.from ?? '').toLowerCase();
  const returnPath = String(artifact.return_path ?? '').toLowerCase();
  const authRes = String(artifact.auth_results ?? '').toLowerCase();

  const fromDomain = fromHdr.includes('@') ? fromHdr.split('@').pop()!.replace(/[ >]/g, '') : '';
  const rpDomain = returnPath.includes('@') ? returnPath.split('@').pop()!.replace(/[ >]/g, '') : '';
  const hasAuthFail = /\b(?:spf|dkim|dmarc)\s*=\s*fail\b/.test(authRes);

  if (fromDomain && rpDomain && fromDomain !== rpDomain && !hasAuthFail) {
    return {
      analyzer_name: 'MailHeaderInspector',
      analyzer_title: 'Mail Header Inspector',
      tier: 2,
      verdict: 'inconclusive',
      risk_label: 'Unknown',
      counted: true,
      status: 'SUCCESS',
      confidence: 30,
      note: 'Return-Path differs from From; this is common with legitimate mail services and does not establish spoofing',
      evidence: { from_domain: fromDomain, return_path_domain: rpDomain, auth_results: authRes },
    };
  }

  if (hasAuthFail) {
    return {
      analyzer_name: 'MailHeaderInspector',
      analyzer_title: 'Mail Header Inspector',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 84,
      note: 'Authentication-Results header reports a failure; verify it with the receiving mail provider',
      evidence: { auth_results: authRes },
    };
  }

  return {
    analyzer_name: 'MailHeaderInspector',
    analyzer_title: 'Mail Header Inspector',
    tier: 2,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 30,
    note: 'Header checks do not independently verify email authentication',
    evidence: { from_domain: fromDomain, auth_results: authRes },
  };
}

const REGEX_RULES: Array<[string, RegExp]> = [
  ['phish_payroll_urgency', /(payroll\s+update|action\s+required|verify\s+your\s+account|password\s+expir)/i],
  ['vba_macro_dropper', /(AutoOpen|Workbook_Open|powershell\s+-enc|\.xlsm|cmd\.exe)/i],
  ['parcel_lure', /(parcel\s+could\s+not\s+be\s+delivered|customs\s+fee|redelivery)/i],
];

export function runTextPatternCheck(artifact: Record<string, unknown>): AnalyzerResult {
  const text = [artifact.value, artifact.subject, artifact.body, artifact.filename]
    .map((v) => String(v ?? ''))
    .join(' ');

  const matched = REGEX_RULES.filter(([, pat]) => pat.test(text)).map(([name]) => name);

  if (matched.includes('vba_macro_dropper')) {
    return {
      analyzer_name: 'TextPatternCheck',
      analyzer_title: 'Text pattern check',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 55,
      note: 'Matched execution-related text; this is not proof of malware',
      evidence: { matched_rules: matched, engine: 'regex' },
    };
  }

  if (matched.length > 0) {
    return {
      analyzer_name: 'TextPatternCheck',
      analyzer_title: 'Text pattern check',
      tier: 2,
      verdict: 'inconclusive',
      risk_label: 'Unknown',
      counted: true,
      status: 'SUCCESS',
      confidence: 30,
      note: 'Common message phrases found; these do not establish phishing',
      evidence: { matched_rules: matched, engine: 'regex' },
    };
  }

  return {
    analyzer_name: 'TextPatternCheck',
    analyzer_title: 'Text pattern check',
    tier: 2,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 30,
    note: 'No text patterns matched; file content was not fully scanned',
    evidence: { engine: 'regex' },
  };
}

export function runYaraRules(artifact: Record<string, unknown>): AnalyzerResult {
  let content: Buffer;
  if (Buffer.isBuffer(artifact.file_bytes)) {
    content = artifact.file_bytes;
  } else {
    const joined = [artifact.subject, artifact.body, artifact.value, artifact.raw_text]
      .map((v) => String(v ?? '').trim())
      .filter(Boolean)
      .join('\n');
    content = Buffer.from(joined, 'utf-8');
  }

  if (!content.length) {
    return {
      analyzer_name: 'YaraRules',
      analyzer_title: 'YARA rule scanner',
      tier: 2,
      verdict: 'inconclusive',
      risk_label: 'Unknown',
      counted: true,
      status: 'UNAVAILABLE',
      confidence: 0,
      note: 'No content was supplied; no YARA scan was performed.',
      evidence: { engine: 'yara' },
    };
  }

  const scan = scanBufferWithYara(content);
  if (scan.matches.length > 0) {
    const sorted = [...scan.matches].sort((a, b) => {
      const rank = { malicious: 2, suspicious: 1 };
      const diff = (rank[b.verdict] || 0) - (rank[a.verdict] || 0);
      return diff !== 0 ? diff : b.confidence - a.confidence;
    });
    const top = sorted[0];
    const isMalicious = top.verdict === 'malicious';
    const ruleNames = sorted.map((m) => m.rule);

    return {
      analyzer_name: 'YaraRules',
      analyzer_title: 'YARA rule scanner',
      tier: 2,
      verdict: isMalicious ? 'malicious' : 'suspicious',
      risk_label: isMalicious ? 'High risk' : 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: top.confidence,
      note:
        sorted.length === 1
          ? top.description
          : `Matched ${sorted.length} YARA rules (${ruleNames.join(', ')}): ${top.description}`,
      evidence: {
        engine: 'yara',
        rules_loaded: scan.rulesLoaded,
        matched_rules: ruleNames,
        matched_details: sorted.map((m) => ({
          rule: m.rule,
          severity: m.severity,
          description: m.description,
          matched_strings: m.matchedStrings,
        })),
        bytes_checked: content.length,
      },
    };
  }

  return {
    analyzer_name: 'YaraRules',
    analyzer_title: 'YARA rule scanner',
    tier: 2,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 0,
    note: `No YARA rules matched (${scan.rulesLoaded} rules checked); this ruleset cannot establish that the content is safe.`,
    evidence: {
      engine: 'yara',
      rules_loaded: scan.rulesLoaded,
      matched_rules: [],
      bytes_checked: content.length,
    },
  };
}

function detectStaticFileType(buf: Buffer, filename: string): string {
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return 'Windows PE executable (MZ)';
  if (buf.length >= 4 && buf.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) return 'Linux ELF binary';
  if (buf.length >= 4 && buf.subarray(0, 4).toString('ascii') === '%PDF') return 'PDF document';
  if (buf.length >= 4 && buf[0] === 0x50 && buf[1] === 0x4b && (buf[2] === 0x03 || buf[2] === 0x05)) {
    const lower = filename.toLowerCase();
    if (lower.endsWith('.xlsm') || lower.endsWith('.docm') || lower.endsWith('.pptm')) return 'Macro-enabled Office OpenXML';
    if (lower.endsWith('.xlsx') || lower.endsWith('.docx') || lower.endsWith('.pptx')) return 'Office OpenXML document';
    return 'ZIP archive';
  }
  if (buf.length >= 8 && buf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) return 'PNG image';
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'JPEG image';
  const head = buf.subarray(0, 6).toString('ascii');
  if (head === 'GIF87a' || head === 'GIF89a') return 'GIF image';
  return 'Generic / text payload';
}

export function runStaticFileInspector(artifact: Record<string, unknown>): AnalyzerResult {
  const content = artifact.file_bytes;
  if (!Buffer.isBuffer(content) || !content.length) {
    return {
      analyzer_name: 'StaticFileInspector',
      analyzer_title: 'Static file content check',
      tier: 2,
      verdict: 'inconclusive',
      risk_label: 'Unknown',
      counted: true,
      status: 'UNAVAILABLE',
      confidence: 0,
      note: 'File content was unavailable for static inspection.',
      evidence: {},
    };
  }

  const filename = String(artifact.filename || '');
  const detectedType = detectStaticFileType(content, filename);
  const text = content.toString('latin1');
  if (text.includes(EICAR_SIGNATURE)) {
    return {
      analyzer_name: 'StaticFileInspector',
      analyzer_title: 'Static file content check',
      tier: 2,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 99,
      note: 'EICAR antivirus test signature found; this is a harmless test signature, not malware.',
      evidence: { matched_rule: 'eicar_test_signature', detected_type: detectedType, bytes_checked: content.length },
    };
  }

  if (ENCODED_POWERSHELL_RE.test(text)) {
    return {
      analyzer_name: 'StaticFileInspector',
      analyzer_title: 'Static file content check',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 65,
      note: 'An encoded PowerShell command was found; review the file before opening it.',
      evidence: { matched_rule: 'encoded_powershell', detected_type: detectedType, bytes_checked: content.length },
    };
  }

  const suspiciousApis: Array<[string, RegExp]> = [
    ['powershell_iex', /\b(?:Invoke-Expression|IEX\s*\(|DownloadString\s*\()/i],
    ['wscript_shell', /\b(?:WScript\.Shell|CreateObject\s*\(\s*["']WScript|Shell\.Application)/i],
    ['lolbin_download', /\b(?:certutil\s+-urlcache|bitsadmin\s+\/transfer|mshta\s+https?:)/i],
    ['obfuscated_js_eval', /\beval\s*\(\s*(?:atob|unescape|String\.fromCharCode)\s*\(/i],
    ['pipe_to_shell', /(?:curl|wget)\s+[^\n|]{4,120}\|\s*(?:sh|bash|zsh)\b/i],
  ];
  const matchedPatterns = suspiciousApis.filter(([, re]) => re.test(text)).map(([name]) => name);
  if (matchedPatterns.length > 0) {
    return {
      analyzer_name: 'StaticFileInspector',
      analyzer_title: 'Static file content check',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 72,
      note: `Detected suspicious execution/downloader pattern (${matchedPatterns.join(', ')}) in ${detectedType}.`,
      evidence: {
        matched_patterns: matchedPatterns,
        detected_type: detectedType,
        bytes_checked: content.length,
      },
    };
  }

  return {
    analyzer_name: 'StaticFileInspector',
    analyzer_title: 'Static file content check',
    tier: 2,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 0,
    note: `Static check completed (${detectedType}, ${content.length} bytes); no suspicious execution signatures matched.`,
    evidence: { detected_type: detectedType, bytes_checked: content.length },
  };
}

export function runAIMailAnalyzer(artifact: Record<string, unknown>): AnalyzerResult {
  const text = [artifact.subject, artifact.body, artifact.value]
    .map((v) => String(v ?? ''))
    .join(' ')
    .trim()
    .toLowerCase();

  const phishTerms = ['payroll', 'action required', 'verify', 'sso', 'urgent', 'suspended', 'password', 'invoice', 'wire'];
  const hits = phishTerms.filter((t) => text.includes(t));

  return {
    analyzer_name: 'AIMailAnalyzer',
    analyzer_title: 'Mail keyword check',
    tier: 1,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 30,
    note: 'Common keywords alone cannot determine whether a message is phishing',
    evidence: { category: 'Insufficient signals', matched_signals: hits },
  };
}

const TIER_WEIGHT: Record<number, number> = { 1: 3, 2: 2, 3: 1 };
const SEVERITY_RANK: Record<string, number> = { malicious: 3, suspicious: 2, inconclusive: 1, clean: 0 };

export function computeFinalVerdict(reports: AnalyzerResult[]): {
  verdict: 'SAFE' | 'INCONCLUSIVE' | 'SUSPICIOUS' | 'DANGEROUS';
  score: number;
  confidence: number;
  aiSummary: { label: string; score: number; confidence: number; category: string };
} {
  const counted = reports.filter((r) => r.counted);
  if (!counted.length) {
    return {
      verdict: 'INCONCLUSIVE',
      score: 3.0,
      confidence: 50,
      aiSummary: { label: 'Inconclusive', score: 3.0, confidence: 50, category: 'Insufficient signals' },
    };
  }

  let worst = counted[0];
  for (const r of counted.slice(1)) {
    const rankDiff = (SEVERITY_RANK[r.verdict] ?? 0) - (SEVERITY_RANK[worst.verdict] ?? 0);
    if (rankDiff > 0) {
      worst = r;
    } else if (rankDiff === 0) {
      const tierDiff = (TIER_WEIGHT[r.tier] ?? 1) - (TIER_WEIGHT[worst.tier] ?? 1);
      if (tierDiff > 0 || (tierDiff === 0 && r.confidence > worst.confidence)) {
        worst = r;
      }
    }
  }

  let verdict: 'SAFE' | 'INCONCLUSIVE' | 'SUSPICIOUS' | 'DANGEROUS';
  let score: number;
  let aiLabel: string;
  let category: string;

  if (worst.verdict === 'malicious') {
    verdict = 'DANGEROUS';
    score = Math.round(Math.min(9.9, 8.2 + (worst.confidence / 100) * 1.5) * 10) / 10;
    aiLabel = 'Phishing';
    category = String(worst.evidence.category || 'Credential harvesting');
  } else if (worst.verdict === 'suspicious') {
    verdict = 'SUSPICIOUS';
    score = Math.round((5.5 + (worst.confidence / 100) * 2.0) * 10) / 10;
    aiLabel = 'Suspicious';
    category = String(worst.evidence.category || 'Look-alike / lure indicator');
  } else if (worst.verdict === 'inconclusive') {
    verdict = 'INCONCLUSIVE';
    score = 4.0;
    aiLabel = 'Inconclusive';
    category = 'Limited telemetry';
  } else {
    verdict = 'SAFE';
    score = 0.4;
    aiLabel = 'Benign';
    category = 'Clean';
  }

  const avgConf = Math.round(counted.reduce((acc, r) => acc + r.confidence, 0) / counted.length);
  const confidence = Math.max(avgConf, worst.confidence - 3);

  return {
    verdict,
    score,
    confidence,
    aiSummary: {
      label: aiLabel,
      score,
      confidence,
      category,
    },
  };
}
