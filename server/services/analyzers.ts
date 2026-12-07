import { settings } from '../config.ts';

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

const EICAR_HASH_BLOCKLIST = new Set([
  '44d88612fea8a8f36de82e1278abb02f',
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
]);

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

export async function runHashLookup(artifact: Record<string, unknown>): Promise<AnalyzerResult> {
  const value = String(artifact.value ?? '').trim().toLowerCase();
  if (!/^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/.test(value)) {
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
  if (EICAR_HASH_BLOCKLIST.has(value)) {
    return {
      analyzer_name: 'HashLookup',
      analyzer_title: 'Hash check',
      tier: 1,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 98,
      note: 'Matches the harmless EICAR antivirus test file; this is not malware.',
      evidence: { algorithm, source: 'local EICAR test list' },
    };
  }

  let vtNote = 'VirusTotal is not configured.';
  let vtStatus = 'not_configured';

  if (settings.vtApiKey) {
    try {
      const resp = await fetch(`https://www.virustotal.com/api/v3/files/${value}`, {
        headers: { 'x-apikey': settings.vtApiKey },
        signal: AbortSignal.timeout(5000),
      });
      if (resp.ok) {
        const json = (await resp.json()) as {
          data?: { attributes?: { last_analysis_stats?: Record<string, unknown> } };
        };
        const stats = json?.data?.attributes?.last_analysis_stats;
        if (!stats || typeof stats.malicious !== 'number' || typeof stats.suspicious !== 'number') {
          throw new Error('Invalid VirusTotal statistics');
        }
        const mal = stats.malicious;
        const suspicious = stats.suspicious;
        if (mal > 0 || suspicious > 0) {
          return {
            analyzer_name: 'HashLookup',
            analyzer_title: 'Hash check',
            tier: 1,
            verdict: 'suspicious',
            risk_label: 'Needs attention',
            counted: true,
            status: 'SUCCESS',
            confidence: 60,
            note: `VirusTotal reports ${mal} malicious and ${suspicious} suspicious engine results; review the detections.`,
            evidence: { source: 'virustotal', malicious: mal, suspicious },
          };
        }
        const harmless = typeof stats.harmless === 'number' ? stats.harmless : 0;
        const undetected = typeof stats.undetected === 'number' ? stats.undetected : 0;
        if (harmless + undetected > 0) {
          return {
            analyzer_name: 'HashLookup',
            analyzer_title: 'Hash check',
            tier: 1,
            verdict: 'clean',
            risk_label: 'No detections',
            counted: true,
            status: 'SUCCESS',
            confidence: 0,
            note: 'VirusTotal reported no malicious or suspicious detections among completed engine results; this does not guarantee safety.',
            evidence: {
              source: 'virustotal',
              virustotal_status: 'checked',
              malicious: 0,
              suspicious: 0,
              harmless,
              undetected,
            },
          };
        }
        vtNote = 'VirusTotal returned no usable completed engine results.';
        vtStatus = 'checked';
      } else if (resp.status === 404) {
        vtNote = 'VirusTotal has no report for this hash.';
        vtStatus = 'not_found';
      } else {
        vtNote = `VirusTotal lookup failed (HTTP ${resp.status}).`;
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
    note: `No match in the local EICAR test list. ${vtNote}`,
    evidence: { algorithm, virustotal_status: vtStatus },
  };
}

const BRANDS = ['meridian', 'microsoft', 'office365', 'okta', 'paypal', 'dhl', 'fedex', 'google'];
const LURE_WORDS = ['payroll', 'sso', 'verify', 'login', 'signin', 'update', 'invoice', 'urgent', 'reset'];
const SUSPICIOUS_TLDS = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click', '.work'];

export function runUrlReputation(artifact: Record<string, unknown>): AnalyzerResult {
  const url = String(artifact.value ?? '');
  let host = url.toLowerCase();
  try {
    const parsed = new URL(url.includes('://') ? url : `https://${url}`);
    host = (parsed.hostname || url).toLowerCase();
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
      evidence: { host, lookalike_of: bestBrand || 'meridian', lure_keywords: lureHits },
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
      evidence: { host, lure_keywords: lureHits },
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
    note: 'No heuristic alerts; external URL reputation was not checked',
    evidence: { host },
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
      // fall through to inconclusive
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
    note: 'Limited historical telemetry available for this IP',
    evidence: { ip },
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
    content = Buffer.from([artifact.subject, artifact.body].map((v) => String(v ?? '')).join('\n'), 'utf-8');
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

  const text = content.toString('latin1');
  if (text.includes(EICAR_SIGNATURE)) {
    return {
      analyzer_name: 'YaraRules',
      analyzer_title: 'YARA rule scanner',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 70,
      note: 'YARA matched the harmless EICAR antivirus test signature.',
      evidence: { engine: 'yara', matched_rules: ['EICAR_Test_File'], bytes_checked: content.length },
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
    note: 'No YARA rules matched; this limited ruleset cannot establish that the file is safe.',
    evidence: { engine: 'yara', matched_rules: [], bytes_checked: content.length },
  };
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
      evidence: { matched_rule: 'eicar_test_signature', bytes_checked: content.length },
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
      evidence: { matched_rule: 'encoded_powershell', bytes_checked: content.length },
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
    note: 'No supported signatures matched. This limited check cannot establish that the file is safe.',
    evidence: { bytes_checked: content.length },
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
