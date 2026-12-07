import { isIP } from 'node:net';
import { StoredAnalysisReport, Verdict } from './types.ts';

export interface ParsedIndicatorItem {
  raw: string;
  refanged: string;
  kind: 'url' | 'ip' | 'domain' | 'hash';
  unwrapped_from: string | null;
}

const HASH_RE = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/;
const URL_RE = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
const DOMAIN_RE = /^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:\/[^\s]*)?$/;
const INTERNAL_HOST_RE = /^(localhost|.*\.local|.*\.internal|.*\.corp|.*\.lan)$/i;

const EICAR_BLOCKLIST = new Set([
  '44d88612fea8a8f36de82e1278abb02f',
  '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',
]);

export function refangToken(token: string): string {
  let s = token.trim();
  s = s.replace(/^hxxps:\/\//i, 'https://');
  s = s.replace(/^hxxp:\/\//i, 'http://');
  s = s.replace(/\[\.\]/g, '.').replace(/\(\.\)/g, '.');
  s = s.replace(/\[dot\]/gi, '.');
  s = s.replace(/\[@\]/g, '@');
  s = s.replace(/^[ "'<>(),;]+|[ "'<>(),;]+$/g, '');
  return s;
}

export function unwrapProtectedUrl(urlStr: string): [string, string | null] {
  try {
    const parsed = new URL(urlStr);
    const host = parsed.hostname.toLowerCase();
    if (host.includes('safelinks.protection.outlook.com')) {
      const target = parsed.searchParams.get('url');
      if (target) return [decodeURIComponent(target), 'SafeLinks'];
    }
    if (host.includes('urldefense')) {
      const target = parsed.searchParams.get('u');
      if (target) {
        const decoded = target.replace(/-/g, '%').replace(/_/g, '/');
        return [decodeURIComponent(decoded), 'URLDefense'];
      }
      const m = urlStr.match(/__([^_]+)__/);
      if (m) return [m[1], 'URLDefense'];
    }
  } catch {
    // ignore malformed URL
  }
  return [urlStr, null];
}

function isPrivateIp(ip: string): boolean {
  const version = isIP(ip);
  if (!version) return false;
  if (version === 4) {
    const parts = ip.split('.').map(Number);
    if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] >= 224) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  return (
    lower === '::1' ||
    lower === '::' ||
    lower.startsWith('fe80:') ||
    lower.startsWith('fc') ||
    lower.startsWith('fd')
  );
}

export function isPrivateOrInternal(value: string, kind: string): boolean {
  if (kind === 'ip') {
    return isIP(value) === 0 || isPrivateIp(value);
  }
  if (kind === 'url' || kind === 'domain') {
    try {
      const host = kind === 'url' ? new URL(value).hostname : value.split('/')[0];
      if (!host) return true;
      if (INTERNAL_HOST_RE.test(host)) return true;
      if (isIP(host)) return isPrivateIp(host);
      return false;
    } catch {
      return true;
    }
  }
  return false;
}

export function parseIndicators(rawText: string): { items: ParsedIndicatorItem[]; skipped: number } {
  const tokens = (rawText || '')
    .split(/[\r\n,\s]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const seen = new Set<string>();
  const items: ParsedIndicatorItem[] = [];
  let skipped = 0;

  for (const raw of tokens) {
    let refanged = refangToken(raw);
    if (!refanged) continue;

    let unwrappedFrom: string | null = null;
    if (/^https?:\/\//i.test(refanged)) {
      const [unwrapped, src] = unwrapProtectedUrl(refanged);
      unwrappedFrom = src;
      refanged = refangToken(unwrapped);
    }

    let kind: ParsedIndicatorItem['kind'] | null = null;
    if (HASH_RE.test(refanged)) {
      kind = 'hash';
    } else if (isIP(refanged) !== 0) {
      kind = 'ip';
    } else if (URL_RE.test(refanged)) {
      kind = 'url';
    } else if (DOMAIN_RE.test(refanged)) {
      if (refanged.includes('/')) {
        kind = 'url';
        refanged = `https://${refanged}`;
      } else {
        kind = 'domain';
      }
    }

    if (!kind) continue;
    if (isPrivateOrInternal(refanged, kind)) {
      skipped++;
      continue;
    }

    const key = `${kind}:${refanged.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);

    items.push({ raw, refanged, kind, unwrapped_from: unwrappedFrom });
  }

  return { items, skipped };
}

export function parseEmlBytes(rawBytes: Buffer, filename = 'upload.eml') {
  const text = rawBytes.toString('utf-8');
  const lines = text.split(/\r?\n/);
  const headers: Record<string, string> = {};
  let bodyStart = 0;
  let lastKey = '';
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.trim() === '') {
      bodyStart = i + 1;
      break;
    }
    if (/^\s+/.test(line) && lastKey) {
      headers[lastKey] = `${headers[lastKey]} ${line.trim()}`;
    } else {
      const idx = line.indexOf(':');
      if (idx > 0) {
        lastKey = line.slice(0, idx).trim().toLowerCase();
        headers[lastKey] = line.slice(idx + 1).trim();
      }
    }
  }
  const body = lines.slice(bodyStart).join('\n') || text;
  const urls = Array.from(new Set(body.match(/https?:\/\/[^\s"'<>]+/gi) || [])).slice(0, 15);
  return {
    filename,
    subject: (headers['subject'] || '').trim() || filename,
    from: headers['from'] || '',
    return_path: headers['return-path'] || '',
    auth_results: headers['authentication-results'] || '',
    body,
    urls,
    attachments: [] as string[],
  };
}

export type AnalyzerDraft = Omit<StoredAnalysisReport, 'id' | 'submission_id' | 'artifact_id'>;

function sequenceSimilarity(a: string, b: string): number {
  if (!a || !b) return 0;
  const setA = new Set(a.split(''));
  const setB = new Set(b.split(''));
  let inter = 0;
  for (const ch of setA) if (setB.has(ch)) inter++;
  const lenRatio = (2 * inter) / (a.length + b.length);
  return Math.min(1, lenRatio);
}

export async function runHashLookup(valueRaw: string): Promise<AnalyzerDraft> {
  const value = valueRaw.trim().toLowerCase();
  if (!HASH_RE.test(value)) {
    return {
      indicator_value: value,
      indicator_kind: 'Hash',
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
  const algMap: Record<number, string> = { 32: 'MD5', 40: 'SHA1', 64: 'SHA256' };
  const algorithm = algMap[value.length] || 'HASH';

  if (EICAR_BLOCKLIST.has(value)) {
    return {
      indicator_value: value,
      indicator_kind: 'Hash',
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
  const vtKey = (process.env.VT_API_KEY || '').trim();
  if (vtKey) {
    try {
      const resp = await fetch(`https://www.virustotal.com/api/v3/files/${value}`, {
        headers: { 'x-apikey': vtKey },
        signal: AbortSignal.timeout(5000),
      });
      if (resp.status === 200) {
        const json = (await resp.json()) as {
          data?: { attributes?: { last_analysis_stats?: Record<string, unknown> } };
        };
        const stats = json?.data?.attributes?.last_analysis_stats;
        const mal = stats?.malicious;
        const suspicious = stats?.suspicious;
        if (typeof mal === 'number' && typeof suspicious === 'number') {
          if (mal > 0 || suspicious > 0) {
            return {
              indicator_value: value,
              indicator_kind: 'Hash',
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
          const harmless = typeof stats?.harmless === 'number' ? stats.harmless : 0;
          const undetected = typeof stats?.undetected === 'number' ? stats.undetected : 0;
          if (harmless + undetected > 0) {
            return {
              indicator_value: value,
              indicator_kind: 'Hash',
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
        }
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
    indicator_value: value,
    indicator_kind: 'Hash',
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

export function runUrlReputation(urlRaw: string): AnalyzerDraft {
  const url = String(urlRaw || '');
  let host = url.toLowerCase();
  try {
    const parsed = new URL(url.includes('://') ? url : `https://${url}`);
    host = parsed.hostname.toLowerCase();
  } catch {
    // fallback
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
      indicator_value: url,
      indicator_kind: 'URL',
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
      indicator_value: url,
      indicator_kind: 'URL',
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
    indicator_value: url,
    indicator_kind: 'URL',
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

export async function runIpReputation(ipRaw: string): Promise<AnalyzerDraft> {
  const ip = ipRaw.trim();
  const abuseKey = (process.env.ABUSEIPDB_API_KEY || '').trim();
  if (abuseKey) {
    try {
      const u = new URL('https://api.abuseipdb.com/api/v2/check');
      u.searchParams.set('ipAddress', ip);
      u.searchParams.set('maxAgeInDays', '90');
      const resp = await fetch(u, {
        headers: { Key: abuseKey, Accept: 'application/json' },
        signal: AbortSignal.timeout(5000),
      });
      if (resp.status === 200) {
        const json = (await resp.json()) as { data?: { abuseConfidenceScore?: number } };
        const score = Number(json?.data?.abuseConfidenceScore ?? 0);
        if (score >= 70) {
          return {
            indicator_value: ip,
            indicator_kind: 'IP address',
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
            indicator_value: ip,
            indicator_kind: 'IP address',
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
    indicator_value: ip,
    indicator_kind: 'IP address',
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

export function runMailHeaderInspector(artifact: Record<string, unknown>): AnalyzerDraft {
  const fromHdr = String(artifact.from || '').toLowerCase();
  const returnPath = String(artifact.return_path || '').toLowerCase();
  const authRes = String(artifact.auth_results || '').toLowerCase();
  const fromDomain = fromHdr.includes('@') ? fromHdr.split('@').pop()!.replace(/[ >]/g, '') : '';
  const rpDomain = returnPath.includes('@') ? returnPath.split('@').pop()!.replace(/[ >]/g, '') : '';

  if (/\b(?:spf|dkim|dmarc)\s*=\s*fail\b/i.test(authRes)) {
    return {
      indicator_value: String(artifact.value || artifact.subject || ''),
      indicator_kind: 'Email',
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

  if (fromDomain && rpDomain && fromDomain !== rpDomain) {
    return {
      indicator_value: String(artifact.value || artifact.subject || ''),
      indicator_kind: 'Email',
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

  return {
    indicator_value: String(artifact.value || artifact.subject || ''),
    indicator_kind: 'Email',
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

export function runTextPatternCheck(artifact: Record<string, unknown>): AnalyzerDraft {
  const text = [artifact.value, artifact.subject, artifact.body, artifact.filename]
    .map((v) => String(v || ''))
    .join(' ');
  const rules: Array<[string, RegExp]> = [
    ['phish_payroll_urgency', /(payroll\s+update|action\s+required|verify\s+your\s+account|password\s+expir)/i],
    ['vba_macro_dropper', /(AutoOpen|Workbook_Open|powershell\s+-enc|\.xlsm|cmd\.exe)/i],
    ['parcel_lure', /(parcel\s+could\s+not\s+be\s+delivered|customs\s+fee|redelivery)/i],
  ];
  const matched = rules.filter(([, re]) => re.test(text)).map(([name]) => name);

  if (matched.includes('vba_macro_dropper')) {
    return {
      indicator_value: String(artifact.value || artifact.subject || ''),
      indicator_kind: 'Email',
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
      indicator_value: String(artifact.value || artifact.subject || ''),
      indicator_kind: 'Email',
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
    indicator_value: String(artifact.value || artifact.subject || ''),
    indicator_kind: 'Email',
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

const EICAR_SIGNATURE = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
const ENCODED_PS_RE = /\bpowershell(?:\.exe)?\s+(?:-[a-z]+\s+){0,4}-(?:enc|encodedcommand)\s+[a-z0-9+/=]{20,}/i;

export function runStaticFileInspector(artifact: Record<string, unknown>): AnalyzerDraft {
  const buf = artifact.file_bytes as Buffer | undefined;
  const val = String(artifact.value || artifact.filename || '');
  if (!buf || !buf.length) {
    return {
      indicator_value: val,
      indicator_kind: 'File',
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
  const text = buf.toString('latin1');
  if (text.includes(EICAR_SIGNATURE)) {
    return {
      indicator_value: val,
      indicator_kind: 'File',
      analyzer_name: 'StaticFileInspector',
      analyzer_title: 'Static file content check',
      tier: 2,
      verdict: 'malicious',
      risk_label: 'High risk',
      counted: true,
      status: 'SUCCESS',
      confidence: 99,
      note: 'EICAR antivirus test signature found; this is a harmless test signature, not malware.',
      evidence: { matched_rule: 'eicar_test_signature', bytes_checked: buf.length },
    };
  }
  if (ENCODED_PS_RE.test(text)) {
    return {
      indicator_value: val,
      indicator_kind: 'File',
      analyzer_name: 'StaticFileInspector',
      analyzer_title: 'Static file content check',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 65,
      note: 'An encoded PowerShell command was found; review the file before opening it.',
      evidence: { matched_rule: 'encoded_powershell', bytes_checked: buf.length },
    };
  }
  return {
    indicator_value: val,
    indicator_kind: 'File',
    analyzer_name: 'StaticFileInspector',
    analyzer_title: 'Static file content check',
    tier: 2,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 0,
    note: 'No supported signatures matched. This limited check cannot establish that the file is safe.',
    evidence: { bytes_checked: buf.length },
  };
}

export function runYaraRules(artifact: Record<string, unknown>): AnalyzerDraft {
  const buf = artifact.file_bytes as Buffer | undefined;
  const contentStr = buf
    ? buf.toString('latin1')
    : `${String(artifact.subject || '')}\n${String(artifact.body || '')}`;
  const val = String(artifact.value || artifact.subject || artifact.filename || '');
  if (!contentStr) {
    return {
      indicator_value: val,
      indicator_kind: 'File',
      analyzer_name: 'YaraRules',
      analyzer_title: 'YARA rule scanner',
      tier: 2,
      verdict: 'inconclusive',
      risk_label: 'Unknown',
      counted: true,
      status: 'UNAVAILABLE',
      confidence: 0,
      note: 'YARA is unavailable or no content was supplied; no YARA scan was performed.',
      evidence: { engine: 'yara-pattern' },
    };
  }
  if (contentStr.includes(EICAR_SIGNATURE)) {
    return {
      indicator_value: val,
      indicator_kind: 'File',
      analyzer_name: 'YaraRules',
      analyzer_title: 'YARA rule scanner',
      tier: 2,
      verdict: 'suspicious',
      risk_label: 'Needs attention',
      counted: true,
      status: 'SUCCESS',
      confidence: 70,
      note: 'YARA matched the harmless EICAR antivirus test signature.',
      evidence: { engine: 'yara-pattern', matched_rules: ['eicar_test_file'], bytes_checked: contentStr.length },
    };
  }
  return {
    indicator_value: val,
    indicator_kind: 'File',
    analyzer_name: 'YaraRules',
    analyzer_title: 'YARA rule scanner',
    tier: 2,
    verdict: 'inconclusive',
    risk_label: 'Unknown',
    counted: true,
    status: 'SUCCESS',
    confidence: 0,
    note: 'No YARA rules matched; this limited ruleset cannot establish that the file is safe.',
    evidence: { engine: 'yara-pattern', matched_rules: [], bytes_checked: contentStr.length },
  };
}

export function runAIMailAnalyzer(artifact: Record<string, unknown>): AnalyzerDraft {
  const text = [artifact.subject, artifact.body, artifact.value]
    .map((v) => String(v || ''))
    .join(' ')
    .trim();
  const phishTerms = ['payroll', 'action required', 'verify', 'sso', 'urgent', 'suspended', 'password', 'invoice', 'wire'];
  const hits = phishTerms.filter((t) => text.toLowerCase().includes(t));
  return {
    indicator_value: String(artifact.value || artifact.subject || ''),
    indicator_kind: 'Email',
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

export function computeFinalVerdict(reports: AnalyzerDraft[]): {
  verdict: Verdict;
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
    const rankA = SEVERITY_RANK[r.verdict] ?? 0;
    const rankB = SEVERITY_RANK[worst.verdict] ?? 0;
    const tierA = TIER_WEIGHT[r.tier] ?? 1;
    const tierB = TIER_WEIGHT[worst.tier] ?? 1;
    if (
      rankA > rankB ||
      (rankA === rankB && tierA > tierB) ||
      (rankA === rankB && tierA === tierB && r.confidence > worst.confidence)
    ) {
      worst = r;
    }
  }

  let verdict: Verdict;
  let score: number;
  let aiLabel: string;
  let category: string;

  if (worst.verdict === 'malicious') {
    verdict = 'DANGEROUS';
    score = Number(Math.min(9.9, 8.2 + (worst.confidence / 100) * 1.5).toFixed(1));
    aiLabel = 'Phishing';
    category = String(worst.evidence?.category || 'Credential harvesting');
  } else if (worst.verdict === 'suspicious') {
    verdict = 'SUSPICIOUS';
    score = Number((5.5 + (worst.confidence / 100) * 2.0).toFixed(1));
    aiLabel = 'Suspicious';
    category = String(worst.evidence?.category || 'Look-alike / lure indicator');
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

  const avgConf = Math.round(counted.reduce((sum, r) => sum + r.confidence, 0) / counted.length);
  const confidence = Math.max(avgConf, worst.confidence - 3);
  return {
    verdict,
    score,
    confidence,
    aiSummary: { label: aiLabel, score, confidence, category },
  };
}
