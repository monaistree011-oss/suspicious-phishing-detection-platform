import { MessageClassification, StoredMessage, StoredSubmission, StoredUser } from './types.ts';

const MONTH_NAMES = [
  '',
  'January',
  'February',
  'March',
  'April',
  'May',
  'June',
  'July',
  'August',
  'September',
  'October',
  'November',
  'December',
];

const SHORT_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function monthBounds(year: number, month: number): [number, number] {
  const start = Date.UTC(year, month - 1, 1, 0, 0, 0, 0);
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const end = Date.UTC(year, month - 1, lastDay, 23, 59, 59, 999);
  return [start, end];
}

export function computeDashboard(
  submissions: StoredSubmission[],
  users: StoredUser[],
  year: number,
  month: number,
  scope: string,
  currentUser: StoredUser
) {
  const [start, end] = monthBounds(year, month);
  const prevY = month === 1 ? year - 1 : year;
  const prevM = month === 1 ? 12 : month - 1;
  const [pStart, pEnd] = monthBounds(prevY, prevM);

  const countryUserIds =
    scope !== 'Overall' && currentUser.country
      ? new Set(users.filter((u) => u.country === scope).map((u) => u.id))
      : null;

  const filterRow = (s: StoredSubmission, lo: number, hi: number) => {
    const t = Date.parse(s.created_at);
    if (t < lo || t > hi) return false;
    if (countryUserIds && !countryUserIds.has(s.user_id)) return false;
    return true;
  };

  const rows = submissions.filter((s) => filterRow(s, start, end));
  const prevRows = submissions.filter((s) => filterRow(s, pStart, pEnd));

  const reportsTotal = rows.length;
  const prevReportsTotal = prevRows.length;
  const reportsDelta = reportsTotal - prevReportsTotal;
  const reportsDeltaPct =
    prevReportsTotal > 0 ? Math.round((reportsDelta / prevReportsTotal) * 100) : 0;

  const weekCounts = [0, 0, 0, 0];
  for (const r of rows) {
    const day = new Date(r.created_at).getUTCDate();
    const idx = Math.min(3, Math.floor((day - 1) / 8));
    weekCounts[idx]++;
  }
  const weeklySparkline = weekCounts.map((count, i) => ({ week: `W${i + 1}`, count }));

  const inProgress = rows.filter((r) => r.status === 'PENDING' || r.status === 'RUNNING').length;
  const completed = rows.filter((r) => r.status === 'DONE' || r.status === 'FAILURE');

  const safeC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'SAFE').length;
  const incC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'INCONCLUSIVE').length;
  const suspC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'SUSPICIOUS').length;
  const dangC = completed.filter((r) => r.status === 'DONE' && r.verdict === 'DANGEROUS').length;
  const failC = completed.filter((r) => r.status === 'FAILURE' || r.verdict === 'FAILURE').length;

  const totalVerdict = safeC + incC + suspC + dangC + failC;
  const pct = (n: number) => (totalVerdict > 0 ? Math.round((n / totalVerdict) * 100) : 0);

  const prevDang = prevRows.filter((r) => r.status === 'DONE' && r.verdict === 'DANGEROUS').length;
  const dangDelta = dangC - prevDang;
  const dangDeltaPct = prevDang > 0 ? Math.round((dangDelta / prevDang) * 100) : 0;

  const reporterIds = new Set(rows.map((r) => r.user_id));
  const newAccounts = users.filter((u) => {
    const t = Date.parse(u.created_at);
    return t >= start && t <= end;
  }).length;

  return {
    month,
    year,
    month_label: MONTH_NAMES[month] || 'October',
    scope,
    has_country: Boolean(currentUser.country),
    reports_total: reportsTotal,
    prev_reports_total: prevReportsTotal,
    reports_delta: reportsDelta,
    reports_delta_pct: reportsDeltaPct,
    weekly_sparkline: weeklySparkline,
    dangerous_total: dangC,
    dangerous_pct_of_verdict: pct(dangC),
    prev_dangerous_total: prevDang,
    dangerous_delta: dangDelta,
    dangerous_delta_pct: dangDeltaPct,
    reporters_total: reporterIds.size,
    new_accounts_month: newAccounts,
    outcomes_total_with_verdict: totalVerdict,
    outcomes: {
      safe: { count: safeC, pct: pct(safeC) },
      inconclusive: { count: incC, pct: pct(incC) },
      suspicious: { count: suspC, pct: pct(suspC) },
      dangerous: { count: dangC, pct: pct(dangC) },
      failure: { count: failC, pct: pct(failC) },
    },
    in_progress: inProgress,
    reported_breakdown: {
      emails: rows.filter((r) => r.type === 'MAIL').length,
      files: rows.filter((r) => r.type === 'FILE').length,
      urls: rows.filter((r) => r.type === 'URL').length,
      ips: rows.filter((r) => r.type === 'IP').length,
      hashes: rows.filter((r) => r.type === 'HASH').length,
      ioc_groups: rows.filter((r) => r.type === 'IOC').length,
    },
  };
}

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'any', 'can', 'had', 'her', 'was', 'one',
  'our', 'out', 'day', 'get', 'has', 'him', 'his', 'how', 'its', 'may', 'new', 'now', 'old', 'see',
  'two', 'way', 'who', 'did', 'let', 'put', 'say', 'she', 'too', 'use', 'your', 'from', 'with',
  'this', 'that', 'have', 'will', 'via', 'example', 'com',
]);

function tokenize(text: string): string[] {
  return (text.toLowerCase().match(/[a-z0-9]{2,}/g) || []).filter((t) => !STOP_WORDS.has(t));
}

function powerIterationTop2(cov: number[][], dim: number): { coords: number[][]; variancePct: number } {
  const totalVar = cov.reduce((acc, row, i) => acc + Math.max(0, row[i]), 0) || 1;
  const vecs: number[][] = [];
  const eigVals: number[] = [];

  const mat = cov.map((r) => [...r]);

  for (let comp = 0; comp < 2; comp++) {
    let v = Array.from({ length: dim }, (_, i) => ((i * 7 + comp * 13 + 3) % 11) + 1);
    let norm = Math.hypot(...v) || 1;
    v = v.map((x) => x / norm);

    let lambda = 0;
    for (let iter = 0; iter < 30; iter++) {
      const next = new Array(dim).fill(0);
      for (let i = 0; i < dim; i++) {
        let sum = 0;
        const row = mat[i];
        for (let j = 0; j < dim; j++) sum += row[j] * v[j];
        next[i] = sum;
      }
      norm = Math.hypot(...next) || 1;
      v = next.map((x) => x / norm);
      lambda = norm;
    }
    vecs.push(v);
    eigVals.push(lambda);

    // Deflate matrix
    for (let i = 0; i < dim; i++) {
      for (let j = 0; j < dim; j++) {
        mat[i][j] -= lambda * v[i] * v[j];
      }
    }
  }

  const variancePct = Math.max(1, Math.min(99, Math.round(((eigVals[0] + eigVals[1]) / totalVar) * 100)));
  return { coords: vecs, variancePct };
}

export function computeCampaigns(messagesAll: StoredMessage[], periodDays = 15) {
  if (!messagesAll.length) {
    return {
      period_days: periodDays,
      total_messages: 0,
      largest_campaign: { name: 'None', count: 0 },
      peak_day: { date_label: '-', count: 0 },
      variance_explained_pct: 0,
      cluster_counts: { Safe: 0, Unwanted: 0, Suspicious: 0, Dangerous: 0 },
      embedding_points: [],
      near_known_bad: [],
      novel_messages: [],
      messages_per_day: [],
      campaign_windows: [],
      classification_mix: {
        Safe: { count: 0, pct: 0 },
        Unwanted: { count: 0, pct: 0 },
        Suspicious: { count: 0, pct: 0 },
        Dangerous: { count: 0, pct: 0 },
      },
    };
  }

  const maxTs = Math.max(...messagesAll.map((m) => Date.parse(m.sent_at)));
  const maxDate = new Date(maxTs);
  const startDay = new Date(Date.UTC(maxDate.getUTCFullYear(), maxDate.getUTCMonth(), maxDate.getUTCDate() - (periodDays - 1)));
  const startTs = startDay.getTime();

  const messages = messagesAll
    .filter((m) => {
      const t = Date.parse(m.sent_at);
      return t >= startTs && t <= maxTs;
    })
    .sort((a, b) => Date.parse(a.sent_at) - Date.parse(b.sent_at) || a.id - b.id);

  const total = messages.length;
  if (total < 3) {
    return {
      period_days: periodDays,
      total_messages: total,
      largest_campaign: { name: 'None', count: 0 },
      peak_day: { date_label: '-', count: 0 },
      variance_explained_pct: 0,
      cluster_counts: { Safe: 0, Unwanted: 0, Suspicious: 0, Dangerous: 0 },
      embedding_points: [],
      near_known_bad: [],
      novel_messages: [],
      messages_per_day: [],
      campaign_windows: [],
      classification_mix: {
        Safe: { count: 0, pct: 0 },
        Unwanted: { count: 0, pct: 0 },
        Suspicious: { count: 0, pct: 0 },
        Dangerous: { count: 0, pct: 0 },
      },
    };
  }

  // Build TF-IDF vectors (top 120 terms)
  const docTokens = messages.map((m) => tokenize(`${m.subject} ${m.sender} ${m.body_text}`));
  const df = new Map<string, number>();
  for (const toks of docTokens) {
    for (const t of new Set(toks)) df.set(t, (df.get(t) || 0) + 1);
  }
  const vocab = Array.from(df.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 120)
    .map(([term]) => term);
  const vocabIdx = new Map(vocab.map((t, idx) => [t, idx]));
  const dim = vocab.length || 1;

  const matrix: number[][] = docTokens.map((toks) => {
    const vec = new Array(dim).fill(0);
    const counts = new Map<number, number>();
    for (const t of toks) {
      const idx = vocabIdx.get(t);
      if (idx !== undefined) counts.set(idx, (counts.get(idx) || 0) + 1);
    }
    let norm = 0;
    for (const [idx, tf] of counts.entries()) {
      const idf = Math.log((1 + total) / (1 + (df.get(vocab[idx]) || 1))) + 1;
      const w = tf * idf;
      vec[idx] = w;
      norm += w * w;
    }
    const len = Math.sqrt(norm) || 1;
    for (let i = 0; i < dim; i++) vec[i] /= len;
    return vec;
  });

  // Mean-center and compute covariance for PCA
  const mean = new Array(dim).fill(0);
  for (const row of matrix) {
    for (let j = 0; j < dim; j++) mean[j] += row[j] / total;
  }
  const centered = matrix.map((row) => row.map((v, j) => v - mean[j]));
  const cov: number[][] = Array.from({ length: dim }, () => new Array(dim).fill(0));
  for (const row of centered) {
    for (let i = 0; i < dim; i++) {
      if (row[i] === 0) continue;
      for (let j = i; j < dim; j++) {
        cov[i][j] += row[i] * row[j];
      }
    }
  }
  for (let i = 0; i < dim; i++) {
    for (let j = i; j < dim; j++) {
      cov[i][j] /= Math.max(1, total - 1);
      cov[j][i] = cov[i][j];
    }
  }

  const { coords: basis, variancePct } = powerIterationTop2(cov, dim);
  const rawX = centered.map((r) => r.reduce((s, v, j) => s + v * basis[0][j], 0));
  const rawY = centered.map((r) => r.reduce((s, v, j) => s + v * basis[1][j], 0));

  const minX = Math.min(...rawX);
  const maxX = Math.max(...rawX);
  const minY = Math.min(...rawY);
  const maxY = Math.max(...rawY);
  const xs = rawX.map((x) => (maxX > minX ? -3.1 + ((x - minX) / (maxX - minX)) * 5.8 : 0));
  const ys = rawY.map((y) => (maxY > minY ? -1.9 + ((y - minY) / (maxY - minY)) * 3.4 : 0));

  // Euclidean distances for NearestNeighbors
  const k = Math.min(6, total);
  const nearestDists: number[] = [];
  const neighborLists: number[][] = [];
  for (let i = 0; i < total; i++) {
    const dists: Array<{ idx: number; d: number }> = [];
    for (let j = 0; j < total; j++) {
      if (i === j) continue;
      let sumSq = 0;
      for (let c = 0; c < dim; c++) {
        const diff = matrix[i][c] - matrix[j][c];
        sumSq += diff * diff;
      }
      dists.push({ idx: j, d: Math.sqrt(sumSq) });
    }
    dists.sort((a, b) => a.d - b.d);
    nearestDists.push(dists[0]?.d ?? 0);
    neighborLists.push(dists.slice(0, k - 1).map((x) => x.idx));
  }

  const sortedDists = [...nearestDists].sort((a, b) => a - b);
  const p95Dist = sortedDists[Math.min(sortedDists.length - 1, Math.floor(sortedDists.length * 0.95))] ?? 999;
  const novelCutoff = maxTs - 7 * 86400000;

  const embeddingPoints = [];
  const nearKnownBad = [];
  const novelMessages = [];

  for (let i = 0; i < total; i++) {
    const m = messages[i];
    const pt = {
      id: m.id,
      x: Number(xs[i].toFixed(2)),
      y: Number(ys[i].toFixed(2)),
      classification: m.classification,
      subject: m.subject,
      sender: m.sender,
      date: m.sent_at.slice(0, 10),
      campaign_name: m.campaign_name,
    };
    embeddingPoints.push(pt);

    if (k > 2 && m.classification !== 'Dangerous') {
      const neighbors = neighborLists[i];
      const bad = neighbors.filter((ni) => messages[ni].classification === 'Dangerous').length;
      if (neighbors.length > 0 && bad / neighbors.length >= 0.6) {
        nearKnownBad.push(pt);
      }
    }
    if (Date.parse(m.sent_at) >= novelCutoff && nearestDists[i] > p95Dist) {
      novelMessages.push(pt);
    }
  }

  // Daily series
  const dayBuckets = new Map<string, { date_label: string; other: number; dangerous: number }>();
  for (let offset = 0; offset < periodDays; offset++) {
    const d = new Date(startTs + offset * 86400000);
    const key = d.toISOString().slice(0, 10);
    const label = `${d.getUTCDate()} ${SHORT_MONTHS[d.getUTCMonth()]}`;
    dayBuckets.set(key, { date_label: label, other: 0, dangerous: 0 });
  }
  for (const m of messages) {
    const key = m.sent_at.slice(0, 10);
    const bucket = dayBuckets.get(key);
    if (bucket) {
      if (m.classification === 'Dangerous') bucket.dangerous++;
      else bucket.other++;
    }
  }
  const messagesPerDay = Array.from(dayBuckets.values());
  let peakEntry = messagesPerDay[0] || { date_label: '-', other: 0, dangerous: 0 };
  for (const entry of messagesPerDay) {
    if (entry.other + entry.dangerous > peakEntry.other + peakEntry.dangerous) {
      peakEntry = entry;
    }
  }

  // Campaign windows grouped by source_ref
  const refGroups = new Map<string, StoredMessage[]>();
  for (const m of messages) {
    if (m.source_ref) {
      const arr = refGroups.get(m.source_ref) || [];
      arr.push(m);
      refGroups.set(m.source_ref, arr);
    }
  }
  const campaignWindows = Array.from(refGroups.entries())
    .map(([ref, grp]) => {
      const times = grp.map((g) => Date.parse(g.sent_at));
      const first = new Date(Math.min(...times));
      const last = new Date(Math.max(...times));
      const firstDayMidnight = Date.UTC(first.getUTCFullYear(), first.getUTCMonth(), first.getUTCDate());
      const lastDayMidnight = Date.UTC(last.getUTCFullYear(), last.getUTCMonth(), last.getUTCDate());
      const startOffset = Math.max(0, Math.round((firstDayMidnight - startTs) / 86400000));
      const duration = Math.max(1, Math.round((lastDayMidnight - firstDayMidnight) / 86400000) + 1);
      return {
        name: grp[0].campaign_name || ref,
        start_date: first.toISOString().slice(0, 10),
        end_date: last.toISOString().slice(0, 10),
        start_label: `${first.getUTCDate()} ${SHORT_MONTHS[first.getUTCMonth()]}`,
        end_label: `${last.getUTCDate()} ${SHORT_MONTHS[last.getUTCMonth()]}`,
        start_offset_days: startOffset,
        duration_days: duration,
        message_count: grp.length,
      };
    })
    .sort((a, b) => b.message_count - a.message_count);

  const largestCampaign = campaignWindows.length
    ? { name: campaignWindows[0].name, count: campaignWindows[0].message_count }
    : { name: 'None', count: 0 };

  const classes: MessageClassification[] = ['Safe', 'Unwanted', 'Suspicious', 'Dangerous'];
  const counts: Record<MessageClassification, number> = {
    Safe: 0,
    Unwanted: 0,
    Suspicious: 0,
    Dangerous: 0,
  };
  for (const m of messages) counts[m.classification]++;
  const pct = (n: number) => (total > 0 ? Math.round((n / total) * 100) : 0);

  return {
    period_days: periodDays,
    total_messages: total,
    largest_campaign: largestCampaign,
    peak_day: { date_label: peakEntry.date_label, count: peakEntry.other + peakEntry.dangerous },
    variance_explained_pct: variancePct,
    cluster_counts: { ...counts },
    embedding_points: embeddingPoints,
    near_known_bad: nearKnownBad.slice(0, 10),
    novel_messages: novelMessages.slice(0, 10),
    messages_per_day: messagesPerDay,
    campaign_windows: campaignWindows.slice(0, 5),
    classification_mix: {
      Safe: { count: counts.Safe, pct: pct(counts.Safe) },
      Unwanted: { count: counts.Unwanted, pct: pct(counts.Unwanted) },
      Suspicious: { count: counts.Suspicious, pct: pct(counts.Suspicious) },
      Dangerous: { count: counts.Dangerous, pct: pct(counts.Dangerous) },
    },
  };
}
