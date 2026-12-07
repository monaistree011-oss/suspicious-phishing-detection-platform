import { store } from '../store.ts';
import type { MessageClassification, MessageRecord } from '../types.ts';

const STOP_WORDS = new Set([
  'the', 'and', 'for', 'are', 'but', 'not', 'you', 'all', 'can', 'had', 'her', 'was',
  'one', 'our', 'out', 'day', 'get', 'has', 'him', 'his', 'how', 'its', 'may', 'new',
  'now', 'old', 'see', 'two', 'who', 'boy', 'did', 'let', 'put', 'say', 'she', 'too',
  'use', 'via', 'with', 'from', 'this', 'that', 'your', 'have', 'will', 'been', 'they',
  'what', 'when', 'make', 'like', 'time', 'just', 'know', 'take', 'into', 'year', 'some',
  'could', 'them', 'than', 'then', 'look', 'only', 'come', 'over', 'also', 'back', 'after',
  'work', 'well', 'even', 'want', 'give', 'most', 'very', 'example', 'com', 'http', 'https',
]);

const SHORT_MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function formatShortDate(d: Date): string {
  return `${d.getUTCDate()} ${SHORT_MONTHS[d.getUTCMonth()]}`;
}

function tokenize(text: string): string[] {
  return (text.toLowerCase().match(/[a-z0-9]{2,}/g) || []).filter((t) => !STOP_WORDS.has(t));
}

function buildTfidf(docs: string[]): number[][] {
  const tokenized = docs.map(tokenize);
  const df = new Map<string, number>();
  for (const tokens of tokenized) {
    for (const term of new Set(tokens)) {
      df.set(term, (df.get(term) ?? 0) + 1);
    }
  }

  const vocab = Array.from(df.entries())
    .sort((a, b) => b[1] - a[1])
    .slice(0, 120)
    .map(([term]) => term);

  const termIndex = new Map(vocab.map((t, i) => [t, i]));
  const nDocs = docs.length;
  const dim = vocab.length;

  return tokenized.map((tokens) => {
    const vec = new Array<number>(dim).fill(0);
    for (const t of tokens) {
      const idx = termIndex.get(t);
      if (idx !== undefined) vec[idx] += 1;
    }
    let normSq = 0;
    for (let j = 0; j < dim; j++) {
      if (vec[j] > 0) {
        const idf = Math.log((1 + nDocs) / (1 + (df.get(vocab[j]) ?? 1))) + 1;
        vec[j] = vec[j] * idf;
        normSq += vec[j] * vec[j];
      }
    }
    const norm = Math.sqrt(normSq);
    if (norm > 0) {
      for (let j = 0; j < dim; j++) vec[j] /= norm;
    }
    return vec;
  });
}

function powerIterationTopK(matrix: number[][]): { coords: Array<[number, number]>; variancePct: number } {
  const n = matrix.length;
  const d = matrix[0]?.length ?? 0;
  if (n === 0 || d === 0) {
    return { coords: matrix.map(() => [0, 0]), variancePct: 0 };
  }

  // Center matrix
  const mean = new Array<number>(d).fill(0);
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < d; j++) mean[j] += matrix[i][j];
  }
  for (let j = 0; j < d; j++) mean[j] /= n;

  const centered = matrix.map((row) => row.map((v, j) => v - mean[j]));

  let totalVar = 0;
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < d; j++) totalVar += centered[i][j] * centered[i][j];
  }

  const findComponent = (deflated: number[][]): { vec: number[]; eigenvalue: number; proj: number[] } => {
    let v = new Array<number>(d).fill(0).map((_, idx) => Math.sin(idx + 1) + 1);
    let norm = Math.hypot(...v) || 1;
    v = v.map((x) => x / norm);

    for (let iter = 0; iter < 30; iter++) {
      const xv = deflated.map((row) => row.reduce((acc, val, j) => acc + val * v[j], 0));
      const next = new Array<number>(d).fill(0);
      for (let i = 0; i < n; i++) {
        const s = xv[i];
        for (let j = 0; j < d; j++) next[j] += deflated[i][j] * s;
      }
      norm = Math.hypot(...next) || 1;
      v = next.map((x) => x / norm);
    }

    const proj = deflated.map((row) => row.reduce((acc, val, j) => acc + val * v[j], 0));
    const eigenvalue = proj.reduce((acc, p) => acc + p * p, 0);
    return { vec: v, eigenvalue, proj };
  };

  const c1 = findComponent(centered);
  const deflated = centered.map((row, i) => row.map((val, j) => val - c1.proj[i] * c1.vec[j]));
  const c2 = findComponent(deflated);

  const variancePct =
    totalVar > 0 ? Math.max(1, Math.round(((c1.eigenvalue + c2.eigenvalue) / totalVar) * 100)) : 50;

  const coords: Array<[number, number]> = c1.proj.map((x, i) => [x, c2.proj[i]]);
  return { coords, variancePct };
}

export function computeCampaigns(periodDays = 15) {
  if (!store.messages.length) {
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

  let maxTs = -Infinity;
  for (const m of store.messages) {
    const t = Date.parse(m.sent_at);
    if (t > maxTs) maxTs = t;
  }

  const maxDate = new Date(maxTs);
  const windowStart = new Date(maxTs - (periodDays - 1) * 86400000);
  const startDayTs = Date.UTC(windowStart.getUTCFullYear(), windowStart.getUTCMonth(), windowStart.getUTCDate());

  const messages = store.messages
    .filter((m) => {
      const t = Date.parse(m.sent_at);
      return t >= startDayTs && t <= maxTs;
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

  const corpus = messages.map((m) => `${m.subject} ${m.sender} ${m.body_text}`);
  const tfidf = buildTfidf(corpus);
  const { coords, variancePct } = powerIterationTopK(tfidf);

  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;
  for (const [x, y] of coords) {
    if (x < minX) minX = x;
    if (x > maxX) maxX = x;
    if (y < minY) minY = y;
    if (y > maxY) maxY = y;
  }

  const scaledCoords = coords.map(([x, y]) => {
    const sx = maxX > minX ? -3.1 + ((x - minX) / (maxX - minX)) * 5.8 : 0;
    const sy = maxY > minY ? -1.9 + ((y - minY) / (maxY - minY)) * 3.4 : 0;
    return [Math.round(sx * 100) / 100, Math.round(sy * 100) / 100] as [number, number];
  });

  // Nearest neighbors
  const nearestDist = new Array<number>(total).fill(0);
  const neighborTop5: number[][] = [];
  for (let i = 0; i < total; i++) {
    const dists: Array<{ idx: number; d: number }> = [];
    for (let j = 0; j < total; j++) {
      if (i === j) continue;
      let sumSq = 0;
      const va = tfidf[i];
      const vb = tfidf[j];
      for (let f = 0; f < va.length; f++) {
        const diff = va[f] - vb[f];
        sumSq += diff * diff;
      }
      dists.push({ idx: j, d: Math.sqrt(sumSq) });
    }
    dists.sort((a, b) => a.d - b.d);
    nearestDist[i] = dists[0]?.d ?? 0;
    neighborTop5.push(dists.slice(0, 5).map((x) => x.idx));
  }

  const sortedNearest = [...nearestDist].sort((a, b) => a - b);
  const p95Idx = Math.min(sortedNearest.length - 1, Math.floor(0.95 * (sortedNearest.length - 1)));
  const p95Dist = sortedNearest[p95Idx] ?? 999;
  const novelCutoff = maxDate.getTime() - 7 * 86400000;

  const embeddingPoints = [];
  const nearKnownBad = [];
  const novelMessages = [];

  for (let i = 0; i < total; i++) {
    const m = messages[i];
    const [x, y] = scaledCoords[i];
    const pt = {
      id: m.id,
      x,
      y,
      classification: m.classification,
      subject: m.subject,
      sender: m.sender,
      date: m.sent_at.slice(0, 10),
      campaign_name: m.campaign_name,
    };
    embeddingPoints.push(pt);

    if (neighborTop5[i].length > 0 && m.classification !== 'Dangerous') {
      const badNeighbors = neighborTop5[i].filter((ni) => messages[ni].classification === 'Dangerous').length;
      if (badNeighbors / neighborTop5[i].length >= 0.6) {
        nearKnownBad.push(pt);
      }
    }

    if (Date.parse(m.sent_at) >= novelCutoff && nearestDist[i] > p95Dist) {
      novelMessages.push(pt);
    }
  }

  const dayBuckets = new Map<string, { date_label: string; other: number; dangerous: number }>();
  for (let offset = 0; offset < periodDays; offset++) {
    const d = new Date(startDayTs + offset * 86400000);
    const key = d.toISOString().slice(0, 10);
    dayBuckets.set(key, {
      date_label: formatShortDate(d),
      other: 0,
      dangerous: 0,
    });
  }

  for (const m of messages) {
    const key = m.sent_at.slice(0, 10);
    const bucket = dayBuckets.get(key);
    if (bucket) {
      if (m.classification === 'Dangerous') bucket.dangerous += 1;
      else bucket.other += 1;
    }
  }

  const messagesPerDay = Array.from(dayBuckets.values());
  let peakEntry = messagesPerDay[0];
  let peakCount = -1;
  for (const entry of messagesPerDay) {
    const c = entry.other + entry.dangerous;
    if (c > peakCount) {
      peakCount = c;
      peakEntry = entry;
    }
  }

  const refGroups = new Map<string, MessageRecord[]>();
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
      const firstDt = new Date(Math.min(...times));
      const lastDt = new Date(Math.max(...times));
      const firstDayMidnight = Date.UTC(firstDt.getUTCFullYear(), firstDt.getUTCMonth(), firstDt.getUTCDate());
      const lastDayMidnight = Date.UTC(lastDt.getUTCFullYear(), lastDt.getUTCMonth(), lastDt.getUTCDate());
      const startOffset = Math.max(0, Math.round((firstDayMidnight - startDayTs) / 86400000));
      const duration = Math.max(1, Math.round((lastDayMidnight - firstDayMidnight) / 86400000) + 1);
      return {
        name: grp[0].campaign_name || ref,
        start_date: firstDt.toISOString().slice(0, 10),
        end_date: lastDt.toISOString().slice(0, 10),
        start_label: formatShortDate(firstDt),
        end_label: formatShortDate(lastDt),
        start_offset_days: startOffset,
        duration_days: duration,
        message_count: grp.length,
      };
    })
    .sort((a, b) => b.message_count - a.message_count);

  const largest = campaignWindows.length
    ? { name: campaignWindows[0].name, count: campaignWindows[0].message_count }
    : { name: 'None', count: 0 };

  const classes: MessageClassification[] = ['Safe', 'Unwanted', 'Suspicious', 'Dangerous'];
  const counts: Record<MessageClassification, number> = {
    Safe: 0,
    Unwanted: 0,
    Suspicious: 0,
    Dangerous: 0,
  };
  for (const m of messages) counts[m.classification] += 1;

  const pct = (n: number) => (total > 0 ? Math.round((n / total) * 100) : 0);

  return {
    period_days: periodDays,
    total_messages: total,
    largest_campaign: largest,
    peak_day: { date_label: peakEntry?.date_label ?? '-', count: Math.max(0, peakCount) },
    variance_explained_pct: variancePct,
    cluster_counts: { ...counts },
    embedding_points: embeddingPoints,
    near_known_bad: nearKnownBad.slice(0, 10),
    novel_messages: novelMessages.slice(0, 10),
    messages_per_day: messagesPerDay,
    campaign_windows: campaignWindows.slice(0, 5),
    classification_mix: Object.fromEntries(
      classes.map((cls) => [cls, { count: counts[cls], pct: pct(counts[cls]) }])
    ),
  };
}
