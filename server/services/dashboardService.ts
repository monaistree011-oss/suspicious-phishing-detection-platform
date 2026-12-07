import { store } from '../store.ts';
import type { UserRecord } from '../types.ts';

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

function monthBounds(year: number, month: number): [number, number] {
  const start = Date.UTC(year, month - 1, 1, 0, 0, 0, 0);
  const lastDay = new Date(Date.UTC(year, month, 0)).getUTCDate();
  const end = Date.UTC(year, month - 1, lastDay, 23, 59, 59, 999);
  return [start, end];
}

function prevMonth(year: number, month: number): [number, number] {
  if (month === 1) return [year - 1, 12];
  return [year, month - 1];
}

export function computeDashboard(year: number, month: number, scope: string, currentUser: UserRecord) {
  const [start, end] = monthBounds(year, month);
  const [prevY, prevM] = prevMonth(year, month);
  const [pStart, pEnd] = monthBounds(prevY, prevM);

  let countryUserIds: Set<number> | null = null;
  if (scope !== 'Overall' && currentUser.country) {
    countryUserIds = new Set(store.users.filter((u) => u.country === scope).map((u) => u.id));
  }

  const rows = store.submissions.filter((s) => {
    const t = Date.parse(s.created_at);
    if (t < start || t > end) return false;
    if (countryUserIds && !countryUserIds.has(s.user_id)) return false;
    return true;
  });

  const prevRows = store.submissions.filter((s) => {
    const t = Date.parse(s.created_at);
    if (t < pStart || t > pEnd) return false;
    if (countryUserIds && !countryUserIds.has(s.user_id)) return false;
    return true;
  });

  const reportsTotal = rows.length;
  const prevReportsTotal = prevRows.length;
  const reportsDelta = reportsTotal - prevReportsTotal;
  const reportsDeltaPct = prevReportsTotal > 0 ? Math.round((reportsDelta / prevReportsTotal) * 100) : 0;

  const weekCounts = [0, 0, 0, 0];
  for (const r of rows) {
    const day = new Date(r.created_at).getUTCDate();
    const idx = Math.min(3, Math.floor((day - 1) / 8));
    weekCounts[idx] += 1;
  }
  const weeklySparkline = weekCounts.map((c, idx) => ({ week: `W${idx + 1}`, count: c }));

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
  const newAccounts = store.users.filter((u) => {
    const t = Date.parse(u.created_at);
    return t >= start && t <= end;
  }).length;

  return {
    month,
    year,
    month_label: MONTH_NAMES[month] || '',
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
