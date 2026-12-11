import React, { useEffect, useMemo, useState } from 'react';
import {
  Box,
  FormControl,
  IconButton,
  InputLabel,
  MenuItem,
  Select,
  Typography,
} from '@mui/material';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { Line, LineChart, ResponsiveContainer } from 'recharts';
import { useAuth } from '../context/AuthContext';
import { apiGetDashboard } from '../api/client';
import { DashboardData } from '../types';
import { TOKENS } from '../theme';
import { SkeletonLoader } from '../components/SkeletonLoader';

const MONTHS = [
  { value: 9, label: 'September' },
  { value: 10, label: 'October' },
  { value: 11, label: 'November' },
];

function createEmptyDashboard(month: number, year: number, scope: string): DashboardData {
  const monthLabel = MONTHS.find((m) => m.value === month)?.label ?? 'October';
  return {
    month,
    year,
    month_label: monthLabel,
    scope,
    has_country: false,
    reports_total: 0,
    prev_reports_total: 0,
    reports_delta: 0,
    reports_delta_pct: 0,
    weekly_sparkline: [
      { week: 'W1', count: 0 },
      { week: 'W2', count: 0 },
      { week: 'W3', count: 0 },
      { week: 'W4', count: 0 },
    ],
    dangerous_total: 0,
    dangerous_pct_of_verdict: 0,
    prev_dangerous_total: 0,
    dangerous_delta: 0,
    dangerous_delta_pct: 0,
    reporters_total: 0,
    new_accounts_month: 0,
    outcomes_total_with_verdict: 0,
    outcomes: {
      safe: { count: 0, pct: 0 },
      inconclusive: { count: 0, pct: 0 },
      suspicious: { count: 0, pct: 0 },
      dangerous: { count: 0, pct: 0 },
      failure: { count: 0, pct: 0 },
    },
    in_progress: 0,
    reported_breakdown: {
      emails: 0,
      files: 0,
      urls: 0,
      ips: 0,
      hashes: 0,
      ioc_groups: 0,
    },
  };
}

export const DashboardPage: React.FC = () => {
  const { user } = useAuth();
  const [scope, setScope] = useState('Overall');
  const [month, setMonth] = useState(10);
  const [year, setYear] = useState(2026);
  const [loading, setLoading] = useState(false);
  const [apiData, setApiData] = useState<DashboardData | null>(null);

  const loadDashboard = async () => {
    setLoading(true);
    try {
      const res = await apiGetDashboard(month, year, scope);
      setApiData(res);
    } catch {
      setApiData(null);
    } finally {
      setTimeout(() => setLoading(false), 260);
    }
  };

  useEffect(() => {
    loadDashboard();
  }, [month, year, scope]);

  const data = useMemo(
    () => apiData ?? createEmptyDashboard(month, year, scope),
    [apiData, month, year, scope]
  );

  const prevMonthName = month === 10 ? 'September' : month === 9 ? 'August' : 'October';

  const handleRefresh = () => {
    loadDashboard();
  };

  const outcomeRows: Array<{ label: string; color: string; count: number; pct: number; hatched?: boolean }> = [
    { label: 'Safe', color: TOKENS.verdict.SAFE.color, ...data.outcomes.safe },
    { label: 'Inconclusive', color: TOKENS.verdict.INCONCLUSIVE.color, ...data.outcomes.inconclusive },
    { label: 'Suspicious', color: TOKENS.verdict.SUSPICIOUS.color, ...data.outcomes.suspicious },
    { label: 'Dangerous', color: TOKENS.verdict.DANGEROUS.color, ...data.outcomes.dangerous },
    { label: 'Failure', color: TOKENS.verdict.FAILURE.color, hatched: true, ...data.outcomes.failure },
  ];

  const reportedRows = [
    { label: 'Emails', count: data.reported_breakdown.emails },
    { label: 'Files', count: data.reported_breakdown.files },
    { label: 'URLs', count: data.reported_breakdown.urls },
    { label: 'IP addresses', count: data.reported_breakdown.ips },
    { label: 'Hashes', count: data.reported_breakdown.hashes },
    { label: 'Indicator groups', count: data.reported_breakdown.ioc_groups },
  ];

  return (
    <Box>
      {/* Header + Filters */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 2,
          mb: 3,
        }}
      >
        <Box>
          <Typography variant="h4" sx={{ mb: 0.3 }}>
            Dashboard
          </Typography>
          <Typography sx={{ fontSize: '14px', fontWeight: 500, color: TOKENS.textPrimary, mb: 0.4 }}>
            {data.month_label} {year} · {scope}
          </Typography>
          {!user?.country && (
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
              Only Overall is available: your profile has no country that can be used as a scope.
            </Typography>
          )}
        </Box>

        <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 1.25 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexWrap: 'wrap' }}>
            <FormControl size="small" sx={{ minWidth: 165 }}>
              <InputLabel sx={{ color: 'rgba(255,255,255,0.55)' }}>Scope</InputLabel>
              <Select
                label="Scope"
                value={scope}
                onChange={(e) => setScope(e.target.value)}
              >
                <MenuItem value="Overall">Overall</MenuItem>
                {user?.country && <MenuItem value={user.country}>{user.country}</MenuItem>}
              </Select>
            </FormControl>

            <FormControl size="small" sx={{ minWidth: 130 }}>
              <InputLabel>Month</InputLabel>
              <Select
                label="Month"
                value={month}
                onChange={(e) => setMonth(Number(e.target.value))}
              >
                {MONTHS.map((m) => (
                  <MenuItem key={m.value} value={m.value}>
                    {m.label}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>

            <FormControl size="small" sx={{ minWidth: 96 }}>
              <InputLabel>Year</InputLabel>
              <Select
                label="Year"
                value={year}
                onChange={(e) => setYear(Number(e.target.value))}
              >
                <MenuItem value={2026}>2026</MenuItem>
                <MenuItem value={2025}>2025</MenuItem>
              </Select>
            </FormControl>
          </Box>

          <Box sx={{ alignSelf: 'flex-start' }}>
            <IconButton
              onClick={handleRefresh}
              aria-label="Refresh dashboard"
              sx={{
                width: 38, height: 38, borderRadius: '10px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
                color: TOKENS.textMuted,
              }}
            >
              <RefreshRoundedIcon sx={{ fontSize: 18 }} />
            </IconButton>
          </Box>
        </Box>
      </Box>

      {loading ? (
        <SkeletonLoader variant="dashboard" />
      ) : (
        <>
          {/* Row 1: 3 KPI Cards */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', md: 'repeat(3, 1fr)' },
              gap: 2.25,
              mb: 2.5,
            }}
          >
            {/* Card 1: Reports */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '13.5px', fontWeight: 500, color: TOKENS.textMuted, mb: 1.25 }}>
                Reports
              </Typography>
              <Typography sx={{ fontSize: '34px', fontWeight: 800, lineHeight: 1.1, mb: 0.75 }}>
                {data.reports_total}
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 1.75 }}>
                vs {prevMonthName}: +{data.reports_delta} (+{data.reports_delta_pct}%) from{' '}
                {data.prev_reports_total}
              </Typography>

              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
                <Box sx={{ width: 112, height: 26, flexShrink: 0 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={data.weekly_sparkline}>
                      <Line
                        type="monotone"
                        dataKey="count"
                        stroke={TOKENS.primary}
                        strokeWidth={2}
                        dot={(props) => {
                          const { cx, cy, index } = props;
                          if (index === data.weekly_sparkline.length - 1) {
                            return (
                              <circle
                                key={`dot-${index}`}
                                cx={cx}
                                cy={cy}
                                r={3}
                                fill={TOKENS.primary}
                              />
                            );
                          }
                          return <g key={`dot-${index}`} />;
                        }}
                      />
                    </LineChart>
                  </ResponsiveContainer>
                </Box>
                <Typography sx={{ fontSize: '11.5px', color: TOKENS.textMuted, lineHeight: 1.35 }}>
                  per week, first and last weeks may be partial
                </Typography>
              </Box>
            </Box>

            {/* Card 2: Dangerous */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '13.5px', fontWeight: 500, color: TOKENS.textMuted, mb: 1.25 }}>
                Dangerous
              </Typography>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.1, mb: 0.75 }}>
                <Box
                  sx={{
                    width: 9,
                    height: 9,
                    borderRadius: '50%',
                    backgroundColor: TOKENS.verdict.DANGEROUS.color,
                    boxShadow: TOKENS.verdict.DANGEROUS.glow,
                  }}
                />
                <Typography sx={{ fontSize: '34px', fontWeight: 800, lineHeight: 1.1 }}>
                  {data.dangerous_total}
                </Typography>
              </Box>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 0.4 }}>
                {data.dangerous_pct_of_verdict}% of {data.outcomes_total_with_verdict} cases with a
                verdict
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                vs {prevMonthName}: +{data.dangerous_delta} (+{data.dangerous_delta_pct}%) from{' '}
                {data.prev_dangerous_total}
              </Typography>
            </Box>

            {/* Card 3: Reporters */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '13.5px', fontWeight: 500, color: TOKENS.textMuted, mb: 1.25 }}>
                Reporters
              </Typography>
              <Typography sx={{ fontSize: '34px', fontWeight: 800, lineHeight: 1.1, mb: 0.75 }}>
                {data.reporters_total}
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted }}>
                {data.new_accounts_month} accounts created in {data.month_label}
              </Typography>
            </Box>
          </Box>

          {/* Row 2: Outcomes & What was reported */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' },
              gap: 2.25,
            }}
          >
            {/* Outcomes Card */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.25 }}>
                Outcomes
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 2 }}>
                {data.outcomes_total_with_verdict} cases with a verdict
              </Typography>

              {/* Stacked Horizontal Bar */}
              <Box
                sx={{
                  display: 'flex',
                  height: 15,
                  borderRadius: '6px',
                  overflow: 'hidden',
                  gap: '2px',
                  mb: 2.5,
                }}
              >
                {outcomeRows.map((seg) => (
                  <Box
                    key={seg.label}
                    className={seg.hatched ? 'hatched-failure' : undefined}
                    sx={{
                      width: `${Math.max(seg.pct, 1)}%`,
                      backgroundColor: seg.hatched ? undefined : seg.color,
                      height: '100%',
                    }}
                  />
                ))}
              </Box>

              {/* Legend */}
              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25, mb: 2.75 }}>
                {outcomeRows.map((row) => (
                  <Box
                    key={row.label}
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: '1fr 48px 44px',
                      alignItems: 'center',
                      gap: 1,
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.2 }}>
                      <Box
                        className={row.hatched ? 'hatched-failure' : undefined}
                        sx={{
                          width: 10,
                          height: 10,
                          borderRadius: '3px',
                          backgroundColor: row.hatched ? undefined : row.color,
                          border: row.hatched ? `1px solid ${TOKENS.verdict.FAILURE.border}` : 'none',
                        }}
                      />
                      <Typography sx={{ fontSize: '13.5px', color: TOKENS.textPrimary }}>
                        {row.label}
                      </Typography>
                    </Box>
                    <Typography sx={{ fontSize: '13.5px', fontWeight: 700, textAlign: 'right' }}>
                      {row.count}
                    </Typography>
                    <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, textAlign: 'right' }}>
                      {row.pct}%
                    </Typography>
                  </Box>
                ))}
              </Box>

              <Typography sx={{ fontSize: '13px', fontWeight: 500, color: TOKENS.textPrimary }}>
                In progress: {data.in_progress}
              </Typography>
              <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                Reported in this period and still being analysed; not counted in the outcomes.
              </Typography>
            </Box>

            {/* What was reported Card */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.25 }}>
                What was reported
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 2.25 }}>
                Share of {data.reports_total} reports
              </Typography>

              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
                {reportedRows.map((row) => {
                  const pct = Math.min(100, (row.count / data.reports_total) * 100);
                  return (
                    <Box key={row.label}>
                      <Box
                        sx={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          mb: 0.75,
                        }}
                      >
                        <Typography sx={{ fontSize: '13.5px', color: TOKENS.textPrimary }}>
                          {row.label}
                        </Typography>
                        <Typography sx={{ fontSize: '13.5px', fontWeight: 700 }}>
                          {row.count}
                        </Typography>
                      </Box>
                      <Box
                        sx={{
                          height: 4,
                          borderRadius: '999px',
                          backgroundColor: TOKENS.track,
                          overflow: 'hidden',
                        }}
                      >
                        <Box
                          sx={{
                            height: '100%',
                            width: `${Math.max(pct, 1.5)}%`,
                            backgroundColor: TOKENS.primary,
                            borderRadius: '999px',
                          }}
                        />
                      </Box>
                    </Box>
                  );
                })}
              </Box>
            </Box>
          </Box>
        </>
      )}
    </Box>
  );
};
