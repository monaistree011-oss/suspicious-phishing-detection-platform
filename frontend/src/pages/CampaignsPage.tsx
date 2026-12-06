import React, { useEffect, useMemo, useState } from 'react';
import {
  Box,
  Button,
  FormControl,
  IconButton,
  InputLabel,
  MenuItem,
  Select,
  Typography,
} from '@mui/material';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { MOCK_CAMPAIGNS } from '../data/mockData';
import { apiGetCampaigns } from '../api/client';
import { CampaignsData, MessageClassification } from '../types';
import { TOKENS } from '../theme';
import { SkeletonLoader } from '../components/SkeletonLoader';

const CLASS_STYLE: Record<
  MessageClassification,
  { color: string; bg: string; border: string; text: string }
> = {
  Safe: {
    color: TOKENS.verdict.SAFE.color,
    bg: TOKENS.verdict.SAFE.bg,
    border: TOKENS.verdict.SAFE.border,
    text: TOKENS.verdict.SAFE.color,
  },
  Unwanted: {
    color: TOKENS.verdict.INCONCLUSIVE.color,
    bg: TOKENS.verdict.INCONCLUSIVE.bg,
    border: TOKENS.verdict.INCONCLUSIVE.border,
    text: TOKENS.verdict.INCONCLUSIVE.color,
  },
  Suspicious: {
    color: TOKENS.verdict.SUSPICIOUS.color,
    bg: TOKENS.verdict.SUSPICIOUS.bg,
    border: TOKENS.verdict.SUSPICIOUS.border,
    text: TOKENS.verdict.SUSPICIOUS.color,
  },
  Dangerous: {
    color: TOKENS.verdict.DANGEROUS.color,
    bg: TOKENS.verdict.DANGEROUS.bg,
    border: TOKENS.verdict.DANGEROUS.border,
    text: TOKENS.verdict.DANGEROUS.color,
  },
};

export const CampaignsPage: React.FC = () => {
  const [period, setPeriod] = useState(15);
  const [loading, setLoading] = useState(false);
  const [apiData, setApiData] = useState<CampaignsData | null>(null);
  const [embeddingTableMode, setEmbeddingTableMode] = useState(false);
  const [dailyTableMode, setDailyTableMode] = useState(false);
  const [visibleClasses, setVisibleClasses] = useState<Record<MessageClassification, boolean>>({
    Safe: true,
    Unwanted: true,
    Suspicious: true,
    Dangerous: true,
  });

  const loadCampaigns = async () => {
    setLoading(true);
    try {
      const res = await apiGetCampaigns(period);
      if (res.total_messages > 0) {
        setApiData(res);
      }
    } catch {
      setApiData(null);
    } finally {
      setTimeout(() => setLoading(false), 260);
    }
  };

  useEffect(() => {
    loadCampaigns();
  }, [period]);

  const data = apiData ?? MOCK_CAMPAIGNS;

  const pointsByClass = useMemo(() => {
    const groups: Record<MessageClassification, typeof data.embedding_points> = {
      Safe: [],
      Unwanted: [],
      Suspicious: [],
      Dangerous: [],
    };
    for (const p of data.embedding_points) {
      groups[p.classification].push(p);
    }
    return groups;
  }, [data.embedding_points]);

  const handleRefresh = () => {
    loadCampaigns();
  };

  const toggleClass = (cls: MessageClassification) => {
    setVisibleClasses((prev) => ({ ...prev, [cls]: !prev[cls] }));
  };

  const mixRows: { label: MessageClassification; count: number; pct: number }[] = [
    { label: 'Safe', ...data.classification_mix.Safe },
    { label: 'Unwanted', ...data.classification_mix.Unwanted },
    { label: 'Suspicious', ...data.classification_mix.Suspicious },
    { label: 'Dangerous', ...data.classification_mix.Dangerous },
  ];

  return (
    <Box>
      {/* Sticky Blurred Header */}
      <Box
        className="glass-sticky-header"
        sx={{
          position: 'sticky',
          top: 0,
          zIndex: 20,
          mx: -2,
          px: 2,
          pt: 1,
          pb: 2,
          mb: 2.5,
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 2,
          borderRadius: '12px',
        }}
      >
        <Box>
          <Typography variant="h4" sx={{ mb: 0.35 }}>
            Campaigns
          </Typography>
          <Typography sx={{ fontSize: '13.5px', fontWeight: 500, color: TOKENS.textPrimary }}>
            Organisation-wide, from the message store.
          </Typography>
          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
            Campaign = messages sharing the same source references (inferred).
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
          <FormControl size="small" sx={{ minWidth: 160 }}>
            <InputLabel>Period</InputLabel>
            <Select
              label="Period"
              value={period}
              onChange={(e) => setPeriod(Number(e.target.value))}
            >
              <MenuItem value={7}>Last 7 days</MenuItem>
              <MenuItem value={15}>Last 15 days</MenuItem>
              <MenuItem value={30}>Last 30 days</MenuItem>
            </Select>
          </FormControl>

          <IconButton
            onClick={handleRefresh}
            aria-label="Refresh campaigns"
            sx={{
              width: 40,
              height: 40,
              borderRadius: '10px',
              border: `1px solid ${TOKENS.cardBorder}`,
              backgroundColor: TOKENS.cardSubtle,
              color: TOKENS.textMuted,
            }}
          >
            <RefreshRoundedIcon sx={{ fontSize: 18 }} />
          </IconButton>
        </Box>
      </Box>

      {loading ? (
        <SkeletonLoader variant="dashboard" />
      ) : (
        <>
          {/* Top KPI Row */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', md: '1fr 1.35fr 1fr' },
              gap: 2.25,
              mb: 2.5,
            }}
          >
            <Box className="glass-card" sx={{ p: 2.5 }}>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 0.75 }}>
                Messages in period
              </Typography>
              <Typography sx={{ fontSize: '28px', fontWeight: 800, mb: 0.4 }}>
                {data.total_messages}
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                Across {data.campaign_windows.length} active campaigns
              </Typography>
            </Box>

            <Box className="glass-card" sx={{ p: 2.5 }}>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 0.75 }}>
                Largest campaign
              </Typography>
              <Typography sx={{ fontSize: '17px', fontWeight: 700, mb: 0.5 }}>
                {data.largest_campaign.name}
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                {data.largest_campaign.count} messages sharing source references
              </Typography>
            </Box>

            <Box className="glass-card" sx={{ p: 2.5 }}>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 0.75 }}>
                Peak day
              </Typography>
              <Typography sx={{ fontSize: '17px', fontWeight: 700, mb: 0.5 }}>
                {data.peak_day.count} messages on {data.peak_day.date_label}
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                Coordinated payroll credential surge
              </Typography>
            </Box>
          </Box>

          {/* Row 2: Embedding Map + Messages to review */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', lg: '1.8fr 1fr' },
              gap: 2.25,
              mb: 2.5,
              alignItems: 'stretch',
            }}
          >
            {/* Embedding Map Card */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.3 }}>
                Embedding map
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 1.5 }}>
                Components explain {data.variance_explained_pct}% of the variance. The map shows the
                first two.
              </Typography>

              <Box sx={{ display: 'flex', justifyContent: 'flex-end', mb: 1.25 }}>
                <Button
                  variant="text"
                  size="small"
                  onClick={() => setEmbeddingTableMode((v) => !v)}
                  sx={{ p: 0, fontSize: '12.5px', fontWeight: 600, color: TOKENS.primaryLink }}
                >
                  {embeddingTableMode ? 'View as chart' : 'View as table'}
                </Button>
              </Box>

              {/* Cluster filter chips */}
              <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1, mb: 2 }}>
                {(['Safe', 'Unwanted', 'Suspicious', 'Dangerous'] as MessageClassification[]).map(
                  (cls) => {
                    const st = CLASS_STYLE[cls];
                    const active = visibleClasses[cls];
                    return (
                      <Box
                        key={cls}
                        onClick={() => toggleClass(cls)}
                        role="button"
                        tabIndex={0}
                        onKeyDown={(e) => e.key === 'Enter' && toggleClass(cls)}
                        sx={{
                          display: 'inline-flex',
                          alignItems: 'center',
                          gap: 0.75,
                          px: 1.35,
                          py: 0.45,
                          borderRadius: '999px',
                          cursor: 'pointer',
                          backgroundColor: active ? st.bg : TOKENS.cardSubtle,
                          border: `1px solid ${active ? st.border : TOKENS.cardBorder}`,
                          opacity: active ? 1 : 0.55,
                          userSelect: 'none',
                        }}
                      >
                        <Box
                          sx={{
                            width: 7,
                            height: 7,
                            borderRadius: '50%',
                            backgroundColor: st.color,
                          }}
                        />
                        <Typography sx={{ fontSize: '12px', fontWeight: 600, color: st.text }}>
                          {cls} {data.cluster_counts[cls]}
                        </Typography>
                      </Box>
                    );
                  }
                )}
              </Box>

              {embeddingTableMode ? (
                <Box sx={{ maxHeight: 280, overflowY: 'auto', border: `1px solid ${TOKENS.cardBorder}`, borderRadius: '10px' }}>
                  <Box
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: '95px 1.2fr 1fr 80px',
                      px: 1.5,
                      py: 1,
                      bgcolor: TOKENS.cardSubtle,
                      borderBottom: `1px solid ${TOKENS.divider}`,
                      fontSize: '11px',
                      fontWeight: 700,
                      color: TOKENS.textMuted,
                    }}
                  >
                    <span>CLASS</span>
                    <span>SUBJECT</span>
                    <span>SENDER</span>
                    <span>PC1 / PC2</span>
                  </Box>
                  {data.embedding_points
                    .filter((p) => visibleClasses[p.classification])
                    .slice(0, 25)
                    .map((p) => (
                      <Box
                        key={p.id}
                        sx={{
                          display: 'grid',
                          gridTemplateColumns: '95px 1.2fr 1fr 80px',
                          px: 1.5,
                          py: 0.9,
                          borderBottom: `1px solid ${TOKENS.divider}`,
                          fontSize: '12.5px',
                          alignItems: 'center',
                        }}
                      >
                        <Typography sx={{ fontSize: '12px', fontWeight: 600, color: CLASS_STYLE[p.classification].text }}>
                          {p.classification}
                        </Typography>
                        <Typography sx={{ fontSize: '12.5px', pr: 1 }} noWrap>
                          {p.subject}
                        </Typography>
                        <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, pr: 1 }} noWrap>
                          {p.sender}
                        </Typography>
                        <Typography className="font-mono" sx={{ fontSize: '11.5px', color: TOKENS.textMuted }}>
                          {p.x}, {p.y}
                        </Typography>
                      </Box>
                    ))}
                </Box>
              ) : (
                <Box sx={{ height: 285, width: '100%' }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <ScatterChart margin={{ top: 10, right: 16, bottom: 8, left: -12 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke={TOKENS.chart.grid} />
                      <XAxis
                        type="number"
                        dataKey="x"
                        domain={[-3.4, 3.0]}
                        ticks={[-3.4, -1.8, -0.2, 1.4, 3.0]}
                        tick={{ fontSize: 11.5, fill: TOKENS.chart.axis }}
                        stroke={TOKENS.chart.grid}
                      />
                      <YAxis
                        type="number"
                        dataKey="y"
                        domain={[-2.1, 1.7]}
                        ticks={[-2.1, -1.1, -0.2, 0.8, 1.7]}
                        tick={{ fontSize: 11.5, fill: TOKENS.chart.axis }}
                        stroke={TOKENS.chart.grid}
                      />
                      <Tooltip
                        cursor={{ strokeDasharray: '3 3', stroke: TOKENS.chart.axis }}
                        content={({ active, payload }) => {
                          if (!active || !payload?.length) return null;
                          const pt = payload[0].payload;
                          return (
                            <Box
                              sx={{
                                bgcolor: TOKENS.popoverBg,
                                border: `1px solid ${TOKENS.cardBorder}`,
                                borderRadius: '10px',
                                p: 1.25,
                                boxShadow: TOKENS.cardShadow,
                              }}
                            >
                              <Typography sx={{ fontSize: '12px', fontWeight: 700, color: CLASS_STYLE[pt.classification as MessageClassification].text }}>
                                {pt.classification}
                              </Typography>
                              <Typography sx={{ fontSize: '12px', fontWeight: 600 }}>{pt.subject}</Typography>
                              <Typography sx={{ fontSize: '11px', color: TOKENS.textMuted }}>{pt.sender}</Typography>
                            </Box>
                          );
                        }}
                      />
                      {(['Safe', 'Unwanted', 'Suspicious', 'Dangerous'] as MessageClassification[]).map(
                        (cls) =>
                          visibleClasses[cls] && (
                            <Scatter
                              key={cls}
                              name={cls}
                              data={pointsByClass[cls]}
                              fill={CLASS_STYLE[cls].color}
                            />
                          )
                      )}
                    </ScatterChart>
                  </ResponsiveContainer>
                </Box>
              )}
            </Box>

            {/* Messages to review Card */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.75 }}>
                Messages to review
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, lineHeight: 1.5, mb: 2.5 }}>
                Closeness in the embedding space is a hint, not proof of a campaign.
              </Typography>

              <Box sx={{ mb: 2.5 }}>
                <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 0.4 }}>
                  Near known bad
                </Typography>
                <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, lineHeight: 1.45, mb: 1 }}>
                  Not dangerous, but at least 60% of their 5 nearest messages are.
                </Typography>
                {data.near_known_bad.length === 0 ? (
                  <Typography sx={{ fontSize: '12.5px', color: 'rgba(255,255,255,0.55)' }}>
                    Nothing to review in this sample.
                  </Typography>
                ) : (
                  data.near_known_bad.map((m) => (
                    <Typography key={m.id} sx={{ fontSize: '12.5px', py: 0.25 }}>
                      • {m.subject}
                    </Typography>
                  ))
                )}
              </Box>

              <Box>
                <Typography sx={{ fontSize: '13.5px', fontWeight: 700, mb: 0.4 }}>
                  Novel
                </Typography>
                <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, lineHeight: 1.45, mb: 1 }}>
                  Sent in the last 7 days, with a nearest neighbour farther away than for 95% of the
                  sample.
                </Typography>
                {data.novel_messages.length === 0 ? (
                  <Typography sx={{ fontSize: '12.5px', color: 'rgba(255,255,255,0.55)' }}>
                    Nothing to review in this sample.
                  </Typography>
                ) : (
                  data.novel_messages.map((m) => (
                    <Typography key={m.id} sx={{ fontSize: '12.5px', py: 0.25 }}>
                      • {m.subject}
                    </Typography>
                  ))
                )}
              </Box>
            </Box>
          </Box>

          {/* Row 3: Messages per day + Classification mix */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', lg: '1.8fr 1fr' },
              gap: 2.25,
              alignItems: 'start',
            }}
          >
            {/* Messages per day + Campaign windows */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 1.5 }}>
                Messages per day
              </Typography>

              <Box
                sx={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  mb: 1.5,
                }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                    <Box sx={{ width: 9, height: 9, borderRadius: '2px', bgcolor: TOKENS.verdict.INCONCLUSIVE.color }} />
                    <Typography sx={{ fontSize: '12.5px', color: TOKENS.textPrimary }}>Other</Typography>
                  </Box>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                    <Box sx={{ width: 9, height: 9, borderRadius: '2px', bgcolor: TOKENS.verdict.DANGEROUS.color }} />
                    <Typography sx={{ fontSize: '12.5px', color: TOKENS.textPrimary }}>Dangerous</Typography>
                  </Box>
                </Box>

                <Button
                  variant="text"
                  size="small"
                  onClick={() => setDailyTableMode((v) => !v)}
                  sx={{ p: 0, fontSize: '12.5px', fontWeight: 600, color: TOKENS.primaryLink }}
                >
                  {dailyTableMode ? 'View as chart' : 'View as table'}
                </Button>
              </Box>

              {dailyTableMode ? (
                <Box sx={{ maxHeight: 220, overflowY: 'auto', border: `1px solid ${TOKENS.cardBorder}`, borderRadius: '10px', mb: 2.5 }}>
                  <Box
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: '1fr 1fr 1fr',
                      px: 2,
                      py: 1,
                      bgcolor: TOKENS.cardSubtle,
                      borderBottom: `1px solid ${TOKENS.divider}`,
                      fontSize: '11px',
                      fontWeight: 700,
                      color: TOKENS.textMuted,
                    }}
                  >
                    <span>DATE</span>
                    <span>OTHER</span>
                    <span>DANGEROUS</span>
                  </Box>
                  {data.messages_per_day.map((row) => (
                    <Box
                      key={row.date_label}
                      sx={{
                        display: 'grid',
                        gridTemplateColumns: '1fr 1fr 1fr',
                        px: 2,
                        py: 0.85,
                        borderBottom: `1px solid ${TOKENS.divider}`,
                        fontSize: '12.5px',
                      }}
                    >
                      <span>{row.date_label}</span>
                      <span>{row.other}</span>
                      <span style={{ color: 'var(--g-dangerous)', fontWeight: 600 }}>{row.dangerous}</span>
                    </Box>
                  ))}
                </Box>
              ) : (
                <Box sx={{ height: 225, width: '100%', mb: 2.5 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={data.messages_per_day} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
                      <CartesianGrid stroke={TOKENS.chart.grid} vertical={false} />
                      <XAxis
                        dataKey="date_label"
                        interval={1}
                        tick={{ fontSize: 11.5, fill: TOKENS.chart.axis }}
                        stroke={TOKENS.chart.grid}
                      />
                      <YAxis
                        domain={[0, 16]}
                        ticks={[0, 4, 8, 12, 16]}
                        tick={{ fontSize: 11.5, fill: TOKENS.chart.axis }}
                        stroke={TOKENS.chart.grid}
                      />
                      <Tooltip
                        contentStyle={{
                          borderRadius: 10,
                          fontSize: 12.5,
                          backgroundColor: 'var(--g-popover-bg)',
                          border: '1px solid var(--g-card-border)',
                          color: 'var(--g-text)',
                        }}
                      />
                      <Area
                        type="linear"
                        dataKey="other"
                        stackId="1"
                        stroke={TOKENS.verdict.INCONCLUSIVE.color}
                        fill={TOKENS.verdict.INCONCLUSIVE.bg}
                        strokeWidth={1.5}
                        name="Other"
                      />
                      <Area
                        type="linear"
                        dataKey="dangerous"
                        stackId="1"
                        stroke={TOKENS.verdict.DANGEROUS.color}
                        fill={TOKENS.verdict.DANGEROUS.bg}
                        strokeWidth={1.5}
                        name="Dangerous"
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                </Box>
              )}

              {/* Campaign windows */}
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 1.5 }}>
                Campaign windows: first to last day seen for {data.campaign_windows.length} campaigns.
              </Typography>

              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.4 }}>
                {data.campaign_windows.map((cw) => {
                  const leftPct = (cw.start_offset_days / 15) * 100;
                  const widthPct = Math.max(8, (cw.duration_days / 15) * 100);
                  return (
                    <Box
                      key={cw.name}
                      sx={{
                        display: 'grid',
                        gridTemplateColumns: { xs: '1fr', sm: '295px 1fr' },
                        alignItems: 'center',
                        gap: 1.5,
                      }}
                    >
                      <Typography sx={{ fontSize: '12.5px', color: TOKENS.textPrimary }}>
                        {cw.name} · {cw.start_label} to {cw.end_label}
                      </Typography>
                      <Box sx={{ position: 'relative', height: 6, backgroundColor: TOKENS.track, borderRadius: 999 }}>
                        <Box
                          sx={{
                            position: 'absolute',
                            left: `${leftPct}%`,
                            width: `${Math.min(100 - leftPct, widthPct)}%`,
                            height: '100%',
                            backgroundColor: TOKENS.primary,
                            borderRadius: 999,
                          }}
                        />
                      </Box>
                    </Box>
                  );
                })}
              </Box>
            </Box>

            {/* Classification mix Card */}
            <Box className="glass-card" sx={{ p: 2.75 }}>
              <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.35 }}>
                Classification mix
              </Typography>
              <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 2 }}>
                Messages in this period, by classification
              </Typography>

              <Box
                sx={{
                  display: 'flex',
                  height: 14,
                  borderRadius: '6px',
                  overflow: 'hidden',
                  gap: '2px',
                  mb: 2.5,
                }}
              >
                {mixRows.map((seg) => (
                  <Box
                    key={seg.label}
                    sx={{
                      width: `${seg.pct}%`,
                      backgroundColor: CLASS_STYLE[seg.label].color,
                      height: '100%',
                    }}
                  />
                ))}
              </Box>

              <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.4 }}>
                {mixRows.map((row) => (
                  <Box
                    key={row.label}
                    sx={{
                      display: 'grid',
                      gridTemplateColumns: '1fr 44px 44px',
                      alignItems: 'center',
                      gap: 1,
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.2 }}>
                      <Box
                        sx={{
                          width: 10,
                          height: 10,
                          borderRadius: '3px',
                          backgroundColor: CLASS_STYLE[row.label].color,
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
            </Box>
          </Box>
        </>
      )}
    </Box>
  );
};
