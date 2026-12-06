import React, { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Box, Button, Typography } from '@mui/material';
import HistoryRoundedIcon from '@mui/icons-material/HistoryRounded';
import PieChartOutlineRoundedIcon from '@mui/icons-material/PieChartOutlineRounded';
import SendRoundedIcon from '@mui/icons-material/SendRounded';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { useAuth } from '../context/AuthContext';
import { TOKENS } from '../theme';
import { CaseIdChip } from '../components/CaseIdChip';
import { StatusPill } from '../components/StatusPill';
import { TypeChip } from '../components/TypeChip';
import { VerdictPill } from '../components/VerdictPill';
import { FlowBackground } from '../components/FlowBackground';
import { CaseDrawer } from '../components/CaseDrawer';
import { Submission } from '../types';

export const HomePage: React.FC = () => {
  const { user, config, submissions } = useAuth();
  const navigate = useNavigate();

  const [selectedCase, setSelectedCase] = useState<Submission | null>(null);

  const recentThree = useMemo(() => submissions.slice(0, 3), [submissions]);

  // Semantic dark palette for donut chart
  const donutData = [
    { name: 'Safe', value: 121, color: TOKENS.verdict.SAFE.color },
    { name: 'Inconclusive', value: 31, color: TOKENS.verdict.INCONCLUSIVE.color },
    { name: 'Suspicious', value: 52, color: TOKENS.verdict.SUSPICIOUS.color },
    { name: 'Dangerous', value: 37, color: TOKENS.verdict.DANGEROUS.color },
  ];

  const totalVerdicts = donutData.reduce((acc, d) => acc + d.value, 0);
  const firstName = user?.name?.split(' ')[0] || 'Monaistre';

  const formatThreeLineDate = (iso: string) => {
    const d = new Date(iso);
    const day = d.getDate();
    const month = d.toLocaleDateString('en-GB', { month: 'short' });
    const year = d.getFullYear();
    return { day, month, year };
  };

  const selectedIndex = selectedCase ? recentThree.findIndex((s) => s.id === selectedCase.id) : -1;

  return (
    <Box className="home-flow" sx={{ position: 'relative', isolation: 'isolate' }}>
      <FlowBackground />
      <Box sx={{ position: 'relative', zIndex: 1 }}>
      {/* Top Greeting Header */}
      <Box sx={{ mb: 3 }}>
        <Typography variant="h4" sx={{ mb: 0.5 }}>
          Welcome back,{' '}
          <Box component="span" className="hero-gradient-text">
            {firstName}
          </Box>
        </Typography>
        <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted }}>
          {config.org_name} Phishing &amp; Threat Analysis Overview
        </Typography>
      </Box>

      {/* Top Row: Statistics Donut Card + Submit Now CTA Card */}
      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: '1.15fr 1fr' },
          gap: 2.5,
          mb: 2.75,
        }}
      >
        {/* Statistics Donut Card */}
        <Box className="glass-card" sx={{ p: 2.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, mb: 2 }}>
            <Box
              sx={{
                width: 32,
                height: 32,
                borderRadius: '8px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: TOKENS.textPrimary,
              }}
            >
              <PieChartOutlineRoundedIcon sx={{ fontSize: 18 }} />
            </Box>
            <Box>
              <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>
                Verdict breakdown
              </Typography>
              <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
                {totalVerdicts} analyzed cases in current period
              </Typography>
            </Box>
          </Box>

          <Box sx={{ height: 155, position: 'relative', mb: 1.5 }}>
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={donutData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={70}
                  paddingAngle={2}
                  stroke="none"
                >
                  {donutData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  formatter={(value: number, name: string) => [`${value} cases`, name]}
                  contentStyle={{
                    borderRadius: 10,
                    fontSize: 12.5,
                    backgroundColor: 'var(--g-popover-bg)',
                    border: '1px solid var(--g-card-border)',
                    color: 'var(--g-text)',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <Box
              sx={{
                position: 'absolute',
                inset: 0,
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                pointerEvents: 'none',
              }}
            >
              <Typography sx={{ fontSize: '20px', fontWeight: 800, lineHeight: 1.1 }}>
                {totalVerdicts}
              </Typography>
              <Typography sx={{ fontSize: '11px', color: TOKENS.textMuted }}>Total</Typography>
            </Box>
          </Box>

          {/* Legend matching screenshot 12 */}
          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1 }}>
            {donutData.map((item) => (
              <Box
                key={item.name}
                sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}
              >
                <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.2 }}>
                  <Box
                    sx={{
                      width: 8,
                      height: 8,
                      borderRadius: '50%',
                      backgroundColor: item.color,
                    }}
                  />
                  <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted }}>
                    {item.name}
                  </Typography>
                </Box>
                <Typography sx={{ fontSize: '13.5px', fontWeight: 700, color: TOKENS.textPrimary }}>
                  {item.value}
                </Typography>
              </Box>
            ))}
          </Box>
        </Box>

        {/* Submit Now CTA Card */}
        <Box
          className="glass-card"
          sx={{
            p: 3,
            display: 'flex',
            flexDirection: 'column',
            justifyContent: 'space-between',
          }}
        >
          <Box>
            <Box
              sx={{
                width: 40,
                height: 40,
                borderRadius: '10px',
                backgroundColor: TOKENS.primarySoftBg,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: TOKENS.primary,
                mb: 2,
              }}
            >
              <SendRoundedIcon sx={{ fontSize: 20 }} />
            </Box>
            <Typography sx={{ fontSize: '18px', fontWeight: 700, mb: 0.75 }}>
              Spotted something suspicious?
            </Typography>
            <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, lineHeight: 1.55, mb: 2 }}>
              Submit an email (.eml / .msg), suspicious link, file attachment, or list of IOCs.
              Our automated analyzers correlate indicators and return a verdict in seconds.
            </Typography>
          </Box>

          <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', pt: 1 }}>
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
              Or forward to{' '}
              <Box component="span" sx={{ fontWeight: 600, color: TOKENS.primaryLink }}>
                {config.report_address}
              </Box>
            </Typography>
            <Button
              variant="contained"
              onClick={() => navigate('/submit')}
              sx={{ px: 2.5, py: 1, borderRadius: '999px', fontSize: '13.5px' }}
            >
              Submit now
            </Button>
          </Box>
        </Box>
      </Box>

      {/* Bottom Card: Recent Submissions */}
      <Box className="glass-card" sx={{ p: 2.75 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 1.5 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <Box
              sx={{
                width: 34,
                height: 34,
                borderRadius: '9px',
                border: `1px solid ${TOKENS.cardBorder}`,
                backgroundColor: TOKENS.cardSubtle,
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                color: TOKENS.textPrimary,
              }}
            >
              <HistoryRoundedIcon sx={{ fontSize: 19 }} />
            </Box>
            <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>Recent submissions</Typography>
          </Box>

          <Button
            variant="outlined"
            size="small"
            onClick={() => navigate('/submissions')}
            sx={{
              borderRadius: '999px',
              px: 2,
              py: 0.6,
              color: TOKENS.primaryLink,
              borderColor: TOKENS.primaryBorder,
              fontSize: '13px',
              fontWeight: 600,
            }}
          >
            See more
          </Button>
        </Box>

        <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 2 }}>
          Your last 3 items (most recent first)
        </Typography>

        <Box sx={{ overflowX: 'auto' }}>
          <Box sx={{ minWidth: 680 }}>
            {/* Table Header */}
            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: '110px 140px 1fr 78px 115px 140px',
                py: 1.25,
                px: 1,
                borderBottom: `1px solid ${TOKENS.divider}`,
                gap: 1.5,
              }}
            >
              {['ID', 'STATUS', 'ARTIFACT', 'DATE', 'TYPE', 'RESULT'].map((col) => (
                <Typography
                  key={col}
                  sx={{
                    fontSize: '11px',
                    fontWeight: 700,
                    letterSpacing: '0.05em',
                    color: TOKENS.textMuted,
                  }}
                >
                  {col}
                </Typography>
              ))}
            </Box>

            {/* Rows */}
            {recentThree.map((item) => {
              const d = formatThreeLineDate(item.date);
              return (
                <Box
                  key={item.id}
                  onClick={() => setSelectedCase(item)}
                  sx={{
                    display: 'grid',
                    gridTemplateColumns: '110px 140px 1fr 78px 115px 140px',
                    alignItems: 'center',
                    py: 1.75,
                    px: 1,
                    gap: 1.5,
                    borderBottom: `1px solid ${TOKENS.divider}`,
                    cursor: 'pointer',
                    '&:last-child': { borderBottom: 'none' },
                    '&:hover': { backgroundColor: TOKENS.rowHover },
                  }}
                >
                  <CaseIdChip id={item.id} variant="home" onOpen={() => setSelectedCase(item)} />
                  <Box>
                    <StatusPill status={item.status} variant="home" />
                  </Box>
                  <Typography
                    sx={{
                      fontSize: '13.5px',
                      color: TOKENS.textPrimary,
                      overflow: 'hidden',
                      textOverflow: 'ellipsis',
                      whiteSpace: 'nowrap',
                    }}
                  >
                    {item.artifact_display}
                  </Typography>
                  <Box sx={{ fontSize: '12.5px', color: TOKENS.textMuted, lineHeight: 1.3 }}>
                    <div>{d.day}</div>
                    <div>{d.month}</div>
                    <div>{d.year}</div>
                  </Box>
                  <Box>
                    <TypeChip label={item.type} />
                  </Box>
                  <Box>
                    <VerdictPill verdict={item.verdict} />
                  </Box>
                </Box>
              );
            })}
          </Box>
        </Box>
      </Box>

      <CaseDrawer
        open={Boolean(selectedCase)}
        submission={selectedCase}
        onClose={() => setSelectedCase(null)}
        hasPrev={selectedIndex > 0}
        hasNext={selectedIndex >= 0 && selectedIndex < recentThree.length - 1}
        onPrev={() => selectedIndex > 0 && setSelectedCase(recentThree[selectedIndex - 1])}
        onNext={() =>
          selectedIndex >= 0 &&
          selectedIndex < recentThree.length - 1 &&
          setSelectedCase(recentThree[selectedIndex + 1])
        }
        mode="user"
      />
      </Box>
    </Box>
  );
};
