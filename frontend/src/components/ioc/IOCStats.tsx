import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  LinearProgress,
  Typography,
} from '@mui/material';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import TrendingUpRoundedIcon from '@mui/icons-material/TrendingUpRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import { getIOCStats, type IOCStats as IOCStatsType } from '../../api/ioc';
import { TOKENS } from '../../theme';

const SEVERITY_COLORS: Record<string, string> = {
  critical: TOKENS.verdict.DANGEROUS.color,
  high: TOKENS.verdict.SUSPICIOUS.color,
  medium: TOKENS.verdict.INCONCLUSIVE.color,
  low: TOKENS.verdict.SAFE.color,
};

export const IOCStats: React.FC = () => {
  const [stats, setStats] = useState<IOCStatsType | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const fetchStats = useCallback(async () => {
    try {
      setLoading(true);
      setError(null);
      const data = await getIOCStats();
      setStats(data);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Unable to load IOC statistics';
      setError(msg);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchStats();
  }, [fetchStats]);

  if (loading) {
    return (
      <Box
        className="glass-card"
        sx={{ p: 4, display: 'flex', alignItems: 'center', justifyContent: 'center' }}
      >
        <CircularProgress size={26} />
      </Box>
    );
  }

  if (error) {
    return (
      <Alert
        severity="error"
        action={
          <Button
            size="small"
            variant="outlined"
            startIcon={<RefreshRoundedIcon sx={{ fontSize: 16 }} />}
            onClick={() => void fetchStats()}
          >
            Retry
          </Button>
        }
      >
        {error}
      </Alert>
    );
  }

  if (!stats) return null;

  const totalBySeverity = Object.values(stats.bySeverity || {}).reduce((a, b) => a + b, 0);
  const totalByType = Object.values(stats.byType || {}).reduce((a, b) => a + b, 0);

  return (
    <Box
      sx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: 'repeat(3, 1fr)' },
        gap: 2,
      }}
    >
      <Box className="glass-card" sx={{ p: 2.5 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.5 }}>
          <StorageOutlinedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />
          <Typography variant="h6">Total IOCs</Typography>
        </Box>
        <Typography
          sx={{
            fontSize: '2rem',
            fontWeight: 700,
            lineHeight: 1.15,
            color: TOKENS.textPrimary,
          }}
        >
          {stats.total.toLocaleString()}
        </Typography>
        <Typography variant="body2" sx={{ color: TOKENS.textMuted, mt: 1 }}>
          Tracked indicators in threat database
        </Typography>
      </Box>

      <Box className="glass-card" sx={{ p: 2.5 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.5 }}>
          <WarningAmberRoundedIcon sx={{ fontSize: 20, color: TOKENS.verdict.DANGEROUS.color }} />
          <Typography variant="h6">By Severity</Typography>
        </Box>
        <Box sx={{ display: 'grid', gap: 1.25 }}>
          {Object.entries(stats.bySeverity || {}).map(([severity, count]) => {
            const pct = totalBySeverity > 0 ? (count / totalBySeverity) * 100 : 0;
            const barColor = SEVERITY_COLORS[severity] || TOKENS.primary;
            return (
              <Box key={severity}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.4 }}>
                  <Typography
                    variant="body2"
                    sx={{ textTransform: 'capitalize', color: TOKENS.textPrimary }}
                  >
                    {severity}
                  </Typography>
                  <Typography variant="body2" sx={{ fontWeight: 600, color: TOKENS.textPrimary }}>
                    {count}
                  </Typography>
                </Box>
                <LinearProgress
                  variant="determinate"
                  value={pct}
                  sx={{
                    height: 6,
                    borderRadius: 3,
                    '& .MuiLinearProgress-bar': {
                      backgroundColor: barColor,
                      borderRadius: 3,
                    },
                  }}
                />
              </Box>
            );
          })}
        </Box>
      </Box>

      <Box className="glass-card" sx={{ p: 2.5 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.5 }}>
          <TrendingUpRoundedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />
          <Typography variant="h6">By Type</Typography>
        </Box>
        <Box sx={{ display: 'grid', gap: 1.25 }}>
          {Object.entries(stats.byType || {})
            .sort(([, a], [, b]) => b - a)
            .slice(0, 5)
            .map(([type, count]) => {
              const pct = totalByType > 0 ? (count / totalByType) * 100 : 0;
              return (
                <Box key={type}>
                  <Box sx={{ display: 'flex', justifyContent: 'space-between', mb: 0.4 }}>
                    <Typography
                      variant="body2"
                      sx={{ textTransform: 'capitalize', color: TOKENS.textPrimary }}
                    >
                      {type.replace('_', ' ')}
                    </Typography>
                    <Typography variant="body2" sx={{ fontWeight: 600, color: TOKENS.textPrimary }}>
                      {count}
                    </Typography>
                  </Box>
                  <LinearProgress
                    variant="determinate"
                    value={pct}
                    sx={{
                      height: 6,
                      borderRadius: 3,
                      '& .MuiLinearProgress-bar': {
                        backgroundColor: TOKENS.primary,
                        borderRadius: 3,
                      },
                    }}
                  />
                </Box>
              );
            })}
        </Box>
      </Box>
    </Box>
  );
};
