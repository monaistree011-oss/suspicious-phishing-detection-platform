import React, { Component, useEffect, useMemo, useState } from 'react';
import { Link as RouterLink } from 'react-router-dom';
import {
  Alert,
  Box,
  Button,
  CircularProgress,
  Typography,
} from '@mui/material';
import BoltRoundedIcon from '@mui/icons-material/BoltRounded';
import DeleteOutlineRoundedIcon from '@mui/icons-material/DeleteOutlineRounded';
import ErrorOutlineRoundedIcon from '@mui/icons-material/ErrorOutlineRounded';
import MonitorHeartOutlinedIcon from '@mui/icons-material/MonitorHeartOutlined';
import PauseRoundedIcon from '@mui/icons-material/PauseRounded';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import RefreshRoundedIcon from '@mui/icons-material/RefreshRounded';
import SensorsRoundedIcon from '@mui/icons-material/SensorsRounded';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import WifiOffRoundedIcon from '@mui/icons-material/WifiOffRounded';
import WifiRoundedIcon from '@mui/icons-material/WifiRounded';
import { getStoredAuthToken } from '../api/client';
import { getRuntimeWsUrl, useWebSocket } from '../hooks/useWebSocket';
import { TOKENS } from '../theme';
import type { LiveEvent } from '../types';

type EventFilter = 'all' | 'alert' | 'blocked' | 'detection';
type EventCategory = 'alert' | 'blocked' | 'detection';

class MonitorErrorBoundary extends Component<
  { children: React.ReactNode },
  { hasError: boolean; message: string }
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, message: error?.message || 'Unexpected rendering error' };
  }

  render() {
    if (this.state.hasError) {
      return (
        <Alert severity="error" sx={{ mt: 2 }}>
          Real-Time Monitoring encountered an error: {this.state.message}
        </Alert>
      );
    }
    return this.props.children;
  }
}

function normalizeCategory(type: LiveEvent['type']): EventCategory {
  if (type === 'blocked') return 'blocked';
  if (type === 'threat_detected' || type === 'alert') return 'alert';
  return 'detection';
}

function formatEventLabel(type: LiveEvent['type']): string {
  switch (type) {
    case 'blocked':
      return 'Blocked';
    case 'threat_detected':
      return 'Threat Detected';
    case 'alert':
      return 'Security Alert';
    case 'url_analyzed':
      return 'URL Analyzed';
    case 'email_analyzed':
      return 'Email Analyzed';
    default:
      return 'Detection';
  }
}

function formatRelativeTime(ts: Date | string, nowMs: number): string {
  const date = ts instanceof Date ? ts : new Date(ts);
  const diffSec = Math.max(0, Math.round((nowMs - date.getTime()) / 1000));
  if (diffSec < 5) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  return `${Math.floor(diffSec / 3600)}h ago`;
}

function getCategoryPalette(category: EventCategory) {
  switch (category) {
    case 'blocked':
      return TOKENS.verdict.DANGEROUS;
    case 'alert':
      return TOKENS.verdict.SUSPICIOUS;
    default:
      return TOKENS.info;
  }
}

function getEventIcon(category: EventCategory) {
  switch (category) {
    case 'blocked':
      return <BoltRoundedIcon sx={{ fontSize: 18, color: TOKENS.verdict.DANGEROUS.color, flexShrink: 0 }} />;
    case 'alert':
      return <ErrorOutlineRoundedIcon sx={{ fontSize: 18, color: TOKENS.verdict.SUSPICIOUS.color, flexShrink: 0 }} />;
    default:
      return <VisibilityOutlinedIcon sx={{ fontSize: 18, color: TOKENS.info.color, flexShrink: 0 }} />;
  }
}

const MonitoringContent: React.FC = () => {
  const [paused, setPaused] = useState(false);
  const [filter, setFilter] = useState<EventFilter>('all');
  const [probing, setProbing] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());

  const {
    isConnected,
    connectionError,
    transport,
    events,
    connect,
    clearEvents,
    refreshHistory,
  } = useWebSocket({
    autoConnect: true,
    paused,
  });

  useEffect(() => {
    const timer = setInterval(() => {
      setNowMs(Date.now());
    }, 5000);
    return () => clearInterval(timer);
  }, []);

  const categorizedEvents = useMemo(
    () =>
      events.map((event) => ({
        ...event,
        category: normalizeCategory(event.type),
        label: formatEventLabel(event.type),
      })),
    [events]
  );

  const counts = useMemo(() => {
    let alert = 0;
    let blocked = 0;
    let detection = 0;
    for (const evt of categorizedEvents) {
      if (evt.category === 'alert') alert += 1;
      else if (evt.category === 'blocked') blocked += 1;
      else detection += 1;
    }
    return {
      all: categorizedEvents.length,
      alert,
      blocked,
      detection,
    };
  }, [categorizedEvents]);

  const filteredEvents = useMemo(() => {
    if (filter === 'all') return categorizedEvents;
    return categorizedEvents.filter((e) => e.category === filter);
  }, [categorizedEvents, filter]);

  const handleRunLiveProbe = async () => {
    if (probing) return;
    setProbing(true);
    try {
      const base = getRuntimeWsUrl().replace(/\/$/, '');
      const token = getStoredAuthToken();
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      if (token) headers.Authorization = `Bearer ${token}`;

      await fetch(`${base}/api/v1/monitoring/probe`, {
        method: 'POST',
        headers,
        credentials: 'include',
      });
      if (!isConnected) {
        await refreshHistory();
      }
    } catch (err) {
      console.error('Failed to trigger live monitoring probe:', err);
    } finally {
      setProbing(false);
    }
  };

  const statusTone = paused
    ? TOKENS.verdict.SUSPICIOUS
    : isConnected
      ? TOKENS.verdict.SAFE
      : TOKENS.verdict.DANGEROUS;

  return (
    <Box sx={{ display: 'grid', gap: 3 }}>
      {/* Header & Live Actions */}
      <Box
        sx={{
          display: 'flex',
          flexDirection: { xs: 'column', md: 'row' },
          alignItems: { xs: 'flex-start', md: 'center' },
          justifyContent: 'space-between',
          gap: 2,
        }}
      >
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
            <MonitorHeartOutlinedIcon sx={{ fontSize: 32, color: TOKENS.primary }} />
            <Typography variant="h4" sx={{ fontWeight: 700 }}>
              Real-Time Monitoring
            </Typography>
          </Box>
          <Typography variant="body2" color="text.secondary" sx={{ mt: 0.5 }}>
            Live WebSocket stream of multimodal scans, blocked threats, and IOC alerts
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
          <Button
            type="button"
            variant="outlined"
            size="small"
            startIcon={paused ? <PlayArrowRoundedIcon /> : <PauseRoundedIcon />}
            onClick={() => setPaused((p) => !p)}
          >
            {paused ? 'Resume' : 'Pause'}
          </Button>

          <Button
            type="button"
            variant="outlined"
            size="small"
            startIcon={
              <SensorsRoundedIcon
                sx={
                  probing
                    ? {
                        color: TOKENS.primary,
                        animation: 'pulseDot 1.1s ease-in-out infinite',
                      }
                    : undefined
                }
              />
            }
            onClick={handleRunLiveProbe}
            disabled={probing}
          >
            {probing ? 'Probing...' : 'Test Stream'}
          </Button>

          <Button
            type="button"
            variant="outlined"
            size="small"
            startIcon={<DeleteOutlineRoundedIcon />}
            onClick={clearEvents}
            disabled={events.length === 0}
          >
            Clear
          </Button>

          <Button
            component={RouterLink}
            to="/detection"
            variant="contained"
            size="small"
            startIcon={<ShieldOutlinedIcon />}
          >
            Run Detection
          </Button>
        </Box>
      </Box>

      {/* Stream Status Card */}
      <Box className="glass-card" sx={{ p: { xs: 2.25, sm: 3 } }}>
        <Box
          sx={{
            display: 'flex',
            flexWrap: 'wrap',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 2,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.75 }}>
            <Box
              sx={{
                width: 42,
                height: 42,
                borderRadius: '12px',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                backgroundColor: isConnected ? TOKENS.verdict.SAFE.bg : TOKENS.verdict.DANGEROUS.bg,
                border: `1px solid ${isConnected ? TOKENS.verdict.SAFE.border : TOKENS.verdict.DANGEROUS.border}`,
                color: isConnected ? TOKENS.verdict.SAFE.color : TOKENS.verdict.DANGEROUS.color,
                flexShrink: 0,
              }}
            >
              {isConnected ? <WifiRoundedIcon /> : <WifiOffRoundedIcon />}
            </Box>

            <Box>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
                <Typography variant="h6" sx={{ fontSize: { xs: '15.5px', sm: '17px' } }}>
                  Stream Status
                </Typography>

                <Box
                  component="span"
                  sx={{
                    display: 'inline-flex',
                    alignItems: 'center',
                    gap: 0.75,
                    px: 1.1,
                    py: 0.25,
                    borderRadius: '999px',
                    fontSize: '11px',
                    fontWeight: 700,
                    backgroundColor: statusTone.bg,
                    border: `1px solid ${statusTone.border}`,
                    color: statusTone.color,
                  }}
                >
                  <Box
                    component="span"
                    sx={{
                      width: 6,
                      height: 6,
                      borderRadius: '50%',
                      backgroundColor: statusTone.dot,
                      '@keyframes pulseDot': {
                        '0%, 100%': { opacity: 1 },
                        '50%': { opacity: 0.35 },
                      },
                      animation: !paused && isConnected ? 'pulseDot 1.6s ease-in-out infinite' : 'none',
                    }}
                  />
                  {paused ? 'Paused' : isConnected ? 'Live' : 'Disconnected'}
                </Box>

                {isConnected && transport && (
                  <Box
                    component="span"
                    className="font-mono"
                    sx={{
                      px: 0.9,
                      py: 0.2,
                      borderRadius: '6px',
                      fontSize: '10px',
                      fontWeight: 600,
                      textTransform: 'uppercase',
                      backgroundColor: TOKENS.cardSubtle,
                      border: `1px solid ${TOKENS.cardBorder}`,
                      color: TOKENS.textMuted,
                    }}
                  >
                    {transport}
                  </Box>
                )}
              </Box>

              <Typography variant="body2" color="text.secondary" sx={{ mt: 0.4 }}>
                {paused
                  ? 'Stream paused locally — incoming alerts are held until resumed'
                  : isConnected
                    ? 'Connected to real-time detection and IOC telemetry pipeline'
                    : connectionError || 'Connecting to monitoring stream...'}
              </Typography>
            </Box>
          </Box>

          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
            {!isConnected && (
              <Button
                type="button"
                variant="outlined"
                size="small"
                startIcon={<RefreshRoundedIcon />}
                onClick={() => {
                  connect();
                  void refreshHistory();
                }}
              >
                Reconnect
              </Button>
            )}
            <Box sx={{ textAlign: 'right' }}>
              <Typography variant="h5" sx={{ fontWeight: 700, lineHeight: 1.1 }}>
                {events.length}
              </Typography>
              <Typography variant="caption" color="text.secondary">
                events captured
              </Typography>
            </Box>
          </Box>
        </Box>

        {!isConnected && (
          <Alert severity="error" sx={{ mt: 2 }}>
            {connectionError
              ? `Monitoring stream reconnecting (${connectionError}).`
              : 'Establishing WebSocket connection to monitoring stream...'}
          </Alert>
        )}
      </Box>

      {/* Network Statistics */}
      <Box
        sx={{
          display: 'grid',
          gridTemplateColumns: { xs: '1fr', md: 'repeat(3, 1fr)' },
          gap: 2,
        }}
      >
        <Box className="glass-card" sx={{ p: 2.5 }}>
          <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 500, mb: 0.75 }}>
            Events Received
          </Typography>
          <Typography variant="h4" sx={{ fontWeight: 700 }}>
            {events.length}
          </Typography>
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.75 }}>
            Live session &amp; recent threats
          </Typography>
        </Box>

        <Box className="glass-card" sx={{ p: 2.5 }}>
          <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 500, mb: 0.75 }}>
            Connection Status
          </Typography>
          <Typography
            variant="h4"
            sx={{
              fontWeight: 700,
              color: isConnected ? TOKENS.verdict.SAFE.color : TOKENS.verdict.DANGEROUS.color,
            }}
          >
            {isConnected ? 'Connected' : 'Reconnecting'}
          </Typography>
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.75 }}>
            {isConnected ? `Transport: ${transport || 'websocket'}` : 'Auto-retry active'}
          </Typography>
        </Box>

        <Box className="glass-card" sx={{ p: 2.5 }}>
          <Typography variant="body2" color="text.secondary" sx={{ fontWeight: 500, mb: 0.75 }}>
            Threats Flagged
          </Typography>
          <Typography variant="h4" sx={{ fontWeight: 700 }}>
            {counts.alert + counts.blocked}
          </Typography>
          <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.75 }}>
            {counts.blocked} blocked · {counts.alert} alerts
          </Typography>
        </Box>
      </Box>

      {/* Events Log */}
      <Box className="glass-card" sx={{ p: { xs: 2.25, sm: 3 } }}>
        <Box
          sx={{
            display: 'flex',
            flexDirection: { xs: 'column', sm: 'row' },
            alignItems: { xs: 'flex-start', sm: 'center' },
            justifyContent: 'space-between',
            gap: 1.5,
            mb: 2,
          }}
        >
          <Typography variant="h6">Event Stream</Typography>

          <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
            {(
              [
                { id: 'all', label: 'All', count: counts.all },
                { id: 'alert', label: 'Alerts', count: counts.alert },
                { id: 'blocked', label: 'Blocked', count: counts.blocked },
                { id: 'detection', label: 'Detections', count: counts.detection },
              ] as const
            ).map((tab) => {
              const active = filter === tab.id;
              return (
                <Button
                  key={tab.id}
                  type="button"
                  size="small"
                  variant={active ? 'contained' : 'outlined'}
                  onClick={() => setFilter(tab.id)}
                  sx={{
                    minWidth: 'auto',
                    px: 1.4,
                    py: 0.45,
                    fontSize: '12px',
                    gap: 0.75,
                  }}
                >
                  <span>{tab.label}</span>
                  <Box
                    component="span"
                    sx={{
                      px: 0.65,
                      py: 0.1,
                      borderRadius: '5px',
                      fontSize: '10.5px',
                      fontWeight: 700,
                      backgroundColor: active ? 'rgba(0,0,0,0.20)' : TOKENS.cardSubtle,
                      color: active ? 'inherit' : TOKENS.textPrimary,
                    }}
                  >
                    {tab.count}
                  </Box>
                </Button>
              );
            })}
          </Box>
        </Box>

        {filteredEvents.length === 0 && !isConnected ? (
          <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', py: 6, gap: 1.5 }}>
            <CircularProgress size={28} />
            <Typography variant="body2" color="text.secondary">
              Connecting to event stream...
            </Typography>
          </Box>
        ) : filteredEvents.length === 0 ? (
          <Box sx={{ textAlign: 'center', py: 6 }}>
            <Typography variant="body2" color="text.secondary">
              {events.length === 0
                ? 'No events captured yet. Run a scan or click Test Stream to verify live telemetry.'
                : `No ${filter} events in the current stream.`}
            </Typography>
          </Box>
        ) : (
          <Box sx={{ display: 'grid', gap: 1.25, maxHeight: 560, overflowY: 'auto', pr: 0.5 }}>
            {filteredEvents.map((event) => {
              const tone = getCategoryPalette(event.category);
              const severity = event.data?.severity ? String(event.data.severity) : '';
              return (
                <Box
                  key={event.id}
                  sx={{
                    p: { xs: 1.75, sm: 2 },
                    borderRadius: '12px',
                    backgroundColor:
                      event.category === 'detection' ? TOKENS.cardSubtle : tone.bg,
                    border: `1px solid ${
                      event.category === 'detection' ? TOKENS.cardBorder : tone.border
                    }`,
                    transition: 'border-color 150ms ease, background-color 150ms ease',
                  }}
                >
                  <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 1.5 }}>
                    <Box sx={{ mt: '2px' }}>{getEventIcon(event.category)}</Box>

                    <Box sx={{ flex: 1, minWidth: 0 }}>
                      <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1 }}>
                        <Box
                          component="span"
                          sx={{
                            display: 'inline-flex',
                            alignItems: 'center',
                            px: 0.9,
                            py: 0.2,
                            borderRadius: '6px',
                            fontSize: '10px',
                            fontWeight: 700,
                            letterSpacing: '0.05em',
                            textTransform: 'uppercase',
                            backgroundColor: tone.bg,
                            border: `1px solid ${tone.border}`,
                            color: tone.color,
                          }}
                        >
                          {event.label}
                        </Box>
                        {severity && (
                          <Typography
                            variant="caption"
                            color="text.secondary"
                            sx={{ fontWeight: 600, textTransform: 'uppercase', fontSize: '11px' }}
                          >
                            {severity}
                          </Typography>
                        )}
                      </Box>

                      <Typography
                        variant="body2"
                        sx={{ mt: 0.9, color: TOKENS.textPrimary, wordBreak: 'break-word' }}
                      >
                        {event.message}
                      </Typography>
                    </Box>

                    <Typography
                      variant="caption"
                      color="text.secondary"
                      sx={{ whiteSpace: 'nowrap', ml: 1, flexShrink: 0 }}
                    >
                      {formatRelativeTime(event.timestamp, nowMs)}
                    </Typography>
                  </Box>
                </Box>
              );
            })}
          </Box>
        )}
      </Box>
    </Box>
  );
};

export const MonitoringPage: React.FC = () => (
  <MonitorErrorBoundary>
    <MonitoringContent />
  </MonitorErrorBoundary>
);
