import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Alert, Box, Button, Chip, MenuItem, TextField, Typography } from '@mui/material';
import { api } from '../api/client';
import { Submission } from '../types';

export const MonitoringPage: React.FC = () => {
  const [cases, setCases] = useState<Submission[]>([]);
  const [paused, setPaused] = useState(false);
  const [connected, setConnected] = useState(false);
  const [lastUpdate, setLastUpdate] = useState<Date | null>(null);
  const [filter, setFilter] = useState('ALL');
  const [hiddenIds, setHiddenIds] = useState<number[]>([]);
  const refresh = useCallback(async () => {
    try { const { data } = await api.get<Submission[]>('/investigation', { params: { limit: 200 } }); setCases(data); setConnected(true); setLastUpdate(new Date()); }
    catch { setConnected(false); }
  }, []);
  useEffect(() => { if (paused) return; void refresh(); const timer = setInterval(refresh, 10000); return () => clearInterval(timer); }, [paused, refresh]);
  const visible = useMemo(() => cases.filter(c => !hiddenIds.includes(c.id) && (filter === 'ALL' || c.verdict === filter)), [cases, filter, hiddenIds]);
  return <Box sx={{ display: 'grid', gap: 2.5 }}>
    <Box sx={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 2 }}><Box><Typography variant="h4">Real-Time Monitoring</Typography><Typography color="text.secondary">Monitor recent submission activity</Typography></Box><Box sx={{ display: 'flex', gap: 1 }}><Button variant="outlined" onClick={() => setPaused(!paused)}>{paused ? 'Resume' : 'Pause'}</Button><Button variant="outlined" onClick={refresh}>Reconnect / Refresh</Button><Button variant="outlined" onClick={() => setHiddenIds(cases.map(c => c.id))}>Clear view</Button></Box></Box>
    <Alert severity={connected ? 'success' : 'warning'}>{paused ? 'Paused' : connected ? 'Connected: checking for new cases every 10 seconds.' : 'Disconnected: unable to load case activity.'} {lastUpdate && `Last updated ${lastUpdate.toLocaleTimeString()}.`}</Alert>
    <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>{[['Connection Status', paused ? 'Paused' : connected ? 'Connected' : 'Disconnected'], ['Cases loaded', String(cases.length)], ['Suspicious / dangerous', String(cases.filter(c => ['SUSPICIOUS', 'DANGEROUS'].includes(c.verdict)).length)]].map(([label,value]) => <Box key={label} className="glass-card" sx={{ p: 2.5, flex: 1, minWidth: 180 }}><Typography color="text.secondary">{label}</Typography><Typography variant="h5">{value}</Typography></Box>)}</Box>
    <Box className="glass-card" sx={{ p: 2.5 }}><Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 2, mb: 2 }}><Typography variant="h6">Event Stream</Typography><TextField select size="small" label="Verdict" value={filter} onChange={e => setFilter(e.target.value)}>{['ALL', 'SAFE', 'INCONCLUSIVE', 'SUSPICIOUS', 'DANGEROUS', 'FAILURE'].map(v => <MenuItem key={v} value={v}>{v}</MenuItem>)}</TextField></Box>
      {visible.map(c => <Box key={c.id} sx={{ display: 'flex', justifyContent: 'space-between', gap: 2, borderBottom: '1px solid var(--g-divider)', py: 1.5, flexWrap: 'wrap' }}><Box><Typography>#{c.id} · {c.artifact_display}</Typography><Typography variant="caption" color="text.secondary">{new Date(c.date).toLocaleString()} · {c.type} · {c.status}</Typography></Box><Chip label={c.verdict} size="small" /></Box>)}
      {!visible.length && <Typography color="text.secondary">No activity matches this view.</Typography>}
      <Typography variant="caption" color="text.secondary">Polling recent stored cases; this is not a WebSocket or a network traffic monitor. Clear view only hides current entries locally.</Typography>
    </Box>
  </Box>;
};
