import React, { useEffect, useMemo, useState } from 'react';
import { Alert, Box, Button, LinearProgress, MenuItem, TextField, Typography } from '@mui/material';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { useNavigate } from 'react-router-dom';
import { api } from '../api/client';
import { Submission } from '../types';

export const SecurityDashboardPage: React.FC = () => {
  const [cases, setCases] = useState<Submission[]>([]);
  const [error, setError] = useState('');
  const [days, setDays] = useState(30);
  const navigate = useNavigate();
  const load = async () => {
    try { const { data } = await api.get<Submission[]>('/investigation', { params: { limit: 1000 } }); setCases(data); setError(''); }
    catch { setError('Could not load case data. Check your connection or sign in again.'); }
  };
  useEffect(() => { void load(); }, []);
  const recent = useMemo(() => cases.filter(c => Date.now() - new Date(c.date).getTime() <= days * 86400000), [cases, days]);
  const timeline = useMemo(() => Array.from({ length: Math.min(days, 30) }, (_, index) => {
    const date = new Date(); date.setHours(0, 0, 0, 0); date.setDate(date.getDate() - Math.min(days, 30) + index + 1);
    const key = date.toLocaleDateString('en-CA');
    const items = recent.filter(c => new Date(c.date).toLocaleDateString('en-CA') === key);
    return { date: date.toLocaleDateString('en-GB', { day: 'numeric', month: 'short' }), dangerous: items.filter(c => c.verdict === 'DANGEROUS').length, suspicious: items.filter(c => c.verdict === 'SUSPICIOUS').length };
  }), [recent, days]);
  const distribution = ['MAIL', 'URL', 'FILE', 'IP', 'HASH', 'IOC'].map(type => ({ type, count: recent.filter(c => c.type === type).length }));
  const metric = (title: string, value: number) => <Box className="glass-card" sx={{ p: 2.5, flex: 1, minWidth: 155 }}><Typography color="text.secondary">{title}</Typography><Typography variant="h4">{value}</Typography></Box>;
  return <Box sx={{ display: 'grid', gap: 2.5 }}>
    <Box sx={{ display: 'flex', justifyContent: 'space-between', flexWrap: 'wrap', gap: 2 }}><Box><Typography variant="h4">Security Dashboard</Typography><Typography color="text.secondary">Case activity and detection outcomes</Typography></Box><Box sx={{ display: 'flex', gap: 1 }}><TextField select size="small" label="Period" value={days} onChange={e => setDays(Number(e.target.value))}>{[7, 30, 90].map(n => <MenuItem key={n} value={n}>{n} days</MenuItem>)}</TextField><Button variant="outlined" onClick={load}>Refresh</Button></Box></Box>
    {error && <Alert severity="error">{error}</Alert>}
    <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>{['Detection', 'Real-Time Monitoring', 'IOC Management'].map((label, i) => <Button key={label} variant="outlined" onClick={() => navigate(['/detection', '/monitoring', '/iocs'][i])}>{label}</Button>)}</Box>
    <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>{metric('Cases analyzed', recent.length)}{metric('Dangerous', recent.filter(c => c.verdict === 'DANGEROUS').length)}{metric('Suspicious', recent.filter(c => c.verdict === 'SUSPICIOUS').length)}{metric('Inconclusive', recent.filter(c => c.verdict === 'INCONCLUSIVE').length)}</Box>
    <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', lg: '2fr 1fr' }, gap: 2 }}>
      <Box className="glass-card" sx={{ p: 2.5, minWidth: 0 }}><Typography variant="h6">Threat Detection Timeline</Typography><Typography color="text.secondary" variant="body2">Suspicious and dangerous cases, last {Math.min(days, 30)} days</Typography><Box sx={{ height: 250, mt: 2 }}><ResponsiveContainer width="100%" height="100%"><BarChart data={timeline}><CartesianGrid strokeDasharray="3 3" opacity={0.15} /><XAxis dataKey="date" tick={{ fontSize: 10 }} /><YAxis allowDecimals={false} /><Tooltip /><Bar dataKey="suspicious" fill="#f4b740" /><Bar dataKey="dangerous" fill="#ef6262" /></BarChart></ResponsiveContainer></Box></Box>
      <Box className="glass-card" sx={{ p: 2.5 }}><Typography variant="h6">Threat Distribution</Typography><Typography color="text.secondary" variant="body2" sx={{ mb: 2 }}>Submitted artifact types</Typography>{distribution.map(item => <Box key={item.type} sx={{ mb: 1.5 }}><Box sx={{ display: 'flex', justifyContent: 'space-between' }}><Typography variant="body2">{item.type}</Typography><Typography variant="body2">{item.count}</Typography></Box><LinearProgress variant="determinate" value={recent.length ? item.count / recent.length * 100 : 0} /></Box>)}</Box>
    </Box>
    <Box className="glass-card" sx={{ p: 2.5 }}><Typography variant="h6">Recent Threats</Typography>{recent.filter(c => ['DANGEROUS', 'SUSPICIOUS'].includes(c.verdict)).slice(0, 10).map(c => <Typography key={c.id} sx={{ py: 1, borderBottom: '1px solid var(--g-divider)' }}>#{c.id} · {c.verdict} · {c.artifact_display}</Typography>)}{!recent.some(c => ['DANGEROUS', 'SUSPICIOUS'].includes(c.verdict)) && <Typography color="text.secondary">No suspicious or dangerous cases in this period.</Typography>}<Typography variant="caption" color="text.secondary">Based on the most recent 1,000 cases. Existing seeded cases may contain demo data.</Typography></Box>
  </Box>;
};
