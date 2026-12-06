import React, { useCallback, useEffect, useState } from 'react';
import { Alert, Box, Button, MenuItem, Tab, Tabs, TextField, Typography } from '@mui/material';
import { api } from '../api/client';

type IOC = { id: number; kind: string; value: string; severity: string; threat_type?: string | null; confidence?: number | null; created_at: string };
type Check = { kind: string; value: string; matches: IOC[]; note: string };
type Stats = { total: number; by_kind: Record<string, number>; by_severity: Record<string, number> };
const kinds = ['url', 'domain', 'ip', 'hash_md5', 'hash_sha1', 'hash_sha256', 'filename', 'email'];
const severities = ['low', 'medium', 'high', 'critical'];
function infer(value: string): string {
  if (/^https?:\/\//i.test(value)) return 'url';
  if (/^[a-f0-9]{32}$/i.test(value)) return 'hash_md5';
  if (/^[a-f0-9]{40}$/i.test(value)) return 'hash_sha1';
  if (/^[a-f0-9]{64}$/i.test(value)) return 'hash_sha256';
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value) || value.includes(':')) return 'ip';
  if (value.includes('@')) return 'email';
  return value.includes('.') ? 'domain' : 'filename';
}

export const IOCManagementPage: React.FC = () => {
  const [tab, setTab] = useState(0); const [rows, setRows] = useState<IOC[]>([]); const [error, setError] = useState(''); const [message, setMessage] = useState(''); const [busy, setBusy] = useState(false);
  const [stats, setStats] = useState<Stats>({total: 0, by_kind: {}, by_severity: {}});
  const [kind, setKind] = useState('url'); const [value, setValue] = useState(''); const [bulk, setBulk] = useState(''); const [results, setResults] = useState<Check[]>([]);
  const [query, setQuery] = useState(''); const [searchKind, setSearchKind] = useState(''); const [searchSeverity, setSearchSeverity] = useState('');
  const [severity, setSeverity] = useState('medium'); const [threat, setThreat] = useState(''); const [confidence, setConfidence] = useState('');
  const load = useCallback(async () => { try { const [records, counts] = await Promise.all([api.get<IOC[]>('/iocs'), api.get<Stats>('/iocs/stats')]); setRows(records.data); setStats(counts.data); setError(''); } catch { setError('Could not load IOC records. Check your connection or sign in again.'); } }, []);
  useEffect(() => { void load(); }, [load]);
  const run = async (action: () => Promise<void>) => { setBusy(true); setError(''); setMessage(''); try { await action(); } catch (e: any) { setError(typeof e?.response?.data?.detail === 'string' ? e.response.data.detail : e?.message || 'Request failed. Please try again.'); } finally { setBusy(false); } };
  const input = {kind, value};
  const selector = (label: string, selected: string, change: (v: string) => void, options: string[]) => <TextField select label={label} value={selected} onChange={e => change(e.target.value)} fullWidth>{options.map(v => <MenuItem key={v || 'all'} value={v}>{v || 'All'}</MenuItem>)}</TextField>;
  return <Box sx={{ display: 'grid', gap: 2.5 }}><Box><Typography variant="h4">IOC Management</Typography><Typography color="text.secondary">Check, search and report indicators of compromise</Typography></Box>
    {error && <Alert severity="error">{error}</Alert>}{message && <Alert severity="success">{message}</Alert>}
    <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap' }}>{[['Total IOCs', stats.total], ['High / critical', (stats.by_severity.high || 0) + (stats.by_severity.critical || 0)], ['Types', Object.keys(stats.by_kind).length]].map(([label, n]) => <Box key={label} className="glass-card" sx={{ flex: 1, p: 2, minWidth: 150 }}><Typography color="text.secondary">{label}</Typography><Typography variant="h4">{n}</Typography></Box>)}</Box>
    <Box sx={{display:'flex', gap:2, flexWrap:'wrap'}}>{[['By severity', stats.by_severity], ['By type', stats.by_kind]].map(([title, counts]) => <Box key={title as string} className="glass-card" sx={{p:2, flex:1, minWidth:200}}><Typography variant="h6">{title as string}</Typography>{Object.entries(counts as Record<string, number>).map(([key,count]) => <Typography key={key} color="text.secondary">{key}: {count}</Typography>)}{Object.keys(counts as Record<string, number>).length === 0 && <Typography color="text.secondary">No reports yet.</Typography>}</Box>)}</Box>
    <Box className="glass-card" sx={{ p: 2.5 }}><Tabs value={tab} onChange={(_, v) => {setTab(v); setResults([]); setError('');}} variant="scrollable">{['Check', 'Bulk Check', 'Search', 'Report'].map(x => <Tab key={x} label={x} />)}</Tabs>
      <Box sx={{ display: 'grid', gap: 2, mt: 3 }}>
      {(tab === 0 || tab === 3) && <>{selector('IOC Type', kind, setKind, kinds)}<TextField label="IOC Value" value={value} onChange={e => setValue(e.target.value)} fullWidth /></>}
      {tab === 1 && <><TextField label="IOC List — one per line" value={bulk} onChange={e => setBulk(e.target.value)} multiline minRows={6} fullWidth /><Typography variant="body2" color="text.secondary">Up to 100 indicators. Type is inferred; review the resulting type.</Typography></>}
      {tab === 2 && <><TextField label="Search" value={query} onChange={e => setQuery(e.target.value)} fullWidth />{selector('Type', searchKind, setSearchKind, ['', ...kinds])}{selector('Severity', searchSeverity, setSearchSeverity, ['', ...severities])}</>}
      {tab === 3 && <>{selector('Severity', severity, setSeverity, severities)}<TextField label="Threat Type (optional)" value={threat} onChange={e => setThreat(e.target.value)} /><TextField label="Confidence 0–100 (optional)" type="number" value={confidence} onChange={e => setConfidence(e.target.value)} inputProps={{min:0,max:100}} /></>}
      <Button variant="contained" disabled={busy} onClick={() => run(async () => {
        if (tab === 0) { const {data} = await api.post<Check>('/iocs/check', input); setResults([data]); }
        if (tab === 1) { const items = bulk.split(/\r?\n/).map(v => v.trim()).filter(Boolean).map(v => ({kind:infer(v), value:v})); if (!items.length || items.length > 100) throw new Error('Enter between 1 and 100 indicators'); const {data} = await api.post<Check[]>('/iocs/bulk', {items}); setResults(data); }
        if (tab === 2) { const {data} = await api.get<IOC[]>('/iocs', {params:{q:query,kind:searchKind,severity:searchSeverity}}); setRows(data); }
        if (tab === 3) { await api.post('/iocs', {...input, severity, threat_type:threat || null, confidence: confidence === '' ? null : Number(confidence)}); setMessage('IOC report saved. It is an analyst report, not a confirmed threat.'); setValue(''); await load(); }
      })}>{['Check IOC', 'Check list', 'Search IOCs', 'Report IOC'][tab]}</Button>
      {(tab === 0 || tab === 1) && results.map((item, i) => <Box key={i} sx={{ p: 2, border: '1px solid var(--g-card-border)', borderRadius: 2 }}><Typography>{item.value} · {item.kind}</Typography><Typography color="text.secondary">{item.matches.length} analyst report(s) found</Typography><Typography variant="caption">{item.note}</Typography>{item.matches.map(m => <Typography key={m.id} variant="body2">{m.severity} · {m.threat_type || 'No threat type'} · {new Date(m.created_at).toLocaleString()}</Typography>)}</Box>)}
      {tab === 2 && <Box>{rows.map(row => <Typography key={row.id} sx={{ py: 1, borderBottom: '1px solid var(--g-divider)', overflowWrap: 'anywhere' }}>{row.value} · {row.kind} · {row.severity} · {row.threat_type || 'Unspecified'}</Typography>)}{!rows.length && <Typography color="text.secondary">No records found.</Typography>}</Box>}
      </Box></Box><Typography variant="caption" color="text.secondary">IOC checks search this local analyst-reported database. A match is not independently verified and a missing record does not mean safe. Search displays up to 100 records.</Typography></Box>;
};
