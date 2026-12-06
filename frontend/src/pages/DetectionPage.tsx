import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Alert, Box, Button, Chip, CircularProgress, Dialog, DialogActions, DialogContent, DialogTitle, IconButton, MenuItem, Tab, Tabs, TextField, Typography } from '@mui/material';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import TuneOutlinedIcon from '@mui/icons-material/TuneOutlined';
import CloseIcon from '@mui/icons-material/Close';
import ImageOutlinedIcon from '@mui/icons-material/ImageOutlined';
import SendRoundedIcon from '@mui/icons-material/SendRounded';
import EmailOutlinedIcon from '@mui/icons-material/EmailOutlined';
import LinkRoundedIcon from '@mui/icons-material/LinkRounded';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import BoltRoundedIcon from '@mui/icons-material/BoltRounded';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import SmartToyOutlinedIcon from '@mui/icons-material/SmartToyOutlined';
import LayersOutlinedIcon from '@mui/icons-material/LayersOutlined';
import MemoryOutlinedIcon from '@mui/icons-material/MemoryOutlined';
import CheckRoundedIcon from '@mui/icons-material/CheckRounded';
import { api } from '../api/client';

type Mode = 'text' | 'sms' | 'emails' | 'urls' | 'script' | 'images' | 'chat';
type Provider = { id: string; label: string; configured: boolean; defaultModel: string; models: string[]; supportsImages: boolean; visionModels?: string[]; external: boolean; reason?: string; modelStatus?: Record<string, boolean> | null };
type AIResult = { provider: string; model: string; mode: string; verdict: string; summary: string; signals: string[]; recommendations: string[]; limitations: string[] };
type LocalResult = { verdict: string; note: string; reports: { analyzer_title: string; verdict: string; note: string }[] };
const modes: { id: Mode; label: string; placeholder: string }[] = [
  { id: 'text', label: 'Text', placeholder: 'Paste the text content you want to analyze...' },
  { id: 'sms', label: 'SMS', placeholder: 'Paste an SMS message to analyze…' },
  { id: 'emails', label: 'Emails', placeholder: 'Paste the full email content here, including headers if available...' },
  { id: 'urls', label: 'URLs', placeholder: 'https://example.com' },
  { id: 'script', label: 'Script', placeholder: 'Paste a script to analyze (it will not be executed)…' },
  { id: 'images', label: 'Images', placeholder: 'Add optional context for this image…' },
  { id: 'chat', label: 'Chat', placeholder: 'Ask about a suspicious message, link or image…' },
];
const PHISHING_EMAIL_SAMPLE = `From: "Meridian IT Security" <security-alert@meridian-support-verify.com>
Subject: URGENT: Mandatory Password & MFA Reset Required Within 2 Hours

Dear Employee,

Our monitoring system detected an unauthorized sign-in attempt on your Meridian corporate account.
To prevent immediate suspension of your mailbox and VPN access, verify your credentials now:

https://meridian-sso-login.verify-account-check.com/auth/reset

Failure to complete verification within 2 hours will result in temporary account lock.

Regards,
IT Helpdesk`;
const PHISHING_URL_SAMPLE = {
  url: 'https://paypa1-security-verify.com/account/login?session=expired',
  legitimateDomain: 'paypal.com',
  legitimateUrl: 'https://www.paypal.com/signin',
};
const SMISHING_TEXT_SAMPLE = `MERIDIAN BANK ALERT: Your debit card ending in 4821 has been temporarily restricted due to unusual activity. Confirm your identity immediately at https://meridian-card-verify.com/unlock or reply STOP to cancel.`;
const LOCAL: Provider = { id: 'local', label: 'Local heuristics', configured: true, defaultModel: 'Built-in checks', models: ['Built-in checks'], supportsImages: false, external: false };
const IMAGE_TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/gif'];
const MAX_IMAGE = 5 * 1024 * 1024;
const providerInfo: Record<string, { badge: string; icon: React.ReactNode }> = {
  groq: { badge: 'Free tier', icon: <BoltRoundedIcon /> },
  gemini: { badge: 'Free tier', icon: <AutoAwesomeOutlinedIcon /> },
  huggingface: { badge: 'ONNX', icon: <SmartToyOutlinedIcon /> },
  openrouter: { badge: 'Model catalog', icon: <LayersOutlinedIcon /> },
  openai: { badge: 'API', icon: <MemoryOutlinedIcon /> },
  ollama: { badge: 'Self-hosted', icon: <StorageOutlinedIcon /> },
  local: { badge: 'Text only', icon: <ShieldOutlinedIcon /> },
};

export const DetectionPage: React.FC = () => {
  const [mode, setMode] = useState<Mode>('emails');
  const [inputs, setInputs] = useState<Record<Mode, string>>({ text: '', sms: '', emails: '', urls: '', script: '', images: '', chat: '' });
  const [legitimateDomain, setLegitimateDomain] = useState('');
  const [legitimateUrl, setLegitimateUrl] = useState('');
  const [providers, setProviders] = useState<Provider[]>([LOCAL]);
  const [providerId, setProviderId] = useState(() => localStorage.getItem('detection_provider') || 'local');
  const [model, setModel] = useState(() => localStorage.getItem('detection_model') || LOCAL.defaultModel);
  const [engineOpen, setEngineOpen] = useState(false);
  const [draftId, setDraftId] = useState('local');
  const [draftModel, setDraftModel] = useState(LOCAL.defaultModel);
  const [customModel, setCustomModel] = useState(false);
  const [providerError, setProviderError] = useState('');
  const [verification, setVerification] = useState<{ key: string; message: string; success: boolean } | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState<AIResult | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);
  const provider = providers.find(p => p.id === providerId) || { ...LOCAL, id: providerId, label: providerId, configured: false, external: true, supportsImages: false };
  const draft = providers.find(p => p.id === draftId) || LOCAL;
  const text = inputs[mode];
  const needsImage = mode === 'images';
  const withImage = (mode === 'images' || mode === 'chat') && !!file;
  const canUseImage = provider.supportsImages && (provider.visionModels || []).includes(model);
  const canAnalyze = !loading && provider.configured && (needsImage ? !!file : !!text.trim() || withImage) && (!withImage || canUseImage);

  const loadProviders = async () => {
    try {
      const { data } = await api.get<{ providers: Provider[] }>('/multimodal/providers');
      setProviders([LOCAL, ...data.providers.filter(p => p.id !== 'local')]);
      // Migrate the discontinued preset, while retaining user-entered custom IDs.
      const gemini = data.providers.find(p => p.id === 'gemini');
      if (localStorage.getItem('detection_provider') === 'gemini' && localStorage.getItem('detection_model') === 'gemini-2.5-flash' && gemini) {
        setModel(gemini.defaultModel);
        localStorage.setItem('detection_model', gemini.defaultModel);
      }
      if (!localStorage.getItem('detection_provider')) {
        const first = data.providers.find(p => p.configured);
        if (first) { setProviderId(first.id); setModel(first.defaultModel); localStorage.setItem('detection_provider', first.id); localStorage.setItem('detection_model', first.defaultModel); }
      }
      setProviderError('');
    } catch {
      setProviders([LOCAL]);
      setProviderError('AI provider availability could not be loaded. Local heuristic checks remain available.');
    }
  };
  useEffect(() => { void loadProviders(); }, []);
  useEffect(() => {
    if (!file) { setPreview(''); return; }
    const url = URL.createObjectURL(file); setPreview(url);
    return () => URL.revokeObjectURL(url);
  }, [file]);
  const activeMode = useMemo(() => modes.find(item => item.id === mode)!, [mode]);

  const chooseFile = (candidate?: File) => {
    if (!candidate) return;
    if (!IMAGE_TYPES.includes(candidate.type)) { setError('Choose a PNG, JPEG, WebP or GIF image.'); return; }
    if (candidate.size > MAX_IMAGE) { setError('Image must be 5 MiB or smaller.'); return; }
    setError(''); setFile(candidate);
  };
  const analyze = async () => {
    if (!canAnalyze) return;
    setLoading(true); setError(''); setResult(null);
    const legDomain = legitimateDomain.trim();
    const legUrl = legitimateUrl.trim();
    try {
      if (providerId === 'local') {
        const { data } = await api.post<LocalResult>('/detection/analyze', { mode, text }, { timeout: 120000 });
        const signals = data.reports.map(r => `${r.analyzer_title}: ${r.note}`);
        if (mode === 'urls' && (legDomain || legUrl)) {
          try {
            const targetHost = new URL(text.includes('://') ? text.trim() : `https://${text.trim()}`).hostname.toLowerCase();
            if (legDomain) {
              const cleanDomain = legDomain.replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
              const matchesDomain = targetHost === cleanDomain || targetHost.endsWith(`.${cleanDomain}`);
              signals.push(matchesDomain
                ? `Domain comparison: Target host "${targetHost}" matches legitimate domain "${cleanDomain}".`
                : `Domain mismatch: Target host "${targetHost}" does not match legitimate domain "${cleanDomain}".`);
            }
            if (legUrl) {
              const refHost = new URL(legUrl.includes('://') ? legUrl : `https://${legUrl}`).hostname.toLowerCase();
              signals.push(targetHost === refHost
                ? `Reference URL comparison: Target host "${targetHost}" matches reference URL host "${refHost}".`
                : `Reference URL mismatch: Target host "${targetHost}" differs from reference URL host "${refHost}".`);
            }
          } catch {
            // Skip host comparison if URL format is invalid; backend UrlReputation already reports it.
          }
        }
        setResult({ provider: 'Local heuristics', model: 'Built-in checks', mode, verdict: data.verdict, summary: data.note, signals, recommendations: [], limitations: ['Heuristics do not establish that content is safe.'] });
      } else {
        const form = new FormData();
        const query = mode === 'urls' && (legDomain || legUrl)
          ? [text, legDomain ? `Legitimate Domain: ${legDomain}` : '', legUrl ? `Legitimate URL: ${legUrl}` : ''].filter(Boolean).join('\n')
          : text;
        form.append('provider', providerId); form.append('model', model); form.append('mode', mode); form.append('query', query);
        if (withImage && file) form.append('file', file);
        const { data } = await api.post<AIResult>('/multimodal/analyze', form, { timeout: 120000 });
        setVerification({ key: `${providerId}:${model}`, message: 'Text or image analysis succeeded for this model during this session.', success: true });
        setResult(data);
      }
    } catch (err: unknown) {
      const e = err as { response?: { data?: { detail?: unknown } }; message?: string };
      setError(typeof e.response?.data?.detail === 'string' ? e.response.data.detail : e.message || 'Analysis failed. Please try again.');
    } finally { setLoading(false); }
  };
  const clear = () => {
    setInputs(prev => ({ ...prev, [mode]: '' }));
    if (mode === 'urls') { setLegitimateDomain(''); setLegitimateUrl(''); }
    setFile(null); setResult(null); setError('');
    if (fileInput.current) fileInput.current.value = '';
  };
  const loadSample = () => {
    setResult(null); setError('');
    if (mode === 'emails') setInputs(prev => ({ ...prev, emails: PHISHING_EMAIL_SAMPLE }));
    if (mode === 'urls') {
      setInputs(prev => ({ ...prev, urls: PHISHING_URL_SAMPLE.url }));
      setLegitimateDomain(PHISHING_URL_SAMPLE.legitimateDomain);
      setLegitimateUrl(PHISHING_URL_SAMPLE.legitimateUrl);
    }
    if (mode === 'text') setInputs(prev => ({ ...prev, text: SMISHING_TEXT_SAMPLE }));
  };
  const openEngine = () => { const selectedModel = providerId === 'gemini' && model === 'gemini-2.5-flash' ? provider.defaultModel : model; setDraftId(providerId); setDraftModel(selectedModel); setCustomModel(!provider.models.includes(selectedModel)); setEngineOpen(true); void loadProviders(); };
  const verifyEngine = async () => {
    setVerifying(true); setVerification(null);
    try {
      const form = new FormData();
      form.append('provider', draftId); form.append('model', draftModel.trim()); form.append('mode', 'text');
      form.append('query', 'The library opens at nine tomorrow.');
      await api.post('/multimodal/analyze', form, { timeout: 120000 });
      setVerification({ key: `${draftId}:${draftModel.trim()}`, message: 'Connection and text model verified with a test sentence. Image support is not tested.', success: true });
    } catch (err: unknown) {
      const e = err as { response?: { data?: { detail?: unknown } } };
      setVerification({ key: `${draftId}:${draftModel.trim()}`, message: typeof e.response?.data?.detail === 'string' ? e.response.data.detail : 'Verification failed. Check the server connection.', success: false });
    } finally { setVerifying(false); }
  };

  return <Box sx={{ maxWidth: 1100, mx: 'auto', display: 'grid', gap: 3 }}>
    <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 2, flexWrap: 'wrap' }}>
      <Box sx={{ display: 'flex', gap: 2, alignItems: 'center' }}><ShieldOutlinedIcon sx={{ color: 'primary.main', fontSize: 38 }} /><Box><Typography variant="h4" sx={{ fontWeight: 750 }}>Multimodal Threat Detection</Typography><Typography color="text.secondary">Analyze suspicious messages, links, scripts, and screenshots with your selected engine.</Typography></Box></Box>
      <Button component="a" href="/api/docs" target="_blank" rel="noopener noreferrer" variant="outlined">API Docs</Button>
    </Box>
    {providerError && <Alert severity="warning">{providerError}</Alert>}
    <Box className="glass-card" sx={{ p: { xs: 2, md: 3 }, borderRadius: 4 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 1, p: 1.5, border: '1px solid var(--g-accent-border)', borderRadius: 2, background: 'var(--g-accent-soft)' }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}><AutoAwesomeOutlinedIcon color="primary" fontSize="small" /><Typography variant="body2">Engine:</Typography><Typography fontWeight={700}>{provider.label}</Typography><Chip label={model || 'No model selected'} size="small" variant="outlined" /><Chip label={providerId === 'local' ? 'Local' : !provider.configured ? 'Not configured' : verification?.key === `${providerId}:${model}` ? (verification.success ? 'Verified' : 'Check failed') : 'Check required'} size="small" color={verification?.key === `${providerId}:${model}` && verification.success ? 'success' : 'default'} /></Box>
        <Button variant="outlined" size="small" startIcon={<TuneOutlinedIcon />} onClick={openEngine}>Switch AI</Button>
      </Box>
      <Tabs value={mode} onChange={(_, value: Mode) => { setMode(value); setResult(null); setError(''); }} variant="scrollable" scrollButtons="auto" aria-label="Detection type" sx={{ mt: 2, mb: 2 }}>{modes.map(item => <Tab key={item.id} value={item.id} label={item.label} />)}</Tabs>
      {provider.external && <Alert severity="info" sx={{ mb: 2 }}>Analyzing sends the entered content{withImage ? ' and selected image' : ''} to {provider.label}. Avoid submitting confidential data unless you intend to share it with that provider.</Alert>}
      {providerId === 'local' && <Alert severity="info" sx={{ mb: 2 }}>Local heuristic checks are not AI and cannot analyze images. A result of inconclusive does not mean safe.</Alert>}
      {withImage && !canUseImage && <Alert severity="warning" sx={{ mb: 2 }}>Select a configured provider and listed vision-capable model to analyze this image.</Alert>}
      {mode === 'emails' && <Box sx={{ display: 'grid', gap: 2 }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 2, flexWrap: 'wrap' }}>
          <Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}><EmailOutlinedIcon color="primary" /><Typography variant="h6" fontWeight={700}>Email Analysis</Typography></Box>
            <Typography variant="body2" color="text.secondary">Analyze email content for phishing attempts and social engineering indicators</Typography>
          </Box>
          <Button variant="outlined" size="small" onClick={loadSample}>Load Phishing Sample</Button>
        </Box>
        <TextField multiline minRows={6} fullWidth label="Email Content" placeholder={activeMode.placeholder} value={text} onChange={e => setInputs(prev => ({ ...prev, emails: e.target.value }))} />
      </Box>}
      {mode === 'urls' && <Box sx={{ display: 'grid', gap: 2 }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 2, flexWrap: 'wrap' }}>
          <Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}><LinkRoundedIcon color="primary" /><Typography variant="h6" fontWeight={700}>URL Analysis</Typography></Box>
            <Typography variant="body2" color="text.secondary">Analyze URLs for phishing attempts, domain spoofing, and suspicious patterns</Typography>
          </Box>
          <Button variant="outlined" size="small" onClick={loadSample}>Load Phishing URL</Button>
        </Box>
        <TextField fullWidth label="URL to Analyze" placeholder={activeMode.placeholder} value={text} onChange={e => setInputs(prev => ({ ...prev, urls: e.target.value }))} />
        <Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 2 }}>
          <TextField fullWidth label="Legitimate Domain (Optional)" placeholder="example.com" helperText="If this URL should match a known legitimate domain" value={legitimateDomain} onChange={e => setLegitimateDomain(e.target.value)} />
          <TextField fullWidth label="Legitimate URL (Optional)" placeholder="https://legitimate-example.com" helperText="Reference URL for comparison" value={legitimateUrl} onChange={e => setLegitimateUrl(e.target.value)} />
        </Box>
      </Box>}
      {mode === 'text' && <Box sx={{ display: 'grid', gap: 2 }}>
        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 2, flexWrap: 'wrap' }}>
          <Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}><DescriptionOutlinedIcon color="primary" /><Typography variant="h6" fontWeight={700}>Text Analysis</Typography></Box>
            <Typography variant="body2" color="text.secondary">Analyze text content for phishing indicators, social engineering tactics, and suspicious patterns</Typography>
          </Box>
          <Button variant="outlined" size="small" onClick={loadSample}>Load Smishing Sample</Button>
        </Box>
        <TextField multiline minRows={6} fullWidth label="Text Content" placeholder={activeMode.placeholder} value={text} onChange={e => setInputs(prev => ({ ...prev, text: e.target.value }))} />
      </Box>}
      {mode !== 'emails' && mode !== 'urls' && mode !== 'text' && <TextField multiline minRows={mode === 'script' ? 5 : 3} fullWidth label={activeMode.label + ' content'} placeholder={activeMode.placeholder} value={text} onChange={e => setInputs(prev => ({ ...prev, [mode]: e.target.value }))} />}
      {(mode === 'images' || mode === 'chat') && <Box sx={{ mt: 2 }} onDragOver={e => e.preventDefault()} onDrop={e => { e.preventDefault(); chooseFile(e.dataTransfer.files[0]); }}>
        <input ref={fileInput} type="file" hidden accept="image/png,image/jpeg,image/webp,image/gif" onChange={e => { chooseFile(e.target.files?.[0]); e.target.value = ''; }} />
        <Box sx={{ p: 2, border: '1px dashed var(--g-card-border)', borderRadius: 2, display: 'flex', gap: 2, alignItems: 'center', flexWrap: 'wrap' }}>
          <ImageOutlinedIcon color="primary" /><Box sx={{ flex: 1 }}><Typography>{file ? file.name : 'Drop an image here or choose a file'}</Typography><Typography variant="caption" color="text.secondary">PNG, JPEG, WebP or GIF · maximum 5 MiB</Typography></Box>
          <Button variant="outlined" onClick={() => fileInput.current?.click()}>{file ? 'Change image' : 'Choose image'}</Button>{file && <Button onClick={() => setFile(null)}>Remove</Button>}
          {preview && <Box component="img" src={preview} alt="Selected image preview" sx={{ width: 110, height: 80, objectFit: 'contain', borderRadius: 1 }} />}
        </Box>
      </Box>}
      <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1, mt: 2 }}><Button onClick={clear} disabled={loading}>Clear</Button><Button variant="contained" onClick={analyze} disabled={!canAnalyze} startIcon={loading ? <CircularProgress size={16} color="inherit" /> : <SendRoundedIcon />}>{loading ? 'Analyzing…' : mode === 'emails' ? 'Analyze Email' : mode === 'urls' ? 'Analyze URL' : mode === 'text' ? 'Analyze Text' : 'Analyze'}</Button></Box>
    </Box>
    {error && <Alert severity="error" action={<Button color="inherit" onClick={analyze} disabled={!canAnalyze}>Retry</Button>}>{error}</Alert>}
    <Box className="glass-card" sx={{ p: 3, borderRadius: 3 }} aria-live="polite"><Typography variant="h6" sx={{ display: 'flex', alignItems: 'center', gap: 1 }}><AutoAwesomeOutlinedIcon color="primary" /> Detection Results</Typography>
      {!result && !loading && <Typography color="text.secondary" sx={{ mt: 2 }}>Enter content or choose an image, select an available engine, and choose Analyze. Results and their limitations will appear here.</Typography>}
      {loading && <Typography color="text.secondary" sx={{ mt: 2 }}>Analysis in progress…</Typography>}
      {result && <Box sx={{ display: 'grid', gap: 2, mt: 2 }}><Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap', alignItems: 'center' }}><Chip label={result.verdict} color={/danger|malicious|phish/i.test(result.verdict) ? 'error' : /suspicious/i.test(result.verdict) ? 'warning' : 'default'} /><Typography variant="body2" color="text.secondary">{result.provider} · {result.model} · {result.mode}</Typography></Box><Typography>{result.summary}</Typography>
        {[['Threat indicators', result.signals], ['Recommendations', result.recommendations], ['Limitations', result.limitations]].map(([heading, items]) => Array.isArray(items) && items.length > 0 && <Box key={String(heading)}><Typography fontWeight={700}>{heading}</Typography><Box component="ul" sx={{ mt: 1, mb: 0, pl: 3 }}>{items.map((item, index) => <li key={index}><Typography color="text.secondary">{item}</Typography></li>)}</Box></Box>)}
        <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}><Button onClick={() => { void navigator.clipboard.writeText(JSON.stringify(result, null, 2)).catch(() => setError('Unable to copy results to the clipboard.')); }}>Copy results</Button><Button onClick={() => setResult(null)}>Clear results</Button></Box></Box>}
    </Box>
    <Dialog open={engineOpen} onClose={() => setEngineOpen(false)} fullWidth maxWidth="sm" aria-labelledby="engine-title" PaperProps={{sx:{borderRadius: 4}}}>
      <DialogTitle id="engine-title" sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', pt: 3 }}><Box sx={{display:'flex', alignItems:'center', gap:2}}><Box sx={{p:1, border:'1px solid', borderColor:'primary.main', borderRadius:2, color:'primary.main', display:'flex'}}><AutoAwesomeOutlinedIcon /></Box><Box><Typography variant="h6" fontWeight={700}>AI Engine &amp; Model</Typography><Typography variant="body2" color="text.secondary">Select an AI provider and model for multimodal verification</Typography></Box></Box><IconButton aria-label="Close engine selection" onClick={() => setEngineOpen(false)}><CloseIcon /></IconButton></DialogTitle>
      <DialogContent><Box sx={{display:'flex', alignItems:'center', flexWrap:'wrap', gap:1, p:1.5, mb:2.5, border:'1px solid', borderColor:'primary.main', borderRadius:2}}><Chip size="small" color={provider.configured ? 'success' : 'default'} label={provider.configured ? 'Selected' : 'Unavailable'} /><Typography variant="body2">Currently selected:</Typography><Typography fontWeight={700}>{provider.label}</Typography><Chip size="small" variant="outlined" label={model} /></Box>
      <Box sx={{display:'flex', justifyContent:'space-between'}}><Typography variant="overline" color="text.secondary">Provider</Typography><Typography variant="caption" color="text.secondary">Select AI provider</Typography></Box><Box sx={{ display: 'grid', gridTemplateColumns: { xs: '1fr', sm: '1fr 1fr' }, gap: 1.5, mt: 1, mb: 2 }}>
        {[...providers].sort((a,b) => ['groq','gemini','huggingface','openrouter','openai','ollama','local'].indexOf(a.id) - ['groq','gemini','huggingface','openrouter','openai','ollama','local'].indexOf(b.id)).map(p => <Button key={p.id} variant="outlined" onClick={() => { setDraftId(p.id); setDraftModel(p.defaultModel); setCustomModel(false); }} sx={{ p: 2, textAlign: 'left', justifyContent: 'stretch', borderRadius:3, borderColor: p.id === draftId ? 'primary.main' : 'divider', color: 'text.primary', textTransform: 'none' }}><Box sx={{width:'100%'}}><Box sx={{display:'flex', alignItems:'center', gap:1, color:'primary.main'}}>{providerInfo[p.id]?.icon}<Typography fontWeight={700} color="text.primary">{p.label}</Typography>{p.id === draftId && <CheckRoundedIcon sx={{ml:'auto'}} />}</Box><Box sx={{display:'flex', alignItems:'center', justifyContent:'space-between', gap:1, mt:1}}><Chip size="small" variant="outlined" label={providerInfo[p.id]?.badge || 'Provider'} /><Typography variant="caption" color={p.configured ? 'success.main' : 'text.secondary'}>{p.id === 'local' ? 'Available' : p.configured ? 'Configured' : 'Not configured'}</Typography></Box></Box></Button>)}
      </Box>
      {!draft.configured && draft.reason && <Alert severity="info" sx={{ mb: 2 }}>{draft.reason}</Alert>}
      <Box sx={{p:2, mb:2, border:'1px solid', borderColor:'divider', borderRadius:3}}><Typography variant="overline" color="text.secondary">Neural model pipeline (xynaxdev/ph5)</Typography>{['text', 'url', 'image'].map(kind => <Typography key={kind} variant="body2" color="text.secondary">{kind}: {providers.find(p => p.id === 'huggingface')?.modelStatus?.[kind] ? 'Files installed; checked on use' : 'Not installed'}</Typography>)}<Typography variant="caption" color="text.secondary">OCR is not configured. Local PH5 results do not include AI reasoning.</Typography></Box>
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}><Typography variant="overline" color="text.secondary">Model</Typography>{draft.id !== 'local' && <Button size="small" onClick={() => setCustomModel(!customModel)}>{customModel ? 'Preset models' : 'Custom ID'}</Button>}</Box>
      {customModel ? <TextField fullWidth label="Custom model ID" value={draftModel} onChange={e => setDraftModel(e.target.value)} /> : <TextField select fullWidth label="Model" value={draftModel} onChange={e => setDraftModel(e.target.value)}>{draft.models.map(item => <MenuItem key={item} value={item}>{item}</MenuItem>)}</TextField>}
      {draft.id !== 'local' && <Box sx={{ mt: 2 }}><Button variant="outlined" disabled={!draft.configured || !draftModel.trim() || verifying} onClick={verifyEngine}>{verifying ? 'Verifying…' : 'Verify connection'}</Button><Typography variant="caption" display="block" color="text.secondary">{draft.external ? 'Sends a harmless test sentence to the selected provider.' : 'Runs a harmless test sentence on the local text model.'}</Typography>{verification?.key === `${draftId}:${draftModel.trim()}` && <Alert sx={{ mt: 1 }} severity={verification.success ? 'success' : 'error'}>{verification.message}</Alert>}</Box>}
      {draft.external && <Typography variant="caption" color="text.secondary">Content and selected images are sent to {draft.label} when you analyze.</Typography>}
      </DialogContent><DialogActions sx={{ p: 2 }}><Button onClick={() => {setDraftId('local'); setDraftModel(LOCAL.defaultModel); setCustomModel(false);}}>Use local default</Button><Box sx={{ flex: 1 }} /><Button onClick={() => setEngineOpen(false)}>Cancel</Button><Button variant="contained" disabled={!draft.configured || !draftModel.trim()} onClick={() => {setProviderId(draftId); setModel(draftModel.trim()); localStorage.setItem('detection_provider', draftId); localStorage.setItem('detection_model', draftModel.trim()); setResult(null); setError(''); setEngineOpen(false);}}>Activate engine</Button></DialogActions>
    </Dialog>
  </Box>;
};
