import React, { useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Checkbox,
  CircularProgress,
  FormControlLabel,
  MenuItem,
  TextField,
  Typography,
} from '@mui/material';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import GppMaybeOutlinedIcon from '@mui/icons-material/GppMaybeOutlined';
import {
  checkIOC,
  reportIOC,
  type IOCSeverity,
  type IOCType,
} from '../../api/ioc';
import { useToast } from '../../context/ToastContext';
import { TOKENS } from '../../theme';

interface IOCReporterProps {
  onDatabaseUpdated?: () => void;
}

function refangValue(raw: string): string {
  return raw
    .trim()
    .replace(/^hxxps?:\/\//i, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\.\]/g, '.')
    .replace(/\(\.\)/g, '.')
    .replace(/\[dot\]/gi, '.')
    .replace(/\[@\]/g, '@')
    .replace(/\[at\]/gi, '@')
    .replace(/\[:\]/g, ':');
}

function validateIOCFormat(type: IOCType, value: string): string | null {
  const cleaned = refangValue(value);
  if (!cleaned) return 'IOC value is required.';
  switch (type) {
    case 'ip': {
      const bare = cleaned.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0];
      const v4 = bare.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
      const validV4 = v4 && v4.slice(1).every((o) => Number(o) >= 0 && Number(o) <= 255);
      if (!validV4 && !bare.includes(':')) {
        return 'Enter a valid IPv4 (e.g. 185.220.101.47) or IPv6 address.';
      }
      return null;
    }
    case 'email':
      return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleaned)
        ? null
        : 'Enter a valid email address (e.g. alert@evil-domain.xyz).';
    case 'hash_md5':
      return /^[a-f0-9]{32}$/i.test(cleaned)
        ? null
        : 'MD5 hash must be exactly 32 hexadecimal characters.';
    case 'hash_sha1':
      return /^[a-f0-9]{40}$/i.test(cleaned)
        ? null
        : 'SHA1 hash must be exactly 40 hexadecimal characters.';
    case 'hash_sha256':
      return /^[a-f0-9]{64}$/i.test(cleaned)
        ? null
        : 'SHA256 hash must be exactly 64 hexadecimal characters.';
    case 'url':
      try {
        const u = new URL(/^https?:\/\//i.test(cleaned) ? cleaned : `https://${cleaned}`);
        return u.hostname.includes('.') ? null : 'URL must include a valid domain or IP.';
      } catch {
        return 'Enter a valid URL (e.g. https://login-office365-mfa.click/auth).';
      }
    case 'domain':
      return /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(
        cleaned.replace(/^https?:\/\//i, '').split('/')[0]
      )
        ? null
        : 'Enter a valid domain name (e.g. paypa1-security-verify.tk).';
    default:
      return null;
  }
}

export const IOCReporter: React.FC<IOCReporterProps> = ({ onDatabaseUpdated }) => {
  const [iocType, setIocType] = useState<IOCType>('domain');
  const [iocValue, setIocValue] = useState('');
  const [threatType, setThreatType] = useState('');
  const [severity, setSeverity] = useState<IOCSeverity>('medium');
  const [confidence, setConfidence] = useState<number>(70);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [fpWarning, setFpWarning] = useState<string | null>(null);
  const [allowOfficialOverride, setAllowOfficialOverride] = useState(false);
  const { showToast } = useToast();

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanedValue = refangValue(iocValue);
    const formatErr = validateIOCFormat(iocType, cleanedValue);
    if (formatErr) {
      setError(formatErr);
      setSuccess(false);
      return;
    }

    if (!Number.isFinite(confidence) || confidence < 0 || confidence > 100) {
      setError('Confidence must be between 0 and 100.');
      setSuccess(false);
      return;
    }

    try {
      setLoading(true);
      setError(null);
      setSuccess(false);
      setFpWarning(null);

      if (
        !allowOfficialOverride &&
        (iocType === 'domain' || iocType === 'url' || iocType === 'ip')
      ) {
        const precheck = await checkIOC({ iocType, iocValue: cleanedValue }, false);
        if (!precheck.found && precheck.assessment?.officialBrand) {
          setFpWarning(
            `${cleanedValue} matches a verified official domain (${precheck.assessment.normalizedDomain}). Check "Confirm override" below if you still want to add it.`
          );
          setLoading(false);
          return;
        }
      }

      await reportIOC({
        iocType,
        iocValue: cleanedValue,
        threatType: threatType.trim() || undefined,
        severity,
        confidence,
      });

      setSuccess(true);
      setAllowOfficialOverride(false);
      setIocValue('');
      setThreatType('');
      setSeverity('medium');
      setConfidence(70);
      onDatabaseUpdated?.();
      showToast('IOC added to the threat intelligence database.', 'success');
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to report IOC';
      setError(msg);
      setSuccess(false);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box className="glass-card" sx={{ p: 3 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
        <WarningAmberRoundedIcon sx={{ color: TOKENS.primary }} />
        <Typography variant="h6">Report IOC</Typography>
      </Box>
      <Typography variant="body2" sx={{ color: TOKENS.textMuted, mb: 2.5 }}>
        Report a verified Indicator of Compromise to the threat intelligence database (with
        false-positive format and official-domain guardrails)
      </Typography>

      <Box component="form" onSubmit={handleSubmit} sx={{ display: 'grid', gap: 2 }}>
        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', md: '240px 1fr' },
            gap: 2,
          }}
        >
          <TextField
            select
            label="IOC Type"
            value={iocType}
            onChange={(e) => {
              setIocType(e.target.value as IOCType);
              setFpWarning(null);
              setAllowOfficialOverride(false);
            }}
            fullWidth
          >
            <MenuItem value="domain">Domain</MenuItem>
            <MenuItem value="url">URL</MenuItem>
            <MenuItem value="ip">IP Address</MenuItem>
            <MenuItem value="email">Email</MenuItem>
            <MenuItem value="hash_md5">MD5 Hash</MenuItem>
            <MenuItem value="hash_sha1">SHA1 Hash</MenuItem>
            <MenuItem value="hash_sha256">SHA256 Hash</MenuItem>
            <MenuItem value="filename">Filename</MenuItem>
          </TextField>

          <TextField
            label="IOC Value *"
            value={iocValue}
            onChange={(e) => setIocValue(e.target.value)}
            placeholder="Enter IOC value (defanged allowed)"
            fullWidth
            InputProps={{ sx: { fontFamily: 'monospace', fontSize: 13.5 } }}
          />
        </Box>

        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', md: 'repeat(3, 1fr)' },
            gap: 2,
          }}
        >
          <TextField
            label="Threat Type (Optional)"
            value={threatType}
            onChange={(e) => setThreatType(e.target.value)}
            placeholder="e.g., Phishing, Malware"
            fullWidth
          />

          <TextField
            select
            label="Severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value as IOCSeverity)}
            fullWidth
          >
            <MenuItem value="critical">Critical</MenuItem>
            <MenuItem value="high">High</MenuItem>
            <MenuItem value="medium">Medium</MenuItem>
            <MenuItem value="low">Low</MenuItem>
          </TextField>

          <TextField
            label="Confidence (%)"
            type="number"
            value={confidence}
            onChange={(e) => setConfidence(Number(e.target.value))}
            inputProps={{ min: 0, max: 100 }}
            fullWidth
          />
        </Box>

        {fpWarning && (
          <Alert
            severity="warning"
            icon={<GppMaybeOutlinedIcon />}
            sx={{ alignItems: 'flex-start' }}
          >
            <Box sx={{ display: 'grid', gap: 0.75 }}>
              <Typography variant="body2">{fpWarning}</Typography>
              <FormControlLabel
                control={
                  <Checkbox
                    size="small"
                    checked={allowOfficialOverride}
                    onChange={(e) => setAllowOfficialOverride(e.target.checked)}
                  />
                }
                label="Confirm override: add this indicator anyway"
              />
            </Box>
          </Alert>
        )}

        {error && <Alert severity="error">{error}</Alert>}

        {success && (
          <Alert severity="success">
            IOC successfully reported to the threat intelligence database.
          </Alert>
        )}

        <Button
          type="submit"
          variant="contained"
          disabled={loading}
          startIcon={
            loading ? (
              <CircularProgress size={16} color="inherit" />
            ) : (
              <WarningAmberRoundedIcon sx={{ fontSize: 18 }} />
            )
          }
          fullWidth
          sx={{ py: 1.15 }}
        >
          {loading ? 'Reporting...' : 'Report IOC'}
        </Button>
      </Box>
    </Box>
  );
};
