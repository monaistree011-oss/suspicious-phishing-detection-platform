import React, { useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import UploadFileRoundedIcon from '@mui/icons-material/UploadFileRounded';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded';
import GppMaybeOutlinedIcon from '@mui/icons-material/GppMaybeOutlined';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import {
  bulkCheckIOC,
  type IOCBulkCheckResponse,
  type IOCCheckRequest,
} from '../../api/ioc';
import { TOKENS } from '../../theme';

const SAMPLE_BULK_LIST = [
  'paypa1-security-verify.tk',
  'hxxps://evil-apple-verify[.]xyz/signin',
  'github.com',
  '185.220.101.47',
  'paypal-security-verify@gmail.com',
  'alice.smith@gmail.com',
  'invoice_2026.pdf.exe',
  'index.html',
].join('\n');

function refangInput(raw: string): string {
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

const KNOWN_FILE_EXT_REGEX =
  /\.(?:exe|scr|bat|cmd|ps1|vbs|vbe|jse?|hta|html?|lnk|msi|dll|iso|img|vhd|doc[mx]?|xls[mx]?|ppt[mx]?|pdf|txt|csv|zip|rar|7z|tar|gz|jar|svg|png|jpe?g|gif|css|json|md)$/i;

function parseIOCs(text: string): IOCCheckRequest[] {
  const rawLines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const seen = new Set<string>();
  const parsed: IOCCheckRequest[] = [];

  for (const raw of rawLines) {
    const cleaned = refangInput(raw);
    if (!cleaned) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);

    if (cleaned.startsWith('http://') || cleaned.startsWith('https://')) {
      parsed.push({ iocType: 'url', iocValue: cleaned });
    } else if (cleaned.includes('@')) {
      parsed.push({ iocType: 'email', iocValue: cleaned });
    } else if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?::\d+)?$/.test(cleaned)) {
      parsed.push({ iocType: 'ip', iocValue: cleaned });
    } else if (/^[a-f0-9]{32}$/i.test(cleaned)) {
      parsed.push({ iocType: 'hash_md5', iocValue: cleaned.toLowerCase() });
    } else if (/^[a-f0-9]{40}$/i.test(cleaned)) {
      parsed.push({ iocType: 'hash_sha1', iocValue: cleaned.toLowerCase() });
    } else if (/^[a-f0-9]{64}$/i.test(cleaned)) {
      parsed.push({ iocType: 'hash_sha256', iocValue: cleaned.toLowerCase() });
    } else if (!cleaned.includes('/') && KNOWN_FILE_EXT_REGEX.test(cleaned)) {
      parsed.push({ iocType: 'filename', iocValue: cleaned });
    } else {
      parsed.push({ iocType: 'domain', iocValue: cleaned });
    }
  }

  return parsed;
}

export const IOCBulkChecker: React.FC = () => {
  const [iocList, setIocList] = useState('');
  const [result, setResult] = useState<IOCBulkCheckResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const detectedIOCs = useMemo(() => parseIOCs(iocList), [iocList]);

  const handleSubmit = async () => {
    if (!iocList.trim()) {
      setError('Please enter at least one IOC');
      return;
    }
    if (detectedIOCs.length === 0) {
      setError('No valid IOCs found');
      return;
    }
    if (detectedIOCs.length > 100) {
      setError('Maximum 100 IOCs allowed per request');
      return;
    }

    try {
      setLoading(true);
      setError(null);
      const response = await bulkCheckIOC({ iocs: detectedIOCs });
      setResult(response);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to check IOCs';
      setError(msg);
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Box sx={{ display: 'grid', gap: 2.5 }}>
      <Box className="glass-card" sx={{ p: 3 }}>
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            flexWrap: 'wrap',
            gap: 1.5,
            mb: 0.75,
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
            <UploadFileRoundedIcon sx={{ color: TOKENS.primary }} />
            <Typography variant="h6">Bulk IOC Check</Typography>
          </Box>
          <Button
            variant="outlined"
            size="small"
            onClick={() => {
              setIocList(SAMPLE_BULK_LIST);
              setError(null);
            }}
          >
            Load Sample Mix
          </Button>
        </Box>
        <Typography variant="body2" sx={{ color: TOKENS.textMuted, mb: 2 }}>
          Check up to 100 domains, URLs, IPs, emails, filenames, or hashes (supports defanged IOCs
          like hxxps:// and [.])
        </Typography>

        <Box sx={{ display: 'grid', gap: 2 }}>
          <Box>
            <TextField
              label="IOC List"
              multiline
              minRows={7}
              value={iocList}
              onChange={(e) => setIocList(e.target.value)}
              placeholder={
                'Enter IOCs one per line\npaypa1-security-verify.tk\nhxxps://evil-login[.]xyz/auth\ngithub.com\n185.220.101.47\ninvoice_2026.pdf.exe'
              }
              fullWidth
              InputProps={{ sx: { fontFamily: 'monospace', fontSize: 13 } }}
            />
            <Typography variant="caption" sx={{ color: TOKENS.textMuted, mt: 0.75, display: 'block' }}>
              {detectedIOCs.length} unique IOC{detectedIOCs.length === 1 ? '' : 's'} detected
            </Typography>
          </Box>

          {error && <Alert severity="error">{error}</Alert>}

          <Button
            variant="contained"
            onClick={() => void handleSubmit()}
            disabled={loading || !iocList.trim()}
            startIcon={
              loading ? (
                <CircularProgress size={16} color="inherit" />
              ) : (
                <DescriptionOutlinedIcon sx={{ fontSize: 18 }} />
              )
            }
            fullWidth
            sx={{ py: 1.15 }}
          >
            {loading ? 'Checking...' : 'Check All IOCs'}
          </Button>
        </Box>
      </Box>

      {result && (
        <Box className="glass-card" sx={{ p: 3, display: 'grid', gap: 2.25 }}>
          <Typography variant="h6">Bulk Check Results</Typography>

          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: 'repeat(2, 1fr)', sm: 'repeat(4, 1fr)' },
              gap: 1.5,
            }}
          >
            <Box
              sx={{
                p: 2,
                borderRadius: '10px',
                backgroundColor: TOKENS.cardSubtle,
                border: `1px solid ${TOKENS.cardBorder}`,
                textAlign: 'center',
              }}
            >
              <Typography sx={{ fontSize: '1.5rem', fontWeight: 700 }}>
                {result.summary.total}
              </Typography>
              <Typography variant="caption" sx={{ color: TOKENS.textMuted }}>
                Total Checked
              </Typography>
            </Box>
            <Box
              sx={{
                p: 2,
                borderRadius: '10px',
                backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                border: `1px solid ${TOKENS.verdict.DANGEROUS.border}`,
                textAlign: 'center',
              }}
            >
              <Typography
                sx={{ fontSize: '1.5rem', fontWeight: 700, color: TOKENS.verdict.DANGEROUS.color }}
              >
                {result.summary.malicious ?? result.summary.found}
              </Typography>
              <Typography variant="caption" sx={{ color: TOKENS.textMuted }}>
                Malicious
              </Typography>
            </Box>
            <Box
              sx={{
                p: 2,
                borderRadius: '10px',
                backgroundColor: TOKENS.verdict.SUSPICIOUS.bg,
                border: `1px solid ${TOKENS.verdict.SUSPICIOUS.border}`,
                textAlign: 'center',
              }}
            >
              <Typography
                sx={{ fontSize: '1.5rem', fontWeight: 700, color: TOKENS.verdict.SUSPICIOUS.color }}
              >
                {result.summary.suspicious ?? 0}
              </Typography>
              <Typography variant="caption" sx={{ color: TOKENS.textMuted }}>
                Suspicious
              </Typography>
            </Box>
            <Box
              sx={{
                p: 2,
                borderRadius: '10px',
                backgroundColor: TOKENS.verdict.SAFE.bg,
                border: `1px solid ${TOKENS.verdict.SAFE.border}`,
                textAlign: 'center',
              }}
            >
              <Typography
                sx={{ fontSize: '1.5rem', fontWeight: 700, color: TOKENS.verdict.SAFE.color }}
              >
                {result.summary.clean ?? result.summary.notFound}
              </Typography>
              <Typography variant="caption" sx={{ color: TOKENS.textMuted }}>
                Clean
              </Typography>
            </Box>
          </Box>

          <TableContainer
            sx={{
              border: `1px solid ${TOKENS.cardBorder}`,
              borderRadius: '10px',
              backgroundColor: TOKENS.cardSubtle,
            }}
          >
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>IOC Value</TableCell>
                  <TableCell>Type</TableCell>
                  <TableCell>Database Match</TableCell>
                  <TableCell>Verdict & Risk</TableCell>
                  <TableCell>Severity</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {result.results.map((item, idx) => {
                  const verdict =
                    item.assessment?.verdict || (item.found ? 'malicious' : 'unknown');
                  const riskScore = item.assessment?.riskScore ?? (item.found ? 90 : 10);

                  return (
                    <TableRow key={idx} hover>
                      <TableCell
                        sx={{ fontFamily: 'monospace', fontSize: 13, overflowWrap: 'anywhere' }}
                      >
                        {item.ioc?.iocValue || 'N/A'}
                      </TableCell>
                      <TableCell sx={{ textTransform: 'capitalize', whiteSpace: 'nowrap' }}>
                        {(item.ioc?.iocType || 'N/A').replace('_', ' ')}
                      </TableCell>
                      <TableCell>
                        {item.found ? (
                          <Chip
                            size="small"
                            icon={<WarningAmberRoundedIcon sx={{ fontSize: 14 }} />}
                            label="Found in DB"
                            sx={{
                              backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                              color: TOKENS.verdict.DANGEROUS.color,
                              border: `1px solid ${TOKENS.verdict.DANGEROUS.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : (
                          <Chip size="small" label="Unlisted" variant="outlined" />
                        )}
                      </TableCell>
                      <TableCell>
                        {verdict === 'malicious' ? (
                          <Chip
                            size="small"
                            icon={<WarningAmberRoundedIcon sx={{ fontSize: 14 }} />}
                            label={`Malicious (${riskScore}%)`}
                            sx={{
                              backgroundColor: TOKENS.verdict.DANGEROUS.bg,
                              color: TOKENS.verdict.DANGEROUS.color,
                              border: `1px solid ${TOKENS.verdict.DANGEROUS.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : verdict === 'suspicious' ? (
                          <Chip
                            size="small"
                            icon={<GppMaybeOutlinedIcon sx={{ fontSize: 14 }} />}
                            label={`Suspicious (${riskScore}%)`}
                            sx={{
                              backgroundColor: TOKENS.verdict.SUSPICIOUS.bg,
                              color: TOKENS.verdict.SUSPICIOUS.color,
                              border: `1px solid ${TOKENS.verdict.SUSPICIOUS.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : verdict === 'clean' ? (
                          <Chip
                            size="small"
                            icon={<VerifiedUserOutlinedIcon sx={{ fontSize: 14 }} />}
                            label={`Clean (${riskScore}%)`}
                            sx={{
                              backgroundColor: TOKENS.verdict.SAFE.bg,
                              color: TOKENS.verdict.SAFE.color,
                              border: `1px solid ${TOKENS.verdict.SAFE.border}`,
                              fontWeight: 600,
                            }}
                          />
                        ) : (
                          <Chip
                            size="small"
                            icon={<InfoOutlinedIcon sx={{ fontSize: 14 }} />}
                            label="Unknown"
                            variant="outlined"
                          />
                        )}
                      </TableCell>
                      <TableCell>
                        {item.ioc?.severity ? (
                          <Chip
                            size="small"
                            label={item.ioc.severity}
                            variant="outlined"
                            sx={{ textTransform: 'capitalize' }}
                          />
                        ) : (
                          <Typography variant="body2" sx={{ color: TOKENS.textMuted }}>
                            -
                          </Typography>
                        )}
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>
        </Box>
      )}
    </Box>
  );
};
