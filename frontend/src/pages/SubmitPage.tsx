import React, { useMemo, useRef, useState } from 'react';
import axios from 'axios';
import { useNavigate } from 'react-router-dom';
import { Box, Button, TextField, Typography } from '@mui/material';
import NoteAddOutlinedIcon from '@mui/icons-material/NoteAddOutlined';
import InfoOutlinedIcon from '@mui/icons-material/InfoOutlined';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import LinkRoundedIcon from '@mui/icons-material/LinkRounded';
import FingerprintRoundedIcon from '@mui/icons-material/FingerprintRounded';
import PublicRoundedIcon from '@mui/icons-material/PublicRounded';
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded';
import CloudUploadOutlinedIcon from '@mui/icons-material/CloudUploadOutlined';
import EmailOutlinedIcon from '@mui/icons-material/EmailOutlined';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { TOKENS } from '../theme';
import { parseIndicators } from '../utils/iocParser';
import { TypeChip } from '../components/TypeChip';

function submissionError(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const detail = error.response?.data?.detail;
    if (error.response?.status === 401) return 'Your session has expired. Please sign in again.';
    if (typeof detail === 'string') return detail;
    if (error.response?.status === 413) return 'File exceeds the 25 MB limit.';
    if (error.response?.status && error.response.status >= 500) return 'The server could not process this submission. Please try again.';
    if (error.code === 'ECONNABORTED') return 'The analysis timed out. Check the server and try again.';
    if (!error.response) return 'Cannot reach the server. Check that the website and backend are running.';
  }
  return 'Submission failed. Check the server connection and try again.';
}

export const SubmitPage: React.FC = () => {
  const { config, createIndicatorSubmission, createArtifactSubmission } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [indicatorsText, setIndicatorsText] = useState('');
  const [contextText, setContextText] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileContext, setFileContext] = useState('');
  const [uploadingFile, setUploadingFile] = useState(false);

  const iocFileInputRef = useRef<HTMLInputElement>(null);
  const artifactFileInputRef = useRef<HTMLInputElement>(null);

  const { indicators: parsed, skippedCount } = useMemo(
    () => parseIndicators(indicatorsText),
    [indicatorsText]
  );

  const handleUploadIocList = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    let extracted = text;
    if (file.name.endsWith('.json')) {
      try {
        const parsedJson = JSON.parse(text);
        if (Array.isArray(parsedJson)) {
          extracted = parsedJson.map(String).join('\n');
        } else if (parsedJson && typeof parsedJson === 'object') {
          extracted = Object.values(parsedJson).flat().map(String).join('\n');
        }
      } catch {
        // Fallback to raw text token parsing
      }
    }
    setIndicatorsText((prev) => (prev.trim() ? `${prev.trim()}\n${extracted}` : extracted));
    showToast(`Added indicators from ${file.name} for review`);
    e.target.value = '';
  };

  const handleSubmitIndicators = async () => {
    if (parsed.length === 0) {
      showToast('Please enter at least one valid public indicator', 'error');
      return;
    }
    setSubmitting(true);
    try {
      const created = await createIndicatorSubmission(parsed, contextText);
      showToast(`Submitted: ${parsed.length} indicator(s), case #${created.id}`);
      navigate('/submissions', { state: { openCaseId: created.id } });
    } catch (error) {
      showToast(submissionError(error), 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleUploadArtifact = async () => {
    if (!selectedFile) return;
    if (selectedFile.size > 25 * 1024 * 1024) {
      showToast('File exceeds the 25 MB limit', 'error');
      return;
    }
    setUploadingFile(true);
    try {
      const lower = selectedFile.name.toLowerCase();
      const kind = lower.endsWith('.eml') || lower.endsWith('.msg') ? 'MAIL' : 'FILE';
      const created = await createArtifactSubmission(kind, selectedFile.name, fileContext, selectedFile);
      showToast(`Submitted: ${selectedFile.name}, case #${created.id}`);
      navigate('/submissions', { state: { openCaseId: created.id } });
    } catch (error) {
      showToast(submissionError(error), 'error');
    } finally {
      setUploadingFile(false);
    }
  };

  const handleCopyReportAddress = () => {
    navigator.clipboard?.writeText(config.report_address);
    showToast(`Copied ${config.report_address}`);
  };

  return (
    <Box
      sx={{
        display: 'grid',
        gridTemplateColumns: { xs: '1fr', md: '1.85fr 1fr' },
        gap: 2.5,
        alignItems: 'start',
      }}
    >
      {/* Left Column */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
        {/* Email & File Upload Card (Top part of Submit page) */}
        <Box className="glass-card" sx={{ p: 3 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.5 }}>
            <EmailOutlinedIcon sx={{ fontSize: 19, color: TOKENS.primary }} />
            <Typography sx={{ fontSize: '16px', fontWeight: 700 }}>
              Suspicious email or file
            </Typography>
          </Box>
          <Typography sx={{ fontSize: '13.5px', color: TOKENS.textMuted, mb: 2 }}>
            {config.virustotal_configured
              ? 'Submit an .eml email or file for static, YARA, and VirusTotal multi-engine scanning.'
              : 'Submit an .eml email or file for available static and YARA checks.'}
          </Typography>

          <input
            ref={artifactFileInputRef}
            type="file"
            hidden
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) setSelectedFile(f);
            }}
          />

          <Box
            onClick={() => artifactFileInputRef.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={(e) => {
              e.preventDefault();
              const f = e.dataTransfer.files?.[0];
              if (f) setSelectedFile(f);
            }}
            sx={{
              border: `1.5px dashed ${TOKENS.cardBorderHover}`,
              borderRadius: '12px', p: 2.5, textAlign: 'center',
              backgroundColor: TOKENS.cardSubtle,
              cursor: 'pointer', mb: 2,
              '&:hover': { borderColor: TOKENS.primary, backgroundColor: TOKENS.primarySoftBg },
            }}
          >
            <CloudUploadOutlinedIcon sx={{ fontSize: 28, color: TOKENS.primary, mb: 0.5 }} />
            <Typography sx={{ fontSize: '13.5px', fontWeight: 600, color: TOKENS.textPrimary }}>
              {selectedFile
                ? selectedFile.name
                : 'Click to browse or drag & drop a file or email (.eml)'}
            </Typography>
            <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted, mt: 0.25 }}>
              {selectedFile
                ? `${Math.max(1, Math.round(selectedFile.size / 1024))} KB ready for submission`
                : 'Maximum 25 MB · Original filename is preserved'}
            </Typography>
          </Box>

          {selectedFile && (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
              <TextField
                label="Context (optional)"
                multiline
                minRows={2}
                fullWidth
                value={fileContext}
                onChange={(e) => setFileContext(e.target.value)}
              />
              <Box sx={{ display: 'flex', justifyContent: 'flex-end', gap: 1 }}>
                <Button variant="outlined" onClick={() => setSelectedFile(null)}>
                  Clear
                </Button>
                <Button variant="contained" disabled={uploadingFile} onClick={handleUploadArtifact}>
                  Submit file
                </Button>
              </Box>
            </Box>
          )}
        </Box>

        {/* Main Indicators Card */}
        <Box className="glass-card" sx={{ p: 3 }}>
          <Typography sx={{ fontSize: '16px', fontWeight: 700, mb: 0.4 }}>
            Indicators
          </Typography>
          <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, mb: 2 }}>
            One per line, or comma / space separated. Defanged forms (hxxp://, [.]) are accepted.
          </Typography>

          <input
            ref={iocFileInputRef}
            type="file"
            accept=".txt,.csv,.json"
            hidden
            onChange={handleUploadIocList}
          />

          <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 1.5, mb: 2.25 }}>
            <Button
              variant="outlined"
              size="small"
              startIcon={<NoteAddOutlinedIcon sx={{ fontSize: 17 }} />}
              onClick={() => iocFileInputRef.current?.click()}
              sx={{
                color: TOKENS.primaryLink,
                borderColor: TOKENS.primaryBorder,
                borderRadius: '9px',
                px: 1.5,
                py: 0.65,
                fontSize: '13px',
              }}
            >
              Upload IOC list
            </Button>
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
              .txt / .csv / .json: indicators are added below for review, not submitted yet.
            </Typography>
          </Box>

          <TextField
            label="Indicators"
            multiline
            minRows={4}
            fullWidth
            value={indicatorsText}
            onChange={(e) => setIndicatorsText(e.target.value)}
            InputProps={{
              sx: {
                fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
                fontSize: '13px',
                lineHeight: 1.55,
              },
            }}
            sx={{ mb: 2 }}
          />

          {/* Parsed indicators preview */}
          {parsed.length > 0 && (
            <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.15, mb: 2 }}>
              {parsed.map((item) => (
                <Box
                  key={`${item.kind}-${item.refanged}`}
                  sx={{
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'space-between',
                    gap: 1.5,
                  }}
                >
                  <Typography
                    className="font-mono"
                    sx={{
                      fontSize: '13px',
                      color: TOKENS.textPrimary,
                      wordBreak: 'break-all',
                    }}
                  >
                    {item.refanged}
                  </Typography>
                  <TypeChip label={item.kind} uppercase={false} />
                </Box>
              ))}
            </Box>
          )}

          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 0.35 }}>
            {parsed.length} found{skippedCount > 0 ? ` · ${skippedCount} private or reserved indicator(s) skipped` : ''}
          </Typography>
          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 1.5 }}>
            Links to private or internal addresses are skipped, and wrapped links (SafeLinks,
            URLDefense) add their real target.
          </Typography>
          <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted, mb: 2 }}>
            Related indicators submitted together are correlated as one case. Keep unrelated
            artifacts in separate submissions.
          </Typography>

          <TextField
            label="Context (optional)"
            multiline
            minRows={3}
            fullWidth
            value={contextText}
            onChange={(e) => setContextText(e.target.value)}
            sx={{ mb: 2.5 }}
          />

          <Box sx={{ display: 'flex', justifyContent: 'flex-end' }}>
            <Button
              variant="contained"
              disabled={submitting || parsed.length === 0}
              onClick={handleSubmitIndicators}
              sx={{
                px: 3.75,
                py: 1,
                fontSize: '14px',
                fontWeight: 600,
                borderRadius: '10px',
              }}
            >
              Submit
            </Button>
          </Box>
        </Box>
      </Box>

      {/* Right Column */}
      <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
        {/* What to submit card */}
        <Box className="glass-card" sx={{ p: 2.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.5 }}>
            <InfoOutlinedIcon sx={{ fontSize: 19, color: TOKENS.textMuted }} />
            <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>
              What to submit
            </Typography>
          </Box>

          <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, lineHeight: 1.55, mb: 2 }}>
            Keep context brief and factual. Prefer original artifacts. Do not alter submitted
            content unless required by policy.
          </Typography>

          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25, mb: 2.25 }}>
            {[
              { icon: <DescriptionOutlinedIcon sx={{ fontSize: 17, color: TOKENS.textMuted }} />, text: 'Files and attachments' },
              { icon: <LinkRoundedIcon sx={{ fontSize: 17, color: TOKENS.textMuted }} />, text: 'Full URLs and bare domains' },
              { icon: <FingerprintRoundedIcon sx={{ fontSize: 17, color: TOKENS.textMuted }} />, text: 'Hashes and file indicators' },
              { icon: <PublicRoundedIcon sx={{ fontSize: 17, color: TOKENS.textMuted }} />, text: 'IP addresses' },
            ].map((row) => (
              <Box key={row.text} sx={{ display: 'flex', alignItems: 'center', gap: 1.25 }}>
                {row.icon}
                <Typography sx={{ fontSize: '13px', color: TOKENS.textPrimary }}>
                  {row.text}
                </Typography>
              </Box>
            ))}
          </Box>

          <Box sx={{ display: 'flex', flexDirection: 'column', gap: 0.75 }}>
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
              URL / domain: include full path if known
            </Typography>
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
              Hash: specify algorithm if known
            </Typography>
            <Typography sx={{ fontSize: '12.5px', color: TOKENS.textMuted }}>
              File: keep original filename
            </Typography>
          </Box>
        </Box>

        {/* Forward suspicious email card */}
        <Box className="glass-card" sx={{ p: 2.75 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 1.25 }}>
            <ContentCopyRoundedIcon sx={{ fontSize: 18, color: TOKENS.textMuted }} />
            <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>
              Forward suspicious email
            </Typography>
          </Box>

          <Typography sx={{ fontSize: '13px', color: TOKENS.textMuted, lineHeight: 1.5, mb: 2 }}>
            Alternative intake channel. Click to copy the reporting address.
          </Typography>

          <Button
            variant="outlined"
            fullWidth
            startIcon={<ContentCopyRoundedIcon sx={{ fontSize: 17 }} />}
            onClick={handleCopyReportAddress}
            sx={{
              py: 1,
              borderRadius: '10px',
              borderColor: TOKENS.primaryBorder,
              color: TOKENS.primaryLink,
              fontWeight: 600,
              fontSize: '13.5px',
              '&:hover': {
                backgroundColor: TOKENS.primarySoftBg,
                borderColor: TOKENS.primary,
              },
            }}
          >
            {config.report_address}
          </Button>
        </Box>
      </Box>
    </Box>
  );
};
