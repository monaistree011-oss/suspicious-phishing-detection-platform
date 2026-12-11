import React, { useState } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Box,
  Button,
  Typography,
} from '@mui/material';
import ExpandMoreRoundedIcon from '@mui/icons-material/ExpandMoreRounded';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import BoltRoundedIcon from '@mui/icons-material/BoltRounded';
import LayersOutlinedIcon from '@mui/icons-material/LayersOutlined';
import LockOutlinedIcon from '@mui/icons-material/LockOutlined';
import CodeRoundedIcon from '@mui/icons-material/CodeRounded';

interface DetectionFaqSectionProps {
  onNavigateDocs: () => void;
}

const CAPABILITIES = [
  {
    icon: <ShieldOutlinedIcon fontSize="small" />,
    title: 'Multimodal Fusion',
    metric: 'Text · URL · OCR · Vision',
    description:
      'Combines heuristic NLP rules, YARA signatures, multi-URL inspection, Tesseract OCR, and optional vision AI into one unified probability.',
  },
  {
    icon: <BoltRoundedIcon fontSize="small" />,
    title: 'Real-Time Local Pipeline',
    metric: 'Sub-second scoring',
    description:
      'Runs lexical spoofing, brand homoglyph, punycode, and script inspection locally in-memory even without external LLM keys.',
  },
  {
    icon: <LayersOutlinedIcon fontSize="small" />,
    title: 'Screenshot & Image OCR',
    metric: 'PNG · JPEG · WebP · GIF',
    description:
      'Extracts embedded text and URLs from suspicious login screenshots and inspects both text and destination links.',
  },
  {
    icon: <LockOutlinedIcon fontSize="small" />,
    title: 'Prompt-Injection Guarded',
    metric: 'Server-managed secrets',
    description:
      'Treats analyzed inputs as untrusted data and keeps all LLM provider secrets strictly server-side.',
  },
];

const FAQS = [
  {
    q: 'What types of content can the Multimodal Scanner inspect?',
    a: 'You can inspect suspicious emails, pasted text messages, SMS alerts, standalone URLs (with optional trusted-domain comparison), obfuscated PowerShell/JS scripts (analyzed statically, never executed), and screenshots containing login forms or embedded links.',
  },
  {
    q: 'How does Multimodal Fusion calculate the Threat Score?',
    a: 'Each active stage produces an independent risk signal: NLP/heuristics, URL reputation & homoglyph checks, Tesseract OCR extraction, and optional server Vision AI. Scores are blended with weighted fusion (alpha = 0.8) so high-confidence phishing cues across any modality surface clearly.',
  },
  {
    q: 'Does scanning work if no external LLM provider is configured?',
    a: 'Yes. Built-in Local Multimodal Fusion runs URL reputation, YARA signatures, script heuristics, Tesseract OCR, and threat intelligence matching automatically without requiring external AI keys.',
  },
  {
    q: 'How can I integrate detection via REST API?',
    a: 'Explore the REST endpoints in the API Reference for text, URL, screenshot OCR, and multimodal fusion workflows.',
  },
];

export const DetectionFaqSection: React.FC<DetectionFaqSectionProps> = ({
  onNavigateDocs,
}) => {
  const [expanded, setExpanded] = useState<number | false>(0);

  return (
    <Box sx={{ display: 'grid', gap: 2.5 }}>
      {/* Pipeline Capabilities Overview */}
      <Box className="glass-card" sx={{ p: { xs: 2, md: 3 }, borderRadius: 3 }}>
        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: 2,
            flexWrap: 'wrap',
            mb: 2,
          }}
        >
          <Box>
            <Typography variant="h6" fontWeight={700}>
              Pipeline Capabilities &amp; FAQ
            </Typography>
            <Typography variant="body2" color="text.secondary">
              Architecture overview for multimodal threat detection and evaluation workflows.
            </Typography>
          </Box>
          <Box sx={{ display: 'flex', gap: 1, flexWrap: 'wrap' }}>
            <Button
              size="small"
              variant="outlined"
              startIcon={<CodeRoundedIcon />}
              onClick={onNavigateDocs}
              sx={{ whiteSpace: 'nowrap' }}
            >
              API Reference
            </Button>
          </Box>
        </Box>

        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', sm: 'repeat(2, 1fr)', md: 'repeat(4, 1fr)' },
            gap: 1.5,
            mb: 2.5,
          }}
        >
          {CAPABILITIES.map((cap) => (
            <Box
              key={cap.title}
              sx={{
                p: 1.75,
                borderRadius: 2.5,
                border: '1px solid var(--g-card-border)',
                background: 'var(--g-card-subtle)',
                display: 'grid',
                gap: 0.75,
                alignContent: 'start',
              }}
            >
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, color: 'primary.main' }}>
                {cap.icon}
                <Typography variant="subtitle2" fontWeight={700} color="text.primary">
                  {cap.title}
                </Typography>
              </Box>
              <Typography variant="caption" color="primary.main" fontWeight={600}>
                {cap.metric}
              </Typography>
              <Typography variant="caption" color="text.secondary" sx={{ lineHeight: 1.5 }}>
                {cap.description}
              </Typography>
            </Box>
          ))}
        </Box>

        <Box sx={{ display: 'grid', gap: 1 }}>
          {FAQS.map((item, idx) => (
            <Accordion
              key={item.q}
              expanded={expanded === idx}
              onChange={(_, isOpen) => setExpanded(isOpen ? idx : false)}
              disableGutters
              elevation={0}
              sx={{
                borderRadius: '10px !important',
                border: '1px solid var(--g-card-border)',
                background: 'var(--g-card-subtle)',
                '&:before': { display: 'none' },
              }}
            >
              <AccordionSummary expandIcon={<ExpandMoreRoundedIcon />}>
                <Typography variant="body2" fontWeight={700}>
                  {item.q}
                </Typography>
              </AccordionSummary>
              <AccordionDetails sx={{ pt: 0 }}>
                <Typography variant="body2" color="text.secondary" sx={{ lineHeight: 1.6 }}>
                  {item.a}
                </Typography>
              </AccordionDetails>
            </Accordion>
          ))}
        </Box>
      </Box>
    </Box>
  );
};
