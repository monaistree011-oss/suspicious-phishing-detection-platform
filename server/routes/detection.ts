import { Router } from 'express';
import { getCurrentUser } from '../auth.ts';
import {
  type AnalyzerResult,
  computeFinalVerdict,
  runAIMailAnalyzer,
  runTextPatternCheck,
  runUrlReputation,
  runYaraRules,
} from '../services/analyzers.ts';
import { parseIndicators } from '../services/iocParser.ts';
import { broadcastEvent } from '../services/monitoring.ts';

export const detectionRouter = Router();

const VALID_MODES = new Set(['text', 'sms', 'emails', 'urls', 'script', 'chat']);

detectionRouter.post('/api/detection/analyze', getCurrentUser, async (req, res) => {
  const mode = String(req.body?.mode || '');
  const text = typeof req.body?.text === 'string' ? req.body.text.trim() : '';

  if (!VALID_MODES.has(mode)) {
    res.status(400).json({ detail: 'Invalid detection mode' });
    return;
  }
  if (!text || text.length > 100000) {
    res.status(400).json({ detail: 'Enter text or a URL to analyze' });
    return;
  }

  let reports: AnalyzerResult[];
  let firstUrl = '';
  if (mode === 'urls') {
    const { items } = parseIndicators(text);
    const urls = items.filter((item) => item.kind === 'url' || item.kind === 'domain');
    if (!urls.length) {
      res.status(400).json({ detail: 'Enter at least one valid public URL or domain' });
      return;
    }
    if (urls.length > 100) {
      res.status(400).json({ detail: 'Enter no more than 100 URLs' });
      return;
    }
    firstUrl = urls[0]?.refanged || '';
    reports = await Promise.all(urls.map((item) => runUrlReputation({ value: item.refanged })));
  } else {
    reports = [
      runAIMailAnalyzer({ body: text, value: text }),
      runTextPatternCheck({ body: text, value: text }),
      runYaraRules({ body: text, value: text }),
    ];
  }

  const { verdict, score, confidence } = computeFinalVerdict(reports);
  const severity = verdict === 'DANGEROUS' ? 'critical' : verdict === 'SUSPICIOUS' ? 'high' : 'low';
  const eventType =
    verdict === 'DANGEROUS'
      ? 'blocked'
      : verdict === 'SUSPICIOUS'
        ? 'threat_detected'
        : mode === 'urls'
          ? 'url_analyzed'
          : mode === 'emails'
            ? 'email_analyzed'
            : 'detection';

  broadcastEvent(eventType, {
    id: `evt-detect-${Date.now()}`,
    mode,
    url: firstUrl || undefined,
    verdict,
    severity,
    confidenceScore: confidence,
    message:
      mode === 'urls'
        ? `URL detection (${verdict}): ${firstUrl || text.slice(0, 80)} (score ${score}/10)`
        : `${mode.toUpperCase()} heuristic scan completed (${verdict}, score ${score}/10)`,
    timestamp: new Date().toISOString(),
  });

  res.json({
    verdict,
    score,
    reports,
    note: 'Local heuristic checks only; these are not a trained multimodal model. Inconclusive does not mean safe.',
  });
});
