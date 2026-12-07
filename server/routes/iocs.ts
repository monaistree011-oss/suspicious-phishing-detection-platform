import { Router } from 'express';
import { requireCert, type AuthedRequest } from '../auth.ts';
import { broadcastEvent } from '../services/monitoring.ts';
import { store } from '../store.ts';
import type { ReportedIOCRecord } from '../types.ts';

export const iocsRouter = Router();

const VALID_KINDS = new Set<ReportedIOCRecord['kind']>([
  'url',
  'domain',
  'ip',
  'hash_md5',
  'hash_sha1',
  'hash_sha256',
  'filename',
  'email',
]);
const VALID_SEVERITIES = new Set<ReportedIOCRecord['severity']>(['low', 'medium', 'high', 'critical']);

function serializeIoc(row: ReportedIOCRecord) {
  return {
    id: row.id,
    kind: row.kind,
    value: row.value,
    threat_type: row.threat_type,
    severity: row.severity,
    confidence: row.confidence,
    created_at: row.created_at,
  };
}

function lookupIoc(kind: string, rawValue: string) {
  const value = rawValue.trim();
  const caseSensitive = kind === 'url' || kind === 'filename';
  const matches = store.reportedIOCs
    .filter((row) => {
      if (row.kind !== kind) return false;
      return caseSensitive ? row.value === value : row.value.toLowerCase() === value.toLowerCase();
    })
    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
    .slice(0, 50);

  return {
    kind,
    value,
    matches: matches.map(serializeIoc),
    note: 'Matches are analyst reports, not verified threat intelligence. No match does not mean safe.',
  };
}

iocsRouter.post('/api/iocs/check', requireCert, (req, res) => {
  const kind = String(req.body?.kind || '');
  const value = typeof req.body?.value === 'string' ? req.body.value.trim() : '';
  if (!VALID_KINDS.has(kind as ReportedIOCRecord['kind'])) {
    res.status(400).json({ detail: 'Invalid IOC kind' });
    return;
  }
  if (!value || value.length > 2048) {
    res.status(400).json({ detail: 'IOC value cannot be blank' });
    return;
  }
  res.json(lookupIoc(kind, value));
});

iocsRouter.post('/api/iocs/bulk', requireCert, (req, res) => {
  const items = Array.isArray(req.body?.items) ? req.body.items : [];
  if (!items.length || items.length > 100) {
    res.status(400).json({ detail: 'Provide between 1 and 100 items' });
    return;
  }
  const results = [];
  for (const item of items) {
    const kind = String(item?.kind || '');
    const value = typeof item?.value === 'string' ? item.value.trim() : '';
    if (!VALID_KINDS.has(kind as ReportedIOCRecord['kind']) || !value) {
      res.status(400).json({ detail: 'Each item requires a valid kind and non-blank value' });
      return;
    }
    results.push(lookupIoc(kind, value));
  }
  res.json(results);
});

iocsRouter.get('/api/iocs/stats', requireCert, (_req, res) => {
  const byKind: Record<string, number> = {};
  const bySeverity: Record<string, number> = {};
  for (const row of store.reportedIOCs) {
    byKind[row.kind] = (byKind[row.kind] || 0) + 1;
    bySeverity[row.severity] = (bySeverity[row.severity] || 0) + 1;
  }
  res.json({
    total: store.reportedIOCs.length,
    by_kind: byKind,
    by_severity: bySeverity,
  });
});

iocsRouter.get('/api/iocs', requireCert, (req, res) => {
  const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
  const kind = typeof req.query.kind === 'string' ? req.query.kind : '';
  const severity = typeof req.query.severity === 'string' ? req.query.severity : '';
  const limitRaw = Number(req.query.limit);
  const limit = Number.isInteger(limitRaw) && limitRaw >= 1 && limitRaw <= 200 ? limitRaw : 100;

  let rows = [...store.reportedIOCs];
  if (q) rows = rows.filter((r) => r.value.toLowerCase().includes(q));
  if (kind) rows = rows.filter((r) => r.kind === kind);
  if (severity) rows = rows.filter((r) => r.severity === severity);

  rows.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  res.json(rows.slice(0, limit).map(serializeIoc));
});

iocsRouter.post('/api/iocs', requireCert, (req: AuthedRequest, res) => {
  const kind = String(req.body?.kind || '');
  const value = typeof req.body?.value === 'string' ? req.body.value.trim() : '';
  const severity = String(req.body?.severity || 'medium');
  const threatType =
    typeof req.body?.threat_type === 'string' && req.body.threat_type.trim()
      ? req.body.threat_type.trim().slice(0, 120)
      : null;
  const confRaw = req.body?.confidence;
  const confidence =
    confRaw !== null && confRaw !== undefined && Number.isFinite(Number(confRaw))
      ? Math.max(0, Math.min(100, Math.round(Number(confRaw))))
      : null;

  if (!VALID_KINDS.has(kind as ReportedIOCRecord['kind'])) {
    res.status(400).json({ detail: 'Invalid IOC kind' });
    return;
  }
  if (!value || value.length > 2048) {
    res.status(400).json({ detail: 'IOC value cannot be blank' });
    return;
  }
  if (!VALID_SEVERITIES.has(severity as ReportedIOCRecord['severity'])) {
    res.status(400).json({ detail: 'Invalid severity' });
    return;
  }

  const row: ReportedIOCRecord = {
    id: store.nextIocId(),
    kind: kind as ReportedIOCRecord['kind'],
    value,
    threat_type: threatType,
    severity: severity as ReportedIOCRecord['severity'],
    confidence,
    reported_by: req.currentUser?.id ?? null,
    created_at: new Date().toISOString(),
  };
  store.reportedIOCs.push(row);
  broadcastEvent('alert', {
    id: `evt-ioc-${row.id}`,
    severity: row.severity,
    kind: row.kind,
    value: row.value,
    message: `IOC alert registered (${row.kind}): ${row.value} (${row.severity} severity)`,
    timestamp: row.created_at,
  });
  res.status(201).json(serializeIoc(row));
});
