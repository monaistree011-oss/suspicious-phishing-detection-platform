import { store } from '../store.ts';
import type { AnalysisReportRecord, ArtifactRecord } from '../types.ts';
import {
  type AnalyzerResult,
  computeFinalVerdict,
  runAIMailAnalyzer,
  runHashLookup,
  runIpReputation,
  runMailHeaderInspector,
  runStaticFileInspector,
  runTextPatternCheck,
  runUrlReputation,
  runYaraRules,
} from './analyzers.ts';
import { broadcastEvent } from './monitoring.ts';

export async function runSubmissionAnalysis(
  submissionId: number,
  extraMeta: Record<string, unknown> = {}
): Promise<void> {
  const submission = store.submissions.find((s) => s.id === submissionId);
  if (!submission) return;

  submission.status = 'RUNNING';
  try {
    const artifacts = store.artifacts.filter((a) => a.submission_id === submissionId);
    const resultsWithArtifact: Array<{
      art: ArtifactRecord;
      kindLabel: string;
      val: string;
      res: AnalyzerResult;
    }> = [];

    for (const art of artifacts) {
      const payload: Record<string, unknown> = { value: art.value, ...extraMeta };
      let resList: AnalyzerResult[] = [];
      let kindLabel = 'File';

      if (art.kind === 'url' || art.kind === 'domain') {
        resList = [await runUrlReputation(payload)];
        kindLabel = 'URL';
      } else if (art.kind === 'hash') {
        resList = [await runHashLookup(payload)];
        kindLabel = 'Hash';
      } else if (art.kind === 'ip') {
        resList = [await runIpReputation(payload)];
        kindLabel = 'IP address';
      } else if (art.kind === 'email') {
        resList = [
          runAIMailAnalyzer(payload),
          runMailHeaderInspector(payload),
          runYaraRules(payload),
          runTextPatternCheck(payload),
        ];
        const urls = Array.isArray(extraMeta.urls) ? (extraMeta.urls as string[]) : [];
        for (const u of urls.slice(0, 2)) {
          resList.push(await runUrlReputation({ value: u }));
        }
        kindLabel = 'Email';
      } else {
        resList = [
          runStaticFileInspector(payload),
          runYaraRules(payload),
          runTextPatternCheck(payload),
          await runHashLookup({
            value: String(extraMeta.sha256 || ''),
            md5: extraMeta.md5,
            sha1: extraMeta.sha1,
            sha256: extraMeta.sha256,
          }),
        ];
        kindLabel = 'File';
      }

      for (const r of resList) {
        resultsWithArtifact.push({ art, kindLabel, val: art.value, res: r });
      }
    }

    const allResults = resultsWithArtifact.map((item) => item.res);
    let { verdict, score, confidence, aiSummary } = computeFinalVerdict(allResults);

    if (submission.type === 'FILE' && verdict === 'INCONCLUSIVE') {
      const checks = new Map(allResults.map((r) => [r.analyzer_name, r]));
      const hashCheck = checks.get('HashLookup');
      const localChecks = [
        checks.get('StaticFileInspector'),
        checks.get('YaraRules'),
        checks.get('TextPatternCheck'),
      ];
      const vtStatus = hashCheck?.evidence?.virustotal_status;
      const hashHasNoAlert = Boolean(
        hashCheck &&
          hashCheck.status === 'SUCCESS' &&
          ((hashCheck.verdict === 'clean' && vtStatus === 'checked') ||
            (hashCheck.verdict === 'inconclusive' &&
              (vtStatus === 'not_found' || vtStatus === 'not_configured')))
      );
      if (
        hashHasNoAlert &&
        localChecks.every((r) => r && r.status === 'SUCCESS') &&
        !allResults.some((r) => r.verdict === 'malicious' || r.verdict === 'suspicious')
      ) {
        verdict = 'SAFE';
        score = 0.0;
        confidence = 0;
        aiSummary = {
          label: 'No detections',
          score: 0.0,
          confidence: 0,
          category: 'No detections in available checks; not a guarantee of safety',
        };
      }
    }

    for (const item of resultsWithArtifact) {
      const report: AnalysisReportRecord = {
        id: store.nextReportId(),
        submission_id: submission.id,
        artifact_id: item.art.id,
        indicator_value: item.val,
        indicator_kind: item.kindLabel,
        analyzer_name: item.res.analyzer_name,
        analyzer_title: item.res.analyzer_title,
        tier: item.res.tier,
        verdict: item.res.verdict,
        risk_label: item.res.risk_label,
        counted: item.res.counted,
        status: item.res.status,
        confidence: item.res.confidence,
        note: item.res.note,
        evidence: item.res.evidence,
      };
      store.reports.push(report);
    }

    submission.status = 'DONE';
    submission.verdict = verdict;
    submission.score = score;
    submission.confidence = confidence;
    submission.tests_count = allResults.length;
    submission.ai_label = aiSummary.label;
    submission.ai_score = aiSummary.score;
    submission.ai_confidence = aiSummary.confidence;
    submission.ai_category = aiSummary.category;
    submission.raw_payload = {
      case_id: submission.id,
      type: submission.type,
      verdict,
      score,
      confidence,
      sources: { Verdict: aiSummary.label.toUpperCase() },
      indicators: artifacts.map((a) => a.value),
    };

    const evtType =
      verdict === 'DANGEROUS'
        ? 'blocked'
        : verdict === 'SUSPICIOUS'
          ? 'threat_detected'
          : submission.type === 'URL'
            ? 'url_analyzed'
            : submission.type === 'MAIL'
              ? 'email_analyzed'
              : 'detection';
    const severity =
      verdict === 'DANGEROUS'
        ? 'critical'
        : verdict === 'SUSPICIOUS'
          ? 'high'
          : 'low';
    broadcastEvent(evtType, {
      id: `evt-sub-${submission.id}`,
      caseId: submission.id,
      verdict,
      severity,
      confidenceScore: confidence,
      url: submission.type === 'URL' ? submission.artifact_display : undefined,
      message: `Case #${submission.id} (${submission.type}): ${submission.artifact_display} → ${verdict} (${allResults.length} checks)`,
      timestamp: new Date().toISOString(),
    });
  } catch {
    submission.status = 'FAILURE';
    submission.verdict = 'FAILURE';
  }
}
