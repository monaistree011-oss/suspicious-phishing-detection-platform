import json
import logging
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from ..database import SessionLocal
from ..models import AnalysisReport, Artifact, Submission
from .analyzers import (
    AIMailAnalyzer,
    AnalyzerResult,
    HashLookup,
    IpReputation,
    MailHeaderInspector,
    Sandbox,
    StaticFileInspector,
    TextPatternCheck,
    UrlReputation,
    YaraRules,
    compute_final_verdict,
)

executor = ThreadPoolExecutor(max_workers=4)
logger = logging.getLogger(__name__)


def run_submission_analysis_sync(submission_id: int, extra_meta: dict[str, Any] | None = None) -> None:
    db = SessionLocal()
    try:
        submission = db.query(Submission).filter(Submission.id == submission_id).first()
        if not submission:
            return

        submission.status = "RUNNING"
        db.commit()

        artifacts = db.query(Artifact).filter(Artifact.submission_id == submission_id).all()
        results_with_artifact: list[tuple[Artifact | None, str, str, AnalyzerResult]] = []

        url_rep = UrlReputation()
        hash_lookup = HashLookup()
        ip_rep = IpReputation()
        yara_rules = YaraRules()
        text_patterns = TextPatternCheck()
        ai_mail = AIMailAnalyzer()
        header_insp = MailHeaderInspector()
        sandbox = Sandbox()
        static_file = StaticFileInspector()

        meta = extra_meta or {}

        for art in artifacts:
            payload = {"value": art.value, **meta}
            if art.kind in ("url", "domain"):
                res_list = [url_rep.run(payload)]
                kind_label = "URL"
            elif art.kind == "hash":
                res_list = [hash_lookup.run(payload)]
                kind_label = "Hash"
            elif art.kind == "ip":
                res_list = [ip_rep.run(payload)]
                kind_label = "IP address"
            elif art.kind == "email":
                res_list = [
                    ai_mail.run(payload),
                    header_insp.run(payload),
                    yara_rules.run(payload),
                    text_patterns.run(payload),
                ]
                for u in meta.get("urls", [])[:2]:
                    res_list.append(url_rep.run({"value": u}))
                kind_label = "Email"
            else:
                res_list = [static_file.run(payload), yara_rules.run(payload), text_patterns.run(payload), hash_lookup.run({"value": meta.get("sha256", "")})]
                kind_label = "File"

            for r in res_list:
                results_with_artifact.append((art, kind_label, art.value, r))

        all_results = [item[3] for item in results_with_artifact]
        verdict, score, confidence, ai_summary = compute_final_verdict(all_results)
        if submission.type == 'FILE' and verdict == 'INCONCLUSIVE':
            checks = {r.analyzer_name: r for r in all_results}
            hash_check = checks.get('HashLookup')
            local_checks = [checks.get('StaticFileInspector'), checks.get('YaraRules'), checks.get('TextPatternCheck')]
            vt_status = hash_check.evidence.get('virustotal_status') if hash_check else None
            hash_has_no_alert = bool(hash_check and hash_check.status == 'SUCCESS' and (
                (hash_check.verdict == 'clean' and vt_status == 'checked')
                or (hash_check.verdict == 'inconclusive' and vt_status in ('not_found', 'not_configured'))
            ))
            if (hash_has_no_alert
                    and all(r and r.status == 'SUCCESS' for r in local_checks)
                    and not any(r.verdict in ('malicious', 'suspicious') for r in all_results)):
                verdict, score, confidence = 'SAFE', 0.0, 0
                ai_summary = {'label': 'No detections', 'score': 0.0, 'confidence': 0,
                              'category': 'No detections in available checks; not a guarantee of safety'}

        for art, kind_label, val, res in results_with_artifact:
            db.add(
                AnalysisReport(
                    submission_id=submission.id,
                    artifact_id=art.id if art else None,
                    indicator_value=val,
                    indicator_kind=kind_label,
                    analyzer_name=res.analyzer_name,
                    analyzer_title=res.analyzer_title,
                    tier=res.tier,
                    verdict=res.verdict,
                    risk_label=res.risk_label,
                    counted=res.counted,
                    status=res.status,
                    confidence=res.confidence,
                    note=res.note,
                    evidence_json=json.dumps(res.evidence),
                )
            )

        submission.status = "DONE"
        submission.verdict = verdict
        submission.score = score
        submission.confidence = confidence
        submission.tests_count = len(all_results)
        submission.ai_label = ai_summary["label"]
        submission.ai_score = ai_summary["score"]
        submission.ai_confidence = ai_summary["confidence"]
        submission.ai_category = ai_summary["category"]
        submission.raw_payload_json = json.dumps(
            {
                "case_id": submission.id,
                "type": submission.type,
                "verdict": verdict,
                "score": score,
                "confidence": confidence,
                "sources": {"Verdict": ai_summary["label"].upper()},
                "indicators": [a.value for a in artifacts],
            }
        )
        db.commit()
    except Exception:
        logger.exception("Submission analysis failed for case %s", submission_id)
        db.rollback()
        submission = db.query(Submission).filter(Submission.id == submission_id).first()
        if submission:
            submission.status = "FAILURE"
            submission.verdict = "FAILURE"
            db.commit()
    finally:
        db.close()


def enqueue_submission_analysis(submission_id: int, extra_meta: dict[str, Any] | None = None) -> None:
    executor.submit(run_submission_analysis_sync, submission_id, extra_meta)
