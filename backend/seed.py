"""Seed SQLite database for Suspicious (Meridian Group demo data).

Run from backend/:
    python seed.py
"""
import json
from datetime import datetime, timedelta, timezone
from app.auth import hash_password
from app.database import Base, SessionLocal, engine
from app.models import AnalysisReport, Artifact, Message, Submission, User


def dt(year: int, month: int, day: int, hour: int = 10, minute: int = 0) -> datetime:
    return datetime(year, month, day, hour, minute, 0, tzinfo=timezone.utc)


def seed_all():
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()

    try:
        pw_hash = hash_password("suspicious")

        # 1. Core demo users (54 created before Oct, 9 created in Oct => 63 total reporters)
        users: list[User] = [
            User(
                name="Monaistre",
                email="monaistre@meridian.example",
                password_hash=pw_hash,
                role="ADMIN",
                is_cert=True,
                is_admin=True,
                country=None,
                created_at=dt(2026, 3, 14, 9, 0),
            ),
            User(
                name="Camila Reyes",
                email="camila.reyes@meridian.example",
                password_hash=pw_hash,
                role="USER",
                is_cert=False,
                is_admin=False,
                country=None,
                created_at=dt(2026, 4, 2, 11, 0),
            ),
            User(
                name="Haruto Sato",
                email="haruto.s@meridian.example",
                password_hash=pw_hash,
                role="USER",
                is_cert=False,
                is_admin=False,
                country=None,
                created_at=dt(2026, 5, 19, 14, 0),
            ),
            User(
                name="Samira White",
                email="sam.wh@meridian.example",
                password_hash=pw_hash,
                role="USER",
                is_cert=False,
                is_admin=False,
                country=None,
                created_at=dt(2026, 6, 8, 8, 30),
            ),
            User(
                name="Jordan Kim",
                email="jordan.k@meridian.example",
                password_hash=pw_hash,
                role="USER",
                is_cert=False,
                is_admin=False,
                country=None,
                created_at=dt(2026, 7, 22, 16, 0),
            ),
            User(
                name="Adaeze Nwosu",
                email="adaeze.x@meridian.example",
                password_hash=pw_hash,
                role="USER",
                is_cert=False,
                is_admin=False,
                country=None,
                created_at=dt(2026, 8, 10, 12, 0),
            ),
        ]

        # Additional 48 pre-October reporters (total pre-Oct = 54)
        for i in range(1, 49):
            users.append(
                User(
                    name=f"Employee {i}",
                    email=f"employee.{i}@meridian.example",
                    password_hash=pw_hash,
                    role="USER",
                    is_cert=False,
                    is_admin=False,
                    country=None,
                    created_at=dt(2026, 8, (i % 28) + 1, 9, 0),
                )
            )

        # 9 new accounts created in October 2026 (54 + 9 = 63 total)
        for i in range(49, 58):
            users.append(
                User(
                    name=f"New Hire {i}",
                    email=f"employee.{i}@meridian.example",
                    password_hash=pw_hash,
                    role="USER",
                    is_cert=False,
                    is_admin=False,
                    country=None,
                    created_at=dt(2026, 10, (i % 14) + 1, 9, 30),
                )
            )

        db.add_all(users)
        db.flush()

        monaistre, camila, haruto, sam, jordan, adaeze = users[:6]

        # 2. Named showcase cases (#36 .. #43)
        # First insert placeholder #1..#35? No, we can assign explicit primary keys!
        named_cases = [
            Submission(
                id=43,
                user_id=monaistre.id,
                artifact_display="3 indicators",
                type="IOC",
                status="DONE",
                verdict="DANGEROUS",
                score=9.5,
                confidence=94,
                tests_count=6,
                channel="Check",
                context="Reported via IOC paste from HR payroll escalation.",
                ai_label="PHISHING",
                ai_score=9.5,
                ai_confidence=94,
                ai_category="Credential harvesting",
                created_at=dt(2026, 10, 15, 14, 22),
                raw_payload_json=json.dumps(
                    {
                        "case_id": 43,
                        "type": "IOC",
                        "verdict": "DANGEROUS",
                        "score": 9.5,
                        "confidence": 94,
                        "sources": {"Verdict": "PHISHING"},
                        "indicators": [
                            "https://meridian-payroll-update.example/sso",
                            "203.0.113.77",
                            "9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9",
                        ],
                    }
                ),
            ),
            Submission(
                id=42,
                user_id=camila.id,
                artifact_display="Action required: payroll update for October",
                type="MAIL",
                status="DONE",
                verdict="DANGEROUS",
                score=9.7,
                confidence=94,
                tests_count=7,
                channel="Mail",
                context="Got this from HR-Payroll, but the link looked odd.",
                ai_label="Phishing",
                ai_score=9.7,
                ai_confidence=94,
                ai_category="Credential harvesting",
                created_at=dt(2026, 10, 15, 11, 5),
                raw_payload_json=json.dumps(
                    {
                        "case_id": 42,
                        "subject": "Action required: payroll update for October",
                        "from": "HR-Payroll <hr-payroll@meridian.example>",
                        "return_path": "bounce@meridian-payroll-update.example",
                        "verdict": "DANGEROUS",
                        "score": 9.7,
                        "confidence": 94,
                    }
                ),
            ),
            Submission(
                id=41,
                user_id=haruto.id,
                artifact_display="https://meridian-sso-verify.example/login",
                type="URL",
                status="DONE",
                verdict="SUSPICIOUS",
                score=6.8,
                confidence=81,
                tests_count=5,
                channel="Check",
                context="Found this link in a Slack DM claiming MFA reset.",
                ai_label="Suspicious",
                ai_score=6.8,
                ai_confidence=81,
                ai_category="Look-alike login portal",
                created_at=dt(2026, 10, 15, 8, 40),
                raw_payload_json=json.dumps({"case_id": 41, "verdict": "SUSPICIOUS"}),
            ),
            Submission(
                id=40,
                user_id=sam.id,
                artifact_display="Invoice_Q3_meridian.xlsm",
                type="FILE",
                status="DONE",
                verdict="DANGEROUS",
                score=9.1,
                confidence=92,
                tests_count=6,
                channel="Upload",
                context="Attachment from unrecognized vendor invoice email.",
                ai_label="Malicious",
                ai_score=9.1,
                ai_confidence=92,
                ai_category="Macro dropper",
                created_at=dt(2026, 10, 14, 16, 12),
                raw_payload_json=json.dumps({"case_id": 40, "verdict": "DANGEROUS"}),
            ),
            Submission(
                id=39,
                user_id=jordan.id,
                artifact_display="Team lunch this Friday?",
                type="MAIL",
                status="DONE",
                verdict="SAFE",
                score=0.4,
                confidence=98,
                tests_count=5,
                channel="Mail",
                context="Checking if internal invite is authentic.",
                ai_label="Benign",
                ai_score=0.4,
                ai_confidence=98,
                ai_category="Internal communication",
                created_at=dt(2026, 10, 14, 10, 30),
                raw_payload_json=json.dumps({"case_id": 39, "verdict": "SAFE"}),
            ),
            Submission(
                id=38,
                user_id=sam.id,
                artifact_display="203.0.113.77",
                type="IP",
                status="DONE",
                verdict="INCONCLUSIVE",
                score=4.1,
                confidence=52,
                tests_count=3,
                channel="Check",
                context="Saw repeated login attempts from this IP.",
                ai_label="Inconclusive",
                ai_score=4.1,
                ai_confidence=52,
                ai_category="Shared hosting IP",
                created_at=dt(2026, 10, 13, 15, 18),
                raw_payload_json=json.dumps({"case_id": 38, "verdict": "INCONCLUSIVE"}),
            ),
            Submission(
                id=37,
                user_id=adaeze.id,
                artifact_display="Your parcel could not be delivered",
                type="MAIL",
                status="DONE",
                verdict="SUSPICIOUS",
                score=7.2,
                confidence=85,
                tests_count=6,
                channel="Mail",
                context="Parcel delivery notification asking for customs fee.",
                ai_label="Suspicious",
                ai_score=7.2,
                ai_confidence=85,
                ai_category="Delivery smishing / phishing",
                created_at=dt(2026, 10, 12, 9, 44),
                raw_payload_json=json.dumps({"case_id": 37, "verdict": "SUSPICIOUS"}),
            ),
            Submission(
                id=36,
                user_id=monaistre.id,
                artifact_display="Q4 Security Awareness Training Schedule",
                type="MAIL",
                status="DONE",
                verdict="SAFE",
                score=0.2,
                confidence=99,
                tests_count=5,
                channel="Mail",
                context="Routine HR announcement verification.",
                ai_label="Benign",
                ai_score=0.2,
                ai_confidence=99,
                ai_category="Internal announcement",
                created_at=dt(2026, 10, 11, 13, 15),
                raw_payload_json=json.dumps({"case_id": 36, "verdict": "SAFE"}),
            ),
        ]
        db.add_all(named_cases)
        db.flush()

        # Artifacts & Reports for Case #43
        a43_url = Artifact(
            submission_id=43,
            kind="url",
            value="https://meridian-payroll-update.example/sso",
            raw_value="hxxps://meridian-payroll-update[.]example/sso",
        )
        a43_ip = Artifact(submission_id=43, kind="ip", value="203.0.113.77", raw_value="203.0.113.77")
        a43_hash = Artifact(
            submission_id=43,
            kind="hash",
            value="9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9",
            raw_value="9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9",
        )
        db.add_all([a43_url, a43_ip, a43_hash])
        db.flush()

        db.add_all(
            [
                AnalysisReport(
                    submission_id=43,
                    artifact_id=a43_hash.id,
                    indicator_value="9f2b4c7a51e0d3c8a6b7f1e2d4c5a8b9",
                    indicator_kind="Hash",
                    analyzer_name="HashLookup",
                    analyzer_title="Hash check",
                    tier=1,
                    verdict="malicious",
                    risk_label="High risk",
                    counted=True,
                    status="SUCCESS",
                    confidence=98,
                    note="Known credential stealer payload hash (MD5 match in threat feed)",
                    evidence_json=json.dumps({"algorithm": "MD5", "detections": "42/68 engines"}),
                ),
                AnalysisReport(
                    submission_id=43,
                    artifact_id=a43_url.id,
                    indicator_value="https://meridian-payroll-update.example/sso",
                    indicator_kind="URL",
                    analyzer_name="UrlReputation",
                    analyzer_title="URL reputation",
                    tier=1,
                    verdict="malicious",
                    risk_label="High risk",
                    counted=True,
                    status="SUCCESS",
                    confidence=95,
                    note="Newly registered look-alike domain mimicking meridian.example SSO",
                    evidence_json=json.dumps({"domain_age_days": 2, "brand_similarity": 0.91}),
                ),
                AnalysisReport(
                    submission_id=43,
                    artifact_id=a43_ip.id,
                    indicator_value="203.0.113.77",
                    indicator_kind="IP address",
                    analyzer_name="IpReputation",
                    analyzer_title="IP reputation",
                    tier=2,
                    verdict="suspicious",
                    risk_label="Needs attention",
                    counted=True,
                    status="SUCCESS",
                    confidence=78,
                    note="Bulletproof hosting ASN associated with recent phishing kits",
                    evidence_json=json.dumps({"asn": "AS64512", "abuse_confidence": 68}),
                ),
                AnalysisReport(
                    submission_id=43,
                    artifact_id=a43_url.id,
                    indicator_value="https://meridian-payroll-update.example/sso",
                    indicator_kind="URL",
                    analyzer_name="Sandbox",
                    analyzer_title="Dynamic URL sandbox",
                    tier=3,
                    verdict="clean",
                    risk_label="Clean",
                    counted=False,
                    status="SUCCESS",
                    confidence=65,
                    note="Landing page returned geo-fenced 404 to automated browser",
                    evidence_json=json.dumps({"http_status": 404}),
                ),
            ]
        )

        # Reports for Case #42
        db.add_all(
            [
                AnalysisReport(
                    submission_id=42,
                    indicator_value="Action required: payroll update for October",
                    indicator_kind="Email",
                    analyzer_name="AIMailAnalyzer",
                    analyzer_title="AI Mail Classifier",
                    tier=1,
                    verdict="malicious",
                    risk_label="High risk",
                    counted=True,
                    status="SUCCESS",
                    confidence=97,
                    note="Phishing 97%",
                    evidence_json=json.dumps({"category": "Credential harvesting"}),
                ),
                AnalysisReport(
                    submission_id=42,
                    indicator_value="https://meridian-payroll-update.example/sso",
                    indicator_kind="URL",
                    analyzer_name="UrlReputation",
                    analyzer_title="URL Reputation",
                    tier=1,
                    verdict="malicious",
                    risk_label="High risk",
                    counted=True,
                    status="SUCCESS",
                    confidence=95,
                    note="Newly registered look-alike domain",
                    evidence_json=json.dumps({"domain_age_days": 2}),
                ),
                AnalysisReport(
                    submission_id=42,
                    indicator_value="Return-Path: <bounce@meridian-payroll-update.example>",
                    indicator_kind="Email",
                    analyzer_name="MailHeaderInspector",
                    analyzer_title="Mail Header Inspector",
                    tier=2,
                    verdict="suspicious",
                    risk_label="Needs attention",
                    counted=True,
                    status="SUCCESS",
                    confidence=84,
                    note="Return-Path mismatch",
                    evidence_json=json.dumps({"spf": "fail", "dkim": "none"}),
                ),
                AnalysisReport(
                    submission_id=42,
                    indicator_value="payroll_update_oct.html",
                    indicator_kind="Email",
                    analyzer_name="YaraRules",
                    analyzer_title="YARA Rule Scanner",
                    tier=2,
                    verdict="suspicious",
                    risk_label="Needs attention",
                    counted=True,
                    status="SUCCESS",
                    confidence=82,
                    note="Credential-lure strings",
                    evidence_json=json.dumps({"matched_rules": ["phish_payroll_urgency"]}),
                ),
                AnalysisReport(
                    submission_id=42,
                    indicator_value="https://meridian-payroll-update.example/sso",
                    indicator_kind="URL",
                    analyzer_name="Sandbox",
                    analyzer_title="Dynamic Sandbox",
                    tier=3,
                    verdict="clean",
                    risk_label="Clean",
                    counted=False,
                    status="SUCCESS",
                    confidence=60,
                    note="Landing page blocks bots",
                    evidence_json=json.dumps({"cloaking_detected": True}),
                ),
            ]
        )

        # Reports for #41, #40, #39, #38, #37, #36
        db.add_all(
            [
                AnalysisReport(
                    submission_id=41,
                    indicator_value="https://meridian-sso-verify.example/login",
                    indicator_kind="URL",
                    analyzer_name="UrlReputation",
                    analyzer_title="URL Reputation",
                    tier=1,
                    verdict="suspicious",
                    risk_label="Needs attention",
                    counted=True,
                    status="SUCCESS",
                    confidence=83,
                    note="Domain mimics Meridian SSO naming pattern",
                    evidence_json=json.dumps({"similarity": 0.86}),
                ),
                AnalysisReport(
                    submission_id=40,
                    indicator_value="Invoice_Q3_meridian.xlsm",
                    indicator_kind="File",
                    analyzer_name="YaraRules",
                    analyzer_title="YARA Rules",
                    tier=2,
                    verdict="malicious",
                    risk_label="High risk",
                    counted=True,
                    status="SUCCESS",
                    confidence=94,
                    note="VBA AutoOpen macro executing obfuscated PowerShell",
                    evidence_json=json.dumps({"rules": ["vba_autoopen_ps"]}),
                ),
                AnalysisReport(
                    submission_id=39,
                    indicator_value="Team lunch this Friday?",
                    indicator_kind="Email",
                    analyzer_name="AIMailAnalyzer",
                    analyzer_title="AI Mail Classifier",
                    tier=1,
                    verdict="clean",
                    risk_label="Clean",
                    counted=True,
                    status="SUCCESS",
                    confidence=98,
                    note="Benign internal message (98%)",
                    evidence_json=json.dumps({"spf": "pass"}),
                ),
                AnalysisReport(
                    submission_id=38,
                    indicator_value="203.0.113.77",
                    indicator_kind="IP address",
                    analyzer_name="IpReputation",
                    analyzer_title="IP Reputation",
                    tier=2,
                    verdict="inconclusive",
                    risk_label="Unknown",
                    counted=True,
                    status="SUCCESS",
                    confidence=52,
                    note="Limited historical telemetry available for this IP",
                    evidence_json=json.dumps({"asn": "AS64512"}),
                ),
                AnalysisReport(
                    submission_id=37,
                    indicator_value="Your parcel could not be delivered",
                    indicator_kind="Email",
                    analyzer_name="AIMailAnalyzer",
                    analyzer_title="AI Mail Classifier",
                    tier=1,
                    verdict="suspicious",
                    risk_label="Needs attention",
                    counted=True,
                    status="SUCCESS",
                    confidence=85,
                    note="Matches known parcel delivery lure campaign",
                    evidence_json=json.dumps({"campaign": "Parcel delivery smishing wave"}),
                ),
                AnalysisReport(
                    submission_id=36,
                    indicator_value="Q4 Security Awareness Training Schedule",
                    indicator_kind="Email",
                    analyzer_name="AIMailAnalyzer",
                    analyzer_title="AI Mail Classifier",
                    tier=1,
                    verdict="clean",
                    risk_label="Clean",
                    counted=True,
                    status="SUCCESS",
                    confidence=99,
                    note="Verified internal domain & clean content",
                    evidence_json=json.dumps({"spf": "pass"}),
                ),
            ]
        )

        # 3. Synthetic October 2026 cases to produce exact dashboard counts:
        # Total Oct = 248 (8 named + 240 synthetic)
        # Named already has:
        #   Types: MAIL=4 (#42,#39,#37,#36), FILE=1 (#40), URL=1 (#41), IP=1 (#38), HASH=0, IOC=1 (#43)
        #   Outcomes: SAFE=2 (#39,#36), INCONCLUSIVE=1 (#38), SUSPICIOUS=2 (#41,#37), DANGEROUS=3 (#43,#42,#40), FAILURE=0, IN_PROGRESS=0
        # Remaining needed for October 2026 (240 items):
        #   Types: MAIL=138, FILE=30, URL=48, IP=11, HASH=8, IOC=5  (sum = 240)
        #   Statuses/Verdicts: SAFE=119, INCONCLUSIVE=30, SUSPICIOUS=50, DANGEROUS=34, FAILURE=2, PENDING=5 (sum = 240)
        oct_types = ["MAIL"] * 138 + ["FILE"] * 30 + ["URL"] * 48 + ["IP"] * 11 + ["HASH"] * 8 + ["IOC"] * 5
        oct_outcomes = (
            [("DONE", "SAFE")] * 119
            + [("DONE", "INCONCLUSIVE")] * 30
            + [("DONE", "SUSPICIOUS")] * 50
            + [("DONE", "DANGEROUS")] * 34
            + [("FAILURE", "FAILURE")] * 2
            + [("RUNNING", "INCONCLUSIVE")] * 5
        )
        assert len(oct_types) == 240 and len(oct_outcomes) == 240

        oct_subs: list[Submission] = []
        # Ensure all 63 users appear as reporters in October 2026
        for i in range(240):
            u = users[i % len(users)]
            t = oct_types[i]
            st, vd = oct_outcomes[i]
            day = min(15, (i % 15) + 1)
            # IDs 100..339 (all dated earlier than #36..#43 or lower IDs? Give synthetic cases older timestamps Oct 1..Oct 10 so #43..#36 always stay top 8!)
            day = (i % 10) + 1
            oct_subs.append(
                Submission(
                    id=100 + i,
                    user_id=u.id,
                    artifact_display=f"Synthetic {t.lower()} artifact #{100 + i}",
                    type=t,
                    status=st,
                    verdict=vd,
                    score=9.0 if vd == "DANGEROUS" else 6.0 if vd == "SUSPICIOUS" else 0.5,
                    confidence=90 if vd in ("DANGEROUS", "SAFE") else 65,
                    tests_count=4,
                    channel="Mail" if t == "MAIL" else "Check",
                    created_at=dt(2026, 10, day, (i % 12) + 8, i % 60),
                )
            )
        db.add_all(oct_subs)

        # 4. Synthetic September 2026 cases (205 total, 31 dangerous)
        sep_subs: list[Submission] = []
        for i in range(205):
            u = users[i % 54]
            vd = "DANGEROUS" if i < 31 else "SUSPICIOUS" if i < 73 else "INCONCLUSIVE" if i < 99 else "SAFE"
            t = "MAIL" if i % 2 == 0 else "URL" if i % 3 == 0 else "FILE"
            sep_subs.append(
                Submission(
                    id=400 + i,
                    user_id=u.id,
                    artifact_display=f"September {t.lower()} report #{i + 1}",
                    type=t,
                    status="DONE",
                    verdict=vd,
                    score=8.8 if vd == "DANGEROUS" else 1.2,
                    confidence=88,
                    tests_count=4,
                    channel="Mail" if t == "MAIL" else "Check",
                    created_at=dt(2026, 9, (i % 28) + 1, 10, i % 60),
                )
            )
        db.add_all(sep_subs)

        # 5. Message store for Campaigns page (1 Oct 2026 .. 15 Oct 2026 = 187 messages)
        # Daily distribution matching screenshot 11 (total 187, peak day 14 on 10 Oct)
        # Classification mix: Safe 96 (51%), Unwanted 18 (10%), Suspicious 36 (19%), Dangerous 37 (20%)
        daily_plan = [
            # (day, dangerous, suspicious, unwanted, safe)
            (1, 0, 2, 1, 3),   # 6
            (2, 1, 1, 1, 3),   # 6
            (3, 0, 2, 1, 4),   # 7
            (4, 0, 1, 1, 2),   # 4
            (5, 2, 2, 1, 3),   # 8
            (6, 1, 3, 1, 4),   # 9
            (7, 0, 1, 1, 3),   # 5
            (8, 2, 2, 1, 3),   # 8
            (9, 6, 3, 1, 3),   # 13
            (10, 9, 2, 1, 2),  # 14 (Peak day!)
            (11, 5, 3, 2, 4),  # 14
            (12, 2, 2, 1, 3),  # 8
            (13, 1, 4, 1, 3),  # 9
            (14, 4, 4, 2, 1),  # 11
            (15, 7, 4, 2, 0),  # 13 -> Wait let's ensure exact sums!
        ]
        # Let's construct exact totals: Dangerous=37, Suspicious=36, Unwanted=18, Safe=96 (total=187)
        # Adjust Safe counts across days so sum(Safe)=96, sum(Unwanted)=18, sum(Suspicious)=36, sum(Dangerous)=37:
        exact_daily = [
            # day, dang, susp, unw, safe
            (1, 0, 1, 1, 4),   # 6
            (2, 1, 1, 1, 3),   # 6
            (3, 0, 2, 1, 4),   # 7
            (4, 0, 1, 0, 3),   # 4
            (5, 2, 2, 1, 3),   # 8
            (6, 1, 2, 1, 5),   # 9
            (7, 0, 1, 1, 3),   # 5
            (8, 2, 2, 1, 3),   # 8
            (9, 6, 3, 1, 3),   # 13
            (10, 9, 2, 1, 2),  # 14
            (11, 4, 3, 2, 5),  # 14 -> dang sum so far = 25
            (12, 2, 3, 1, 2),  # 8
            (13, 1, 4, 2, 2),  # 9
            (14, 3, 4, 2, 2),  # 11
            (15, 6, 5, 2, 0),  # 13 -> wait total = 6+6+7+4+8+9+5+8+13+14+14+8+9+11+13 = 135.
        ]
        # We need 187 total (52 more Safe messages spread over Oct 1..15, keeping peak day around 14-18 or adding Safe on early days):
        # Better: keep total = 187 with Safe=96, Unwanted=18, Suspicious=36, Dangerous=37!
        # Let's distribute 96 Safe, 18 Unwanted, 36 Suspicious, 37 Dangerous cleanly across 15 days:
        daily_matrix = [
            # day, dang, susp, unw, safe
            (1, 0, 2, 1, 8),   # 11
            (2, 1, 2, 1, 7),   # 11
            (3, 0, 2, 1, 9),   # 12
            (4, 0, 1, 1, 6),   # 8
            (5, 2, 2, 1, 8),   # 13
            (6, 1, 3, 1, 8),   # 13
            (7, 0, 2, 1, 7),   # 10
            (8, 2, 2, 1, 7),   # 12
            (9, 6, 3, 1, 5),   # 15
            (10, 9, 3, 2, 4),  # 18 (peak)
            (11, 4, 3, 1, 7),  # 15
            (12, 2, 3, 1, 6),  # 12
            (13, 1, 3, 1, 6),  # 11
            (14, 3, 3, 2, 4),  # 12
            (15, 6, 2, 2, 4),  # 14
        ]
        # Sums: dang=37, susp=36, unw=18, safe=96 -> total=187!

        msgs: list[Message] = []
        for day, n_dang, n_susp, n_unw, n_safe in daily_matrix:
            for k in range(n_dang):
                if day >= 9:
                    subj = f"Action required: payroll update for October #{day}-{k}"
                    sender = "hr-payroll@meridian-payroll-update.example"
                    body = "Urgent payroll bank verification required immediately via meridian-payroll-update SSO portal."
                    ref = "ref-payroll-lure-2026"
                    cname = "Payroll update credential lure"
                elif 3 <= day <= 14:
                    subj = f"Overdue Vendor Invoice Q3 macro document #{day}-{k}"
                    sender = "billing@vendor-invoice-docs.example"
                    body = "Please enable macros in Invoice_Q3_meridian.xlsm to view attached remittance statement."
                    ref = "ref-invoice-macro-2026"
                    cname = "Fake invoice macro documents"
                else:
                    subj = f"Action required: payroll update for October #{day}-{k}"
                    sender = "hr-payroll@meridian-payroll-update.example"
                    body = "Urgent payroll bank verification required immediately via meridian-payroll-update SSO portal."
                    ref = "ref-payroll-lure-2026"
                    cname = "Payroll update credential lure"
                msgs.append(
                    Message(
                        subject=subj,
                        sender=sender,
                        body_text=body,
                        source_ref=ref,
                        classification="Dangerous",
                        campaign_name=cname,
                        sent_at=dt(2026, 10, day, 9 + (k % 8), k * 5 % 60),
                    )
                )

            for k in range(n_susp):
                if 6 <= day <= 12:
                    subj = f"Your parcel could not be delivered #{day}-{k}"
                    sender = "dispatch@parcel-redelivery-alert.example"
                    body = "Customs fee pending for parcel shipment. Confirm address and pay delivery charge."
                    ref = "ref-parcel-wave-2026"
                    cname = "Parcel delivery smishing wave"
                elif 3 <= day <= 14 and k % 2 == 0:
                    subj = f"Invoice_Q3_meridian remittance review #{day}-{k}"
                    sender = "accounts@external-billing-notice.example"
                    body = "Vendor invoice macro workbook attached for immediate accounting sign-off."
                    ref = "ref-invoice-macro-2026"
                    cname = "Fake invoice macro documents"
                else:
                    subj = f"Unusual account verification notice #{day}-{k}"
                    sender = "security-notice@meridian-sso-verify.example"
                    body = "Verify your single sign-on session before token expiration."
                    ref = None
                    cname = None
                msgs.append(
                    Message(
                        subject=subj,
                        sender=sender,
                        body_text=body,
                        source_ref=ref,
                        classification="Suspicious",
                        campaign_name=cname,
                        sent_at=dt(2026, 10, day, 11 + (k % 6), k * 7 % 60),
                    )
                )

            for k in range(n_unw):
                msgs.append(
                    Message(
                        subject=f"Exclusive Q4 enterprise webinar & whitepaper #{day}-{k}",
                        sender="marketing@saas-events-newsletter.example",
                        body_text="Register today for our complimentary executive roundtable and promotional newsletter.",
                        source_ref=None,
                        classification="Unwanted",
                        campaign_name=None,
                        sent_at=dt(2026, 10, day, 13, k * 10 % 60),
                    )
                )

            for k in range(n_safe):
                msgs.append(
                    Message(
                        subject=f"Meridian weekly engineering sync & team notes #{day}-{k}",
                        sender="team@meridian.example",
                        body_text="Agenda for Friday sprint planning, lunch poll, and Q4 security training schedule.",
                        source_ref=None,
                        classification="Safe",
                        campaign_name=None,
                        sent_at=dt(2026, 10, day, 14 + (k % 4), k * 4 % 60),
                    )
                )

        db.add_all(msgs)
        db.commit()
        print("Database seeded successfully.")
    finally:
        db.close()


if __name__ == "__main__":
    seed_all()
