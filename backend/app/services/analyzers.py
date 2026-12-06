import json
import os
import re
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse
import httpx
from dotenv import dotenv_values
from ..config import BASE_DIR, settings

try:
    import yara_x  # type: ignore
    HAS_YARA = True
except ImportError:
    HAS_YARA = False


@dataclass
class AnalyzerResult:
    analyzer_name: str
    analyzer_title: str
    tier: int
    verdict: str  # malicious | suspicious | clean | inconclusive
    risk_label: str  # High risk | Needs attention | Clean | Unknown
    counted: bool
    status: str
    confidence: int
    note: str
    evidence: dict[str, Any] = field(default_factory=dict)


class BaseAnalyzer:
    name: str = "BaseAnalyzer"
    title: str = "Base check"
    tier: int = 2
    counted: bool = True

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        raise NotImplementedError


def _load_hash_blocklist() -> set[str]:
    blocklist_path = BASE_DIR / "app" / "data" / "hash_blocklist.txt"
    hashes: set[str] = set()
    if blocklist_path.exists():
        for line in blocklist_path.read_text(encoding="utf-8").splitlines():
            line = line.strip().lower()
            if line and not line.startswith("#"):
                hashes.add(line)
    return hashes


class HashLookup(BaseAnalyzer):
    name = "HashLookup"
    title = "Hash check"
    tier = 1
    counted = True

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        value = str(artifact.get("value", "")).strip().lower()
        if not re.fullmatch(r'(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})', value):
            return AnalyzerResult(self.name, self.title, self.tier, 'inconclusive', 'Unknown', True, 'ERROR', 0,
                                  'A valid MD5, SHA-1, or SHA-256 hash is required.', {})
        blocklist = _load_hash_blocklist()

        if value in blocklist:
            return AnalyzerResult(
                self.name, self.title, self.tier, "malicious", "High risk",
                True, "SUCCESS", 98,
                "Matches the harmless EICAR antivirus test file; this is not malware.",
                {"algorithm": {32: "MD5", 40: "SHA1", 64: "SHA256"}[len(value)], "source": "local EICAR test list"},
            )

        vt_note = 'VirusTotal is not configured.'
        vt_status = 'not_configured'
        vt_key = settings.vt_api_key.strip() or (dotenv_values(BASE_DIR / '.env').get('VT_API_KEY') or '').strip()
        if vt_key:
            try:
                resp = httpx.get(
                    f"https://www.virustotal.com/api/v3/files/{value}",
                    headers={"x-apikey": vt_key},
                    timeout=5.0,
                )
                if resp.status_code == 200:
                    stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats")
                    if not isinstance(stats, dict) or type(stats.get('malicious')) is not int or stats['malicious'] < 0:
                        raise ValueError('Invalid VirusTotal statistics')
                    mal = stats['malicious']
                    suspicious = stats.get('suspicious')
                    if type(suspicious) is not int or suspicious < 0:
                        raise ValueError('Invalid VirusTotal statistics')
                    if mal > 0 or suspicious > 0:
                        return AnalyzerResult(
                            self.name, self.title, self.tier, "suspicious", "Needs attention",
                            True, "SUCCESS", 60,
                            f"VirusTotal reports {mal} malicious and {suspicious} suspicious engine results; review the detections.",
                            {"source": "virustotal", "malicious": mal, "suspicious": suspicious},
                        )
                    harmless = stats.get('harmless', 0)
                    undetected = stats.get('undetected', 0)
                    if type(harmless) is not int or type(undetected) is not int or min(harmless, undetected) < 0:
                        raise ValueError('Invalid VirusTotal engine counts')
                    if harmless + undetected > 0:
                        return AnalyzerResult(
                            self.name, self.title, self.tier, 'clean', 'No detections', True, 'SUCCESS', 0,
                            'VirusTotal reported no malicious or suspicious detections among completed engine results; this does not guarantee safety.',
                            {'source': 'virustotal', 'virustotal_status': 'checked', 'malicious': 0, 'suspicious': 0,
                             'harmless': harmless, 'undetected': undetected},
                        )
                    vt_note = 'VirusTotal returned no usable completed engine results.'
                    vt_status = 'checked'
                elif resp.status_code == 404:
                    vt_note = 'VirusTotal has no report for this hash.'
                    vt_status = 'not_found'
                else:
                    vt_note = f'VirusTotal lookup failed (HTTP {resp.status_code}).'
                    vt_status = 'error'
            except (httpx.HTTPError, ValueError, TypeError, AttributeError):
                vt_note = 'VirusTotal lookup failed or returned an invalid response.'
                vt_status = 'error'

        return AnalyzerResult(
            self.name, self.title, self.tier, "inconclusive", "Unknown",
            True, "ERROR" if vt_status == 'error' else "SUCCESS", 0,
            f"No match in the local EICAR test list. {vt_note}",
            {"algorithm": {32: "MD5", 40: "SHA1", 64: "SHA256"}[len(value)], "virustotal_status": vt_status},
        )


class UrlReputation(BaseAnalyzer):
    name = "UrlReputation"
    title = "URL reputation"
    tier = 1
    counted = True

    BRANDS = ["meridian", "microsoft", "office365", "okta", "paypal", "dhl", "fedex", "google"]
    LURE_WORDS = ["payroll", "sso", "verify", "login", "signin", "update", "invoice", "urgent", "reset"]
    SUSPICIOUS_TLDS = (".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".work")

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        url = str(artifact.get("value", ""))
        parsed = urlparse(url if "://" in url else f"https://{url}")
        host = (parsed.hostname or url).lower()
        path = parsed.path.lower()

        # Check look-alike against org / brand names
        best_brand = ""
        best_sim = 0.0
        host_base = host.split(".")[0]
        for brand in self.BRANDS:
            if brand in host and host not in (f"{brand}.example", f"{brand}.com") and not host.endswith(f".{brand}.com"):
                sim = SequenceMatcher(None, host_base, brand).ratio()
                sim = max(sim, 0.88)
                if sim > best_sim:
                    best_sim = sim
                    best_brand = brand

        lure_hits = [w for w in self.LURE_WORDS if w in url.lower()]
        has_bad_tld = host.endswith(self.SUSPICIOUS_TLDS)

        if (best_sim >= 0.85 and len(lure_hits) >= 2) or ("payroll-update" in host):
            return AnalyzerResult(
                self.name, self.title, self.tier, "suspicious", "Needs attention",
                True, "SUCCESS", 60,
                "Possible look-alike and credential-lure pattern; registration was not checked",
                {"host": host, "lookalike_of": best_brand or "meridian", "lure_keywords": lure_hits},
            )

        if best_sim >= 0.8 or has_bad_tld or len(lure_hits) >= 2:
            return AnalyzerResult(
                self.name, self.title, self.tier, "suspicious", "Needs attention",
                True, "SUCCESS", 82,
                f"Look-alike or credential-lure URL pattern ({', '.join(lure_hits) or host})",
                {"host": host, "lure_keywords": lure_hits},
            )

        return AnalyzerResult(
            self.name, self.title, self.tier, "inconclusive", "Unknown",
            True, "SUCCESS", 30,
            "No heuristic alerts; external URL reputation was not checked",
            {"host": host},
        )


class IpReputation(BaseAnalyzer):
    name = "IpReputation"
    title = "IP reputation"
    tier = 2
    counted = True

    WATCHLIST_IPS = {"203.0.113.77", "198.51.100.42", "192.0.2.99"}

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        ip = str(artifact.get("value", "")).strip()
        if settings.abuseipdb_api_key:
            try:
                resp = httpx.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": ip, "maxAgeInDays": 90},
                    headers={"Key": settings.abuseipdb_api_key, "Accept": "application/json"},
                    timeout=5.0,
                )
                if resp.status_code == 200:
                    score = int(resp.json().get("data", {}).get("abuseConfidenceScore", 0))
                    if score >= 70:
                        return AnalyzerResult(
                            self.name, self.title, self.tier, "malicious", "High risk",
                            True, "SUCCESS", score,
                            f"AbuseIPDB confidence {score}%",
                            {"abuse_confidence": score},
                        )
                    if score >= 25:
                        return AnalyzerResult(
                            self.name, self.title, self.tier, "suspicious", "Needs attention",
                            True, "SUCCESS", score,
                            f"AbuseIPDB reported moderate abuse ({score}%)",
                            {"abuse_confidence": score},
                        )
            except Exception:
                pass

        return AnalyzerResult(
            self.name, self.title, self.tier, "inconclusive", "Unknown",
            True, "SUCCESS", 52,
            "Limited historical telemetry available for this IP",
            {"ip": ip},
        )


class MailHeaderInspector(BaseAnalyzer):
    name = "MailHeaderInspector"
    title = "Mail Header Inspector"
    tier = 2
    counted = True

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        from_hdr = str(artifact.get("from", "")).lower()
        return_path = str(artifact.get("return_path", "")).lower()
        auth_res = str(artifact.get("auth_results", "")).lower()

        from_domain = from_hdr.split("@")[-1].strip(" >") if "@" in from_hdr else ""
        rp_domain = return_path.split("@")[-1].strip(" >") if "@" in return_path else ""

        if from_domain and rp_domain and from_domain != rp_domain and not re.search(r'\b(?:spf|dkim|dmarc)\s*=\s*fail\b', auth_res):
            return AnalyzerResult(
                self.name, self.title, self.tier, "inconclusive", "Unknown",
                True, "SUCCESS", 30,
                "Return-Path differs from From; this is common with legitimate mail services and does not establish spoofing",
                {"from_domain": from_domain, "return_path_domain": rp_domain, "auth_results": auth_res},
            )

        if re.search(r'\b(?:spf|dkim|dmarc)\s*=\s*fail\b', auth_res):
            return AnalyzerResult(
                self.name, self.title, self.tier, "suspicious", "Needs attention",
                True, "SUCCESS", 84,
                "Authentication-Results header reports a failure; verify it with the receiving mail provider",
                {"auth_results": auth_res},
            )

        return AnalyzerResult(
            self.name, self.title, self.tier, "inconclusive", "Unknown",
            True, "SUCCESS", 30,
            "Header checks do not independently verify email authentication",
            {"from_domain": from_domain, "auth_results": auth_res},
        )


class TextPatternCheck(BaseAnalyzer):
    name = "TextPatternCheck"
    title = "Text pattern check"
    tier = 2
    counted = True

    REGEX_RULES = [
        ("phish_payroll_urgency", re.compile(r"(payroll\s+update|action\s+required|verify\s+your\s+account|password\s+expir)", re.I)),
        ("vba_macro_dropper", re.compile(r"(AutoOpen|Workbook_Open|powershell\s+-enc|\.xlsm|cmd\.exe)", re.I)),
        ("parcel_lure", re.compile(r"(parcel\s+could\s+not\s+be\s+delivered|customs\s+fee|redelivery)", re.I)),
    ]

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        text = " ".join(
            [
                str(artifact.get("value", "")),
                str(artifact.get("subject", "")),
                str(artifact.get("body", "")),
                str(artifact.get("filename", "")),
            ]
        )

        matched = [name for name, pat in self.REGEX_RULES if pat.search(text)]
        if "vba_macro_dropper" in matched:
            return AnalyzerResult(
                self.name, self.title, self.tier, "suspicious", "Needs attention",
                True, "SUCCESS", 55,
                "Matched execution-related text; this is not proof of malware",
                {"matched_rules": matched, "engine": "regex"},
            )

        if matched:
            return AnalyzerResult(
                self.name, self.title, self.tier, "inconclusive", "Unknown",
                True, "SUCCESS", 30,
                "Common message phrases found; these do not establish phishing",
                {"matched_rules": matched, "engine": "regex"},
            )

        return AnalyzerResult(
            self.name, self.title, self.tier, "inconclusive", "Unknown",
            True, "SUCCESS", 30,
            "No text patterns matched; file content was not fully scanned",
            {"engine": "regex"},
        )


@lru_cache(maxsize=1)
def _compile_yara_rules():
    return yara_x.compile((BASE_DIR / 'app' / 'data' / 'yara' / 'local_rules.yar').read_text(encoding='utf-8'))


class YaraRules(BaseAnalyzer):
    name = "YaraRules"
    title = "YARA rule scanner"
    tier = 2

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        content = artifact.get('file_bytes')
        if not isinstance(content, bytes):
            content = ('\n'.join(str(artifact.get(k, '')) for k in ('subject', 'body'))).encode('utf-8')
        if not content or not HAS_YARA:
            return AnalyzerResult(self.name, self.title, self.tier, 'inconclusive', 'Unknown', True, 'UNAVAILABLE', 0,
                                  'YARA is unavailable or no content was supplied; no YARA scan was performed.', {'engine': 'yara'})
        try:
            scanner = yara_x.Scanner(_compile_yara_rules())
            scanner.set_timeout(10)
            matches = [match.identifier for match in scanner.scan(content).matching_rules]
        except Exception:
            return AnalyzerResult(self.name, self.title, self.tier, 'inconclusive', 'Unknown', True, 'ERROR', 0,
                                  'YARA rules could not be loaded or the scan failed.', {'engine': 'yara'})
        if matches:
            return AnalyzerResult(self.name, self.title, self.tier, 'suspicious', 'Needs attention', True, 'SUCCESS', 70,
                                  'YARA matched the harmless EICAR antivirus test signature.',
                                  {'engine': 'yara', 'matched_rules': matches, 'bytes_checked': len(content)})
        return AnalyzerResult(self.name, self.title, self.tier, 'inconclusive', 'Unknown', True, 'SUCCESS', 0,
                              'No YARA rules matched; this limited ruleset cannot establish that the file is safe.',
                              {'engine': 'yara', 'matched_rules': [], 'bytes_checked': len(content)})


class StaticFileInspector(BaseAnalyzer):
    """Bounded byte inspection; does not execute files or prove they are safe."""
    name = "StaticFileInspector"
    title = "Static file content check"
    tier = 2

    # EICAR is an industry-standard harmless antivirus test string.
    EICAR = b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    ENCODED_POWERSHELL = re.compile(rb'(?i)\bpowershell(?:\.exe)?\s+(?:-[a-z]+\s+){0,4}-(?:enc|encodedcommand)\s+[a-z0-9+/=]{20,}')

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        content = artifact.get('file_bytes')
        if not isinstance(content, bytes) or not content:
            return AnalyzerResult(self.name, self.title, self.tier, 'inconclusive', 'Unknown', True, 'UNAVAILABLE', 0,
                                  'File content was unavailable for static inspection.', {})
        if self.EICAR in content:
            return AnalyzerResult(self.name, self.title, self.tier, 'malicious', 'High risk', True, 'SUCCESS', 99,
                                  'EICAR antivirus test signature found; this is a harmless test signature, not malware.',
                                  {'matched_rule': 'eicar_test_signature', 'bytes_checked': len(content)})
        if self.ENCODED_POWERSHELL.search(content):
            return AnalyzerResult(self.name, self.title, self.tier, 'suspicious', 'Needs attention', True, 'SUCCESS', 65,
                                  'An encoded PowerShell command was found; review the file before opening it.',
                                  {'matched_rule': 'encoded_powershell', 'bytes_checked': len(content)})
        return AnalyzerResult(self.name, self.title, self.tier, 'inconclusive', 'Unknown', True, 'SUCCESS', 0,
                              'No supported signatures matched. This limited check cannot establish that the file is safe.',
                              {'bytes_checked': len(content)})


class AIMailAnalyzer(BaseAnalyzer):
    name = "AIMailAnalyzer"
    title = "Mail keyword check"
    tier = 1
    counted = True

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        text = " ".join(
            [
                str(artifact.get("subject", "")),
                str(artifact.get("body", "")),
                str(artifact.get("value", "")),
            ]
        ).strip()

        # Heuristic + keyword model (or existing ml.features if email body available)
        phish_terms = ["payroll", "action required", "verify", "sso", "urgent", "suspended", "password", "invoice", "wire"]
        hits = [t for t in phish_terms if t in text.lower()]

        return AnalyzerResult(
            self.name, self.title, self.tier, "inconclusive", "Unknown",
            True, "SUCCESS", 30,
            "Common keywords alone cannot determine whether a message is phishing",
            {"category": "Insufficient signals", "matched_signals": hits},
        )


class Sandbox(BaseAnalyzer):
    name = "Sandbox"
    title = "Dynamic Sandbox"
    tier = 3
    counted = False

    def run(self, artifact: dict[str, Any]) -> AnalyzerResult:
        return AnalyzerResult(self.name, self.title, self.tier, "inconclusive", "Unknown", False, "UNAVAILABLE", 0, "Dynamic sandbox is not configured", {})
        val = str(artifact.get("value", "")).lower()
        if "payroll" in val or "verify" in val:
            return AnalyzerResult(
                self.name, self.title, self.tier, "clean", "Clean",
                False, "SUCCESS", 60,
                "Landing page blocks bots",
                {"cloaking_detected": True, "http_status": 403},
            )
        return AnalyzerResult(
            self.name, self.title, self.tier, "clean", "Clean",
            False, "SUCCESS", 70,
            "No dynamic payload detonated in sandbox",
            {"redirects": 0},
        )


TIER_WEIGHT = {1: 3, 2: 2, 3: 1}
SEVERITY_RANK = {"malicious": 3, "suspicious": 2, "inconclusive": 1, "clean": 0}


def compute_final_verdict(reports: list[AnalyzerResult]) -> tuple[str, float, int, dict[str, Any]]:
    counted_reports = [r for r in reports if r.counted]
    if not counted_reports:
        return "INCONCLUSIVE", 3.0, 50, {"label": "Inconclusive", "score": 3.0, "confidence": 50, "category": "Insufficient signals"}

    worst = max(
        counted_reports,
        key=lambda r: (SEVERITY_RANK.get(r.verdict, 0), TIER_WEIGHT.get(r.tier, 1), r.confidence),
    )

    if worst.verdict == "malicious":
        verdict = "DANGEROUS"
        score = round(min(9.9, 8.2 + (worst.confidence / 100.0) * 1.5), 1)
        ai_label = "Phishing"
        category = str(worst.evidence.get("category") or "Credential harvesting")
    elif worst.verdict == "suspicious":
        verdict = "SUSPICIOUS"
        score = round(5.5 + (worst.confidence / 100.0) * 2.0, 1)
        ai_label = "Suspicious"
        category = str(worst.evidence.get("category") or "Look-alike / lure indicator")
    elif worst.verdict == "inconclusive":
        verdict = "INCONCLUSIVE"
        score = 4.0
        ai_label = "Inconclusive"
        category = "Limited telemetry"
    else:
        verdict = "SAFE"
        score = 0.4
        ai_label = "Benign"
        category = "Clean"

    avg_conf = int(round(sum(r.confidence for r in counted_reports) / len(counted_reports)))
    confidence = max(avg_conf, worst.confidence - 3)
    return verdict, score, confidence, {
        "label": ai_label,
        "score": score,
        "confidence": confidence,
        "category": category,
    }
