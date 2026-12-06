import email
from email import policy
from email.message import EmailMessage
from typing import Any
import re


def parse_eml_bytes(raw_bytes: bytes, filename: str = "upload.eml") -> dict[str, Any]:
    """Extract headers, subject, sender, return-path, body text, and embedded URLs from .eml/.msg."""
    try:
        msg: EmailMessage = email.message_from_bytes(raw_bytes, policy=policy.default)
        subject = str(msg.get("Subject") or filename)
        from_hdr = str(msg.get("From") or "")
        return_path = str(msg.get("Return-Path") or "")
        auth_results = str(msg.get("Authentication-Results") or "")

        body_parts: list[str] = []
        attachments: list[str] = []

        if msg.is_multipart():
            for part in msg.walk():
                disp = part.get_content_disposition()
                if disp == "attachment":
                    att_name = part.get_filename()
                    if att_name:
                        attachments.append(att_name)
                    continue
                ctype = part.get_content_type()
                if ctype in ("text/plain", "text/html"):
                    try:
                        body_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True) or b""
                        body_parts.append(payload.decode("utf-8", errors="ignore"))
        else:
            try:
                content = msg.get_content()
                if isinstance(content, str):
                    body_parts.append(content)
            except Exception:
                body_parts.append(raw_bytes.decode("utf-8", errors="ignore"))

        body_text = "\n".join(body_parts)
        urls = list(dict.fromkeys(re.findall(r"https?://[^\s\"'<>]+", body_text, flags=re.IGNORECASE)))

        return {
            "subject": subject.strip() or filename,
            "from": from_hdr,
            "return_path": return_path,
            "auth_results": auth_results,
            "body": body_text,
            "urls": urls[:15],
            "attachments": attachments,
        }
    except Exception:
        text = raw_bytes.decode("utf-8", errors="ignore")
        urls = list(dict.fromkeys(re.findall(r"https?://[^\s\"'<>]+", text, flags=re.IGNORECASE)))
        return {
            "subject": filename,
            "from": "",
            "return_path": "",
            "auth_results": "",
            "body": text,
            "urls": urls[:15],
            "attachments": [],
        }
