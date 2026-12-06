import ipaddress
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse

HASH_RE = re.compile(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$")
URL_RE = re.compile(r"^https?://[^\s/$.?#].[^\s]*$", re.IGNORECASE)
DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(?:/[^\s]*)?$")
INTERNAL_HOST_RE = re.compile(r"^(localhost|.*\.local|.*\.internal|.*\.corp|.*\.lan)$", re.IGNORECASE)


@dataclass
class ParsedIndicatorItem:
    raw: str
    refanged: str
    kind: str  # url | ip | domain | hash
    unwrapped_from: Optional[str] = None


def refang_token(token: str) -> str:
    s = token.strip()
    s = re.sub(r"^hxxps://", "https://", s, flags=re.IGNORECASE)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.IGNORECASE)
    s = s.replace("[.]", ".").replace("(.)", ".")
    s = re.sub(r"\[dot\]", ".", s, flags=re.IGNORECASE)
    s = s.replace("[@]", "@")
    s = s.strip(" \"'<>(),;")
    return s


def unwrap_protected_url(url_str: str) -> tuple[str, Optional[str]]:
    try:
        parsed = urlparse(url_str)
        host = parsed.netloc.lower()
        if "safelinks.protection.outlook.com" in host:
            qs = parse_qs(parsed.query)
            if "url" in qs and qs["url"]:
                return unquote(qs["url"][0]), "SafeLinks"
        if "urldefense" in host:
            qs = parse_qs(parsed.query)
            if "u" in qs and qs["u"]:
                encoded = qs["u"][0].replace("-", "%").replace("_", "/")
                return unquote(encoded), "URLDefense"
            m = re.search(r"__([^_]+)__", url_str)
            if m:
                return m.group(1), "URLDefense"
    except Exception:
        pass
    return url_str, None


def is_private_or_internal(value: str, kind: str) -> bool:
    if kind == "ip":
        try:
            ip_obj = ipaddress.ip_address(value)
            return (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            )
        except ValueError:
            return True

    if kind in ("url", "domain"):
        host = urlparse(value).hostname if kind == "url" else value.split("/")[0]
        if not host:
            return True
        if INTERNAL_HOST_RE.match(host):
            return True
        try:
            ip_obj = ipaddress.ip_address(host)
            return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
        except ValueError:
            return False

    return False


def parse_indicators(raw_text: str) -> tuple[list[ParsedIndicatorItem], int]:
    tokens = [t.strip() for t in re.split(r"[\r\n,\s]+", raw_text or "") if t.strip()]
    seen: set[str] = set()
    items: list[ParsedIndicatorItem] = []
    skipped = 0

    for raw in tokens:
        refanged = refang_token(raw)
        if not refanged:
            continue

        unwrapped_from = None
        if refanged.lower().startswith(("http://", "https://")):
            unwrapped, unwrapped_from = unwrap_protected_url(refanged)
            refanged = refang_token(unwrapped)

        kind: Optional[str] = None
        if HASH_RE.match(refanged):
            kind = "hash"
        else:
            try:
                ipaddress.ip_address(refanged)
                kind = "ip"
            except ValueError:
                if URL_RE.match(refanged):
                    kind = "url"
                elif DOMAIN_RE.match(refanged):
                    if "/" in refanged:
                        kind = "url"
                        refanged = f"https://{refanged}"
                    else:
                        kind = "domain"

        if not kind:
            continue

        if is_private_or_internal(refanged, kind):
            skipped += 1
            continue

        key = f"{kind}:{refanged.lower()}"
        if key in seen:
            continue
        seen.add(key)
        items.append(
            ParsedIndicatorItem(
                raw=raw,
                refanged=refanged,
                kind=kind,
                unwrapped_from=unwrapped_from,
            )
        )

    return items, skipped
