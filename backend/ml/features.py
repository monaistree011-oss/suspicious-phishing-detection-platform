"""
Feature extraction for URL and email phishing detection.
"""
import re
import math
from urllib.parse import urlparse


# ─────────────────────────── URL FEATURES ───────────────────────────

def extract_url_features(url: str) -> dict:
    """Extract 20+ features from a URL for ML classification."""
    try:
        parsed = urlparse(url if url.startswith(('http://', 'https://')) else 'http://' + url)
    except Exception:
        parsed = urlparse('')

    domain = parsed.netloc or ''
    path = parsed.path or ''
    query = parsed.query or ''
    full_url = url

    # Basic length features
    url_length = len(full_url)
    domain_length = len(domain)
    path_length = len(path)

    # Character counts
    dot_count = full_url.count('.')
    hyphen_count = domain.count('-')
    at_count = full_url.count('@')
    slash_count = full_url.count('/')
    question_count = full_url.count('?')
    eq_count = full_url.count('=')
    amp_count = full_url.count('&')
    digit_count = sum(c.isdigit() for c in full_url)
    special_char_count = len(re.findall(r'[^a-zA-Z0-9]', full_url))

    # Suspicious patterns
    has_ip = bool(re.match(r'https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', full_url))
    has_at_symbol = '@' in full_url
    has_double_slash = '//' in path
    has_prefix_suffix = '-' in domain.split('.')[0] if domain else False

    # Subdomain depth
    subdomain_count = len(domain.split('.')) - 2 if len(domain.split('.')) > 2 else 0

    # Suspicious TLDs
    suspicious_tlds = {'.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click', '.loan', '.work'}
    has_suspicious_tld = any(full_url.lower().endswith(t) or ('.' + t.lstrip('.') + '/') in full_url.lower()
                              for t in suspicious_tlds)

    # Suspicious keywords in URL
    phishing_keywords = ['secure', 'account', 'update', 'confirm', 'login', 'verify',
                         'paypal', 'bank', 'password', 'signin', 'ebay', 'amazon', 'apple']
    has_phishing_keyword = any(kw in full_url.lower() for kw in phishing_keywords)

    # HTTPS check
    uses_https = full_url.startswith('https://')

    # URL entropy (randomness measure)
    entropy = _entropy(full_url)

    # Shortener domains
    shorteners = {'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'is.gd', 'buff.ly',
                  'adf.ly', 'bit.do', 'mcaf.ee', 'q.gs', 'po.st', 'bc.vc'}
    is_shortened = any(s in domain.lower() for s in shorteners)

    # Query params count
    query_param_count = len(query.split('&')) if query else 0

    return {
        "url_length": url_length,
        "domain_length": domain_length,
        "path_length": path_length,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "at_count": at_count,
        "slash_count": slash_count,
        "question_count": question_count,
        "eq_count": eq_count,
        "amp_count": amp_count,
        "digit_count": digit_count,
        "special_char_count": special_char_count,
        "subdomain_count": subdomain_count,
        "query_param_count": query_param_count,
        "entropy": round(entropy, 3),
        "has_ip": int(has_ip),
        "has_at_symbol": int(has_at_symbol),
        "has_double_slash": int(has_double_slash),
        "has_prefix_suffix": int(has_prefix_suffix),
        "has_suspicious_tld": int(has_suspicious_tld),
        "has_phishing_keyword": int(has_phishing_keyword),
        "uses_https": int(uses_https),
        "is_shortened": int(is_shortened),
    }


def url_features_to_vector(features: dict) -> list:
    """Convert feature dict to ordered numeric vector for ML."""
    keys = [
        "url_length", "domain_length", "path_length", "dot_count", "hyphen_count",
        "at_count", "slash_count", "question_count", "eq_count", "amp_count",
        "digit_count", "special_char_count", "subdomain_count", "query_param_count",
        "entropy", "has_ip", "has_at_symbol", "has_double_slash", "has_prefix_suffix",
        "has_suspicious_tld", "has_phishing_keyword", "uses_https", "is_shortened",
    ]
    return [features.get(k, 0) for k in keys]


# ─────────────────────────── EMAIL FEATURES ───────────────────────────

def extract_email_features(subject: str, body: str, sender: str = '') -> dict:
    """Extract features from email content for phishing detection."""
    combined = f"{subject} {body}".lower()
    subject_lower = subject.lower()
    sender_lower = sender.lower()

    # Urgency / scare language
    urgency_words = ['urgent', 'immediately', 'asap', 'expires', 'suspend', 'terminated',
                     'limited time', 'act now', 'immediately', 'deadline', 'warning',
                     'verify now', 'confirm now', 'click now', 'respond immediately']
    urgency_count = sum(1 for w in urgency_words if w in combined)

    # Phishing trigger phrases
    phishing_phrases = ['click here', 'click the link', 'verify your', 'confirm your',
                        'update your', 'account suspended', 'unusual activity',
                        'security alert', 'you have won', 'congratulations', 'prize',
                        'bank account', 'password reset', 'social security',
                        'credit card', 'wire transfer', 'western union', 'gift card']
    phishing_phrase_count = sum(1 for p in phishing_phrases if p in combined)

    # URL count in body
    url_count = len(re.findall(r'http[s]?://\S+', body))

    # Suspicious URLs in body
    suspicious_tld_pattern = r'http[s]?://\S+\.(tk|ml|ga|cf|gq|xyz|top|click|loan)\S*'
    suspicious_url_count = len(re.findall(suspicious_tld_pattern, body, re.IGNORECASE))

    # IP address links
    ip_link_count = len(re.findall(r'http[s]?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', body))

    # HTML tags (common in phishing)
    html_tag_count = len(re.findall(r'<[a-z]+[^>]*>', body, re.IGNORECASE))

    # Uppercase ratio
    alpha_chars = [c for c in subject if c.isalpha()]
    uppercase_ratio = sum(1 for c in alpha_chars if c.isupper()) / max(len(alpha_chars), 1)

    # Punctuation abuse
    exclamation_count = body.count('!') + subject.count('!')
    dollar_count = body.count('$')

    # Subject red flags
    has_re_fw_spam = any(p in subject_lower for p in ['re:', 'fw:', 'fwd:'])
    has_prize_subject = any(w in subject_lower for w in ['won', 'winner', 'congratulations', 'prize', 'free'])
    has_urgent_subject = any(w in subject_lower for w in ['urgent', 'important', 'action required', 'suspended', 'verify'])

    # Sender red flags
    has_suspicious_sender_tld = any(t in sender_lower for t in ['.tk', '.ml', '.ga', '.xyz', '.top'])
    sender_domain_mismatch = _check_sender_mismatch(sender, body)

    # Body length
    body_length = len(body)

    # Word count
    word_count = len(body.split())

    # Greeting check (legitimate emails use real names)
    has_generic_greeting = bool(re.search(r'\b(dear customer|dear user|dear member|hello customer)\b', combined))

    return {
        "urgency_count": urgency_count,
        "phishing_phrase_count": phishing_phrase_count,
        "url_count": url_count,
        "suspicious_url_count": suspicious_url_count,
        "ip_link_count": ip_link_count,
        "html_tag_count": html_tag_count,
        "uppercase_ratio": round(uppercase_ratio, 3),
        "exclamation_count": exclamation_count,
        "dollar_count": dollar_count,
        "body_length": body_length,
        "word_count": word_count,
        "has_re_fw_spam": int(has_re_fw_spam),
        "has_prize_subject": int(has_prize_subject),
        "has_urgent_subject": int(has_urgent_subject),
        "has_suspicious_sender_tld": int(has_suspicious_sender_tld),
        "sender_domain_mismatch": int(sender_domain_mismatch),
        "has_generic_greeting": int(has_generic_greeting),
    }


def email_features_to_vector(features: dict) -> list:
    keys = [
        "urgency_count", "phishing_phrase_count", "url_count", "suspicious_url_count",
        "ip_link_count", "html_tag_count", "uppercase_ratio", "exclamation_count",
        "dollar_count", "body_length", "word_count", "has_re_fw_spam",
        "has_prize_subject", "has_urgent_subject", "has_suspicious_sender_tld",
        "sender_domain_mismatch", "has_generic_greeting",
    ]
    return [features.get(k, 0) for k in keys]


# ─────────────────────────── HELPERS ───────────────────────────

def _entropy(text: str) -> float:
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    n = len(text)
    return -sum((f / n) * math.log2(f / n) for f in freq.values())


def _check_sender_mismatch(sender: str, body: str) -> bool:
    """Check if the sender domain doesn't match brands mentioned in body."""
    brand_domains = {
        'paypal': 'paypal.com', 'amazon': 'amazon.com', 'apple': 'apple.com',
        'google': 'google.com', 'microsoft': 'microsoft.com', 'ebay': 'ebay.com',
        'netflix': 'netflix.com', 'facebook': 'facebook.com', 'instagram': 'instagram.com',
    }
    body_lower = body.lower()
    sender_lower = sender.lower()
    for brand, domain in brand_domains.items():
        if brand in body_lower and domain not in sender_lower and sender_lower:
            return True
    return False
