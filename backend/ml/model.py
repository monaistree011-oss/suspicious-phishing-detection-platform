"""
ML model training and prediction for phishing detection.
Uses RandomForest classifier with scikit-learn.
"""
import os
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

from .features import (
    extract_url_features, url_features_to_vector,
    extract_email_features, email_features_to_vector,
)

MODEL_DIR = os.path.join(os.path.dirname(__file__), 'saved')
URL_MODEL_PATH = os.path.join(MODEL_DIR, 'url_model.joblib')
EMAIL_MODEL_PATH = os.path.join(MODEL_DIR, 'email_model.joblib')
URL_MODEL_INFO_PATH = os.path.join(MODEL_DIR, 'url_model_info.joblib')
EMAIL_MODEL_INFO_PATH = os.path.join(MODEL_DIR, 'email_model_info.joblib')


# ─────────────────────── SAMPLE TRAINING DATA ───────────────────────

PHISHING_URLS = [
    "http://paypal-secure-login.tk/verify/account",
    "http://192.168.1.1/bank/login.php?session=abc",
    "http://amazon-security-alert.xyz/update/billing",
    "http://apple-id-verify.ml/account/suspended",
    "http://secure-ebay-login.ga/signin/confirm",
    "https://google-account-recovery.cf/verify",
    "http://microsoft-support-alert.gq/fix/virus",
    "http://paypa1-verify.com/account/suspended",
    "http://bit.ly/3xFakeLink",
    "http://secure.bank-login.tk/account",
    "http://facebook-support.xyz/verify-account",
    "http://netflix-billing.ml/update/payment",
    "http://account-verify-amazon.cf/update",
    "http://login.secure-paypal.tk/confirm",
    "http://bankofamerica-secure.gq/verify",
    "http://update-your-apple-id.xyz/verify",
    "http://signin-ebay.ga/confirm/account",
    "http://support.microsoft-alert.tk/fix",
    "http://amazon-gift-card.ml/claim",
    "http://paypal.account-verify.cf/login",
    "http://1nstagram-verify.com/account",
    "http://tw1tter-security.tk/confirm",
    "http://wellsfargo-secure.xyz/verify",
    "http://chase-bank-alert.ml/suspend",
    "http://citibank-secure-login.gq/verify",
]

SAFE_URLS = [
    "https://www.google.com",
    "https://github.com/user/repository",
    "https://stackoverflow.com/questions/1234",
    "https://www.amazon.com/products/electronics",
    "https://docs.python.org/3/library",
    "https://www.wikipedia.org/wiki/Python",
    "https://www.youtube.com/watch?v=abc123",
    "https://twitter.com/username",
    "https://www.facebook.com/profile",
    "https://linkedin.com/in/profile",
    "https://www.microsoft.com/en-us/windows",
    "https://apple.com/iphone",
    "https://www.reddit.com/r/programming",
    "https://medium.com/technology",
    "https://www.netflix.com/browse",
    "https://mail.google.com/mail",
    "https://drive.google.com/drive",
    "https://www.paypal.com/signin",
    "https://www.ebay.com/sch/i.html",
    "https://www.instagram.com/explore",
    "https://news.ycombinator.com",
    "https://www.cloudflare.com",
    "https://www.shopify.com",
    "https://www.stripe.com/docs",
    "https://www.twilio.com/docs",
]

PHISHING_EMAILS = [
    {"subject": "URGENT: Your account has been suspended!", "body": "Dear Customer, Your PayPal account has been suspended due to suspicious activity. Click here immediately to verify: http://paypal-secure.tk/verify. Act now or lose access!", "sender": "security@paypa1-support.tk"},
    {"subject": "You have won $1,000,000!", "body": "Congratulations! You have won our lottery prize! Send your bank account details and social security number to claim your $1,000,000 reward!", "sender": "winner@prize-claim.ml"},
    {"subject": "Action Required: Verify your bank account NOW", "body": "Dear user, We detected unusual activity on your bank account. Confirm your identity immediately: http://192.168.1.1/bank/verify?token=abc. WARNING: Failure to verify will result in account termination!", "sender": "alerts@bankofamerica-secure.tk"},
    {"subject": "Apple ID: Your account will be closed!", "body": "Your Apple ID has been compromised. Update your password immediately at http://apple-id-verify.xyz/update. If you do not verify within 24 hours, your account will be permanently deleted!", "sender": "noreply@apple-secure.cf"},
    {"subject": "FW: Microsoft Security Alert - Virus Detected!", "body": "Dear customer, Microsoft has detected a virus on your computer. Call our toll-free number 1-800-123-4567 immediately or click here: http://microsoft-support.gq/fix to remove the threat and protect your personal data!", "sender": "support@microsoft-alert.ga"},
    {"subject": "URGENT: Your Netflix payment failed!", "body": "Dear Netflix Customer, Your payment method has been declined. Update your billing information NOW at http://netflix-billing.ml/update or your account will be suspended immediately!", "sender": "billing@netflix-support.xyz"},
    {"subject": "Confirm your Amazon order - Action Required", "body": "Dear Customer, There is a problem with your Amazon order. Click here to confirm: http://amazon-verify.tk/order. Failure to confirm within 2 hours will result in cancellation and a $50 fee!", "sender": "orders@amazon-secure.cf"},
    {"subject": "Your PayPal account is limited!", "body": "We've limited your account. As you know, our main priority is the security of your account. We've noticed some unusual activity and need you to verify your information by clicking: http://paypal-secure-login.tk/verify", "sender": "service@paypal-secure.tk"},
]

SAFE_EMAILS = [
    {"subject": "Your order has shipped", "body": "Hi John, your order #12345 has shipped and will arrive by Friday. Track your package at amazon.com/track. Thank you for shopping with us!", "sender": "shipping@amazon.com"},
    {"subject": "Welcome to GitHub!", "body": "Hi there! Welcome to GitHub. Your account has been created successfully. Start by exploring repositories or creating your own. Visit github.com to get started.", "sender": "noreply@github.com"},
    {"subject": "Meeting reminder: Team standup tomorrow", "body": "Hi team, just a reminder about our daily standup meeting tomorrow at 10am. Please join via the usual Zoom link. See you there!", "sender": "manager@company.com"},
    {"subject": "Your monthly statement is ready", "body": "Dear John Smith, your monthly bank statement for November 2026 is now available. Log in to your account at chase.com to view it. This is an automated notification.", "sender": "statements@chase.com"},
    {"subject": "Password reset requested", "body": "We received a request to reset your password. If you made this request, click the link in this email. This link will expire in 24 hours. If you did not request this, please ignore this email.", "sender": "security@google.com"},
    {"subject": "Invoice #INV-2026-001 from Acme Corp", "body": "Dear Customer, please find attached invoice #INV-2026-001 for services rendered in October 2026. Total amount due: $500.00. Payment due by December 1, 2026. Thank you for your business.", "sender": "billing@acmecorp.com"},
    {"subject": "New comment on your post", "body": "Someone commented on your post: 'Great article! Really helpful.' View the full comment and reply at reddit.com. Thanks for being part of our community!", "sender": "noreply@reddit.com"},
    {"subject": "Your subscription renews in 7 days", "body": "Hi John, your Netflix subscription will automatically renew on December 5, 2026 for $15.99. No action is needed. To manage your subscription, visit netflix.com/account.", "sender": "info@netflix.com"},
]


# ─────────────────────── MODEL CLASS ───────────────────────

class PhishingDetector:
    def __init__(self):
        self.url_model = None
        self.email_model = None
        self.url_info = {}
        self.email_info = {}
        os.makedirs(MODEL_DIR, exist_ok=True)
        self._load_models()

    def _load_models(self):
        if os.path.exists(URL_MODEL_PATH):
            self.url_model = joblib.load(URL_MODEL_PATH)
            self.url_info = joblib.load(URL_MODEL_INFO_PATH) if os.path.exists(URL_MODEL_INFO_PATH) else {}
        if os.path.exists(EMAIL_MODEL_PATH):
            self.email_model = joblib.load(EMAIL_MODEL_PATH)
            self.email_info = joblib.load(EMAIL_MODEL_INFO_PATH) if os.path.exists(EMAIL_MODEL_INFO_PATH) else {}

    def train(self):
        """Train both URL and email models on sample data."""
        url_acc = self._train_url_model()
        email_acc = self._train_email_model()
        return {
            "url_accuracy": url_acc,
            "email_accuracy": email_acc,
            "message": f"Models trained successfully. URL accuracy: {url_acc:.1%}, Email accuracy: {email_acc:.1%}",
        }

    def _train_url_model(self):
        X, y = [], []
        for url in PHISHING_URLS:
            feats = extract_url_features(url)
            X.append(url_features_to_vector(feats))
            y.append(1)
        for url in SAFE_URLS:
            feats = extract_url_features(url)
            X.append(url_features_to_vector(feats))
            y.append(0)

        X, y = np.array(X), np.array(y)
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)

        model = Pipeline([
            ('scaler', StandardScaler()),
            ('clf', RandomForestClassifier(n_estimators=100, random_state=42, class_weight='balanced')),
        ])
        model.fit(X_train, y_train)
        acc = accuracy_score(y_test, model.predict(X_test))

        joblib.dump(model, URL_MODEL_PATH)
        info = {
            "algorithm": "Random Forest",
            "is_trained": True,
            "training_samples": len(X),
            "features": len(X[0]),
            "accuracy": acc,
        }
        joblib.dump(info, URL_MODEL_INFO_PATH)
        self.url_model = model
        self.url_info = info
        return acc

    def _train_email_model(self):
        X, y = [], []
        for email in PHISHING_EMAILS:
            feats = extract_email_features(email['subject'], email['body'], email.get('sender', ''))
            X.append(email_features_to_vector(feats))
            y.append(1)
        for email in SAFE_EMAILS:
            feats = extract_email_features(email['subject'], email['body'], email.get('sender', ''))
            X.append(email_features_to_vector(feats))
            y.append(0)

        X, y = np.array(X), np.array(y)
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

        model = Pipeline([
            ('scaler', StandardScaler()),
            ('clf', GradientBoostingClassifier(n_estimators=100, random_state=42)),
        ])
        model.fit(X_train, y_train)
        acc = accuracy_score(y_test, model.predict(X_test))

        joblib.dump(model, EMAIL_MODEL_PATH)
        info = {
            "algorithm": "Gradient Boosting",
            "is_trained": True,
            "training_samples": len(X),
            "features": len(X[0]),
            "accuracy": acc,
        }
        joblib.dump(info, EMAIL_MODEL_INFO_PATH)
        self.email_model = model
        self.email_info = info
        return acc

    def predict_url(self, url: str) -> dict:
        """Predict whether a URL is phishing."""
        features = extract_url_features(url)
        vector = np.array(url_features_to_vector(features)).reshape(1, -1)

        if self.url_model is None:
            # Fallback: heuristic rule-based detection
            return self._heuristic_url(url, features)

        proba = self.url_model.predict_proba(vector)[0]
        is_phishing = int(proba[1] >= 0.5)
        confidence = float(proba[1] if is_phishing else proba[0])

        return {
            "is_phishing": bool(is_phishing),
            "confidence": round(confidence, 4),
            "label": "PHISHING DETECTED" if is_phishing else "SAFE",
            "features": {k: (bool(v) if k.startswith('has_') or k in ('uses_https', 'is_shortened') else v)
                         for k, v in features.items()},
            "details": self._url_advice(features),
        }

    def predict_email(self, subject: str, body: str, sender: str = '') -> dict:
        """Predict whether an email is phishing."""
        features = extract_email_features(subject, body, sender)
        vector = np.array(email_features_to_vector(features)).reshape(1, -1)

        if self.email_model is None:
            return self._heuristic_email(features)

        proba = self.email_model.predict_proba(vector)[0]
        is_phishing = int(proba[1] >= 0.5)
        confidence = float(proba[1] if is_phishing else proba[0])

        return {
            "is_phishing": bool(is_phishing),
            "confidence": round(confidence, 4),
            "label": "PHISHING DETECTED" if is_phishing else "SAFE",
            "features": {k: (bool(v) if isinstance(v, int) and k.startswith('has_') else v)
                         for k, v in features.items()},
            "details": self._email_advice(features),
        }

    def _heuristic_url(self, url: str, features: dict) -> dict:
        """Rule-based fallback when model isn't trained."""
        score = 0
        if features['has_ip']: score += 3
        if features['has_suspicious_tld']: score += 3
        if features['has_phishing_keyword']: score += 2
        if features['has_at_symbol']: score += 2
        if not features['uses_https']: score += 1
        if features['is_shortened']: score += 2
        if features['hyphen_count'] > 2: score += 1
        if features['subdomain_count'] > 2: score += 1
        if features['url_length'] > 100: score += 1

        is_phishing = score >= 4
        confidence = min(0.5 + score * 0.07, 0.99) if is_phishing else max(0.5 - score * 0.07, 0.51)

        return {
            "is_phishing": is_phishing,
            "confidence": round(confidence, 4),
            "label": "PHISHING DETECTED" if is_phishing else "SAFE",
            "features": features,
            "details": self._url_advice(features) + " (Heuristic mode — train the model for better accuracy.)",
        }

    def _heuristic_email(self, features: dict) -> dict:
        score = features['urgency_count'] * 1.5 + features['phishing_phrase_count'] * 2 + \
                features['suspicious_url_count'] * 3 + features['ip_link_count'] * 3 + \
                features['has_urgent_subject'] * 2 + features['has_prize_subject'] * 2 + \
                features['has_suspicious_sender_tld'] * 3 + features['sender_domain_mismatch'] * 2 + \
                features['exclamation_count'] * 0.5

        is_phishing = score >= 5
        confidence = min(0.5 + score * 0.05, 0.99) if is_phishing else max(0.5 - score * 0.05, 0.51)

        return {
            "is_phishing": is_phishing,
            "confidence": round(confidence, 4),
            "label": "PHISHING DETECTED" if is_phishing else "SAFE",
            "features": features,
            "details": self._email_advice(features) + " (Heuristic mode — train the model for better accuracy.)",
        }

    def _url_advice(self, f: dict) -> str:
        tips = []
        if f['has_ip']: tips.append("uses an IP address instead of a domain name")
        if f['has_suspicious_tld']: tips.append("uses a suspicious top-level domain")
        if f['has_phishing_keyword']: tips.append("contains phishing-related keywords")
        if not f['uses_https']: tips.append("does not use HTTPS")
        if f['has_at_symbol']: tips.append("contains @ symbol (can redirect to different domain)")
        if f['is_shortened']: tips.append("uses a URL shortener")
        return "Red flags: " + ", ".join(tips) if tips else "No major red flags detected."

    def _email_advice(self, f: dict) -> str:
        tips = []
        if f['urgency_count'] > 1: tips.append("uses urgent/threatening language")
        if f['phishing_phrase_count'] > 1: tips.append("contains multiple phishing phrases")
        if f['suspicious_url_count'] > 0: tips.append("contains suspicious links")
        if f['has_prize_subject']: tips.append("claims you've won a prize")
        if f['sender_domain_mismatch']: tips.append("sender domain doesn't match the brand mentioned")
        if f['has_suspicious_sender_tld']: tips.append("sender uses a suspicious domain")
        return "Red flags: " + ", ".join(tips) if tips else "No major red flags detected."

    def get_url_model_info(self) -> dict:
        return {**self.url_info, "is_trained": self.url_model is not None}

    def get_email_model_info(self) -> dict:
        return {**self.email_info, "is_trained": self.email_model is not None}


# Singleton instance
_detector = None

def get_detector() -> PhishingDetector:
    global _detector
    if _detector is None:
        _detector = PhishingDetector()
    return _detector
