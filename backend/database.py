"""
Simple in-memory database for scan history and stats.
In production, replace with SQLite/PostgreSQL via SQLAlchemy.
"""
import threading
from typing import List, Dict, Any
from datetime import datetime

_lock = threading.Lock()
_history: List[Dict[str, Any]] = []
_id_counter = 0


def add_history(item: Dict[str, Any]) -> None:
    global _id_counter
    with _lock:
        _id_counter += 1
        _history.append({"id": _id_counter, **item})
        # Keep only last 500 entries
        if len(_history) > 500:
            _history.pop(0)


def get_history(limit: int = 20) -> List[Dict[str, Any]]:
    with _lock:
        # Return most recent first
        items = list(reversed(_history[-limit:]))
        return items


def get_stats() -> Dict[str, Any]:
    with _lock:
        total = len(_history)
        phishing = sum(1 for h in _history if h.get("is_phishing"))
        safe = total - phishing
        url_scans = sum(1 for h in _history if h.get("type") == "url")
        email_scans = sum(1 for h in _history if h.get("type") == "email")
        rate = round((phishing / total * 100), 1) if total > 0 else 0.0
        return {
            "total_scans": total,
            "phishing_count": phishing,
            "safe_count": safe,
            "phishing_rate": rate,
            "url_scans": url_scans,
            "email_scans": email_scans,
        }
