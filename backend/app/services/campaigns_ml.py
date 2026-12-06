from collections import defaultdict
from datetime import timedelta
from typing import Any
import numpy as np
from sklearn.decomposition import PCA
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.neighbors import NearestNeighbors
from sqlalchemy import func
from sqlalchemy.orm import Session
from ..models import Message


def compute_campaigns(db: Session, period_days: int = 15) -> dict[str, Any]:
    max_dt = db.query(func.max(Message.sent_at)).scalar()
    if not max_dt:
        return {
            "period_days": period_days,
            "total_messages": 0,
            "largest_campaign": {"name": "None", "count": 0},
            "peak_day": {"date_label": "-", "count": 0},
            "variance_explained_pct": 0,
            "cluster_counts": {"Safe": 0, "Unwanted": 0, "Suspicious": 0, "Dangerous": 0},
            "embedding_points": [],
            "near_known_bad": [],
            "novel_messages": [],
            "messages_per_day": [],
            "campaign_windows": [],
            "classification_mix": {
                "Safe": {"count": 0, "pct": 0},
                "Unwanted": {"count": 0, "pct": 0},
                "Suspicious": {"count": 0, "pct": 0},
                "Dangerous": {"count": 0, "pct": 0},
            },
        }

    window_start = max_dt - timedelta(days=period_days - 1)
    start_day = window_start.replace(hour=0, minute=0, second=0, microsecond=0)

    messages = (
        db.query(Message)
        .filter(Message.sent_at >= start_day, Message.sent_at <= max_dt)
        .order_by(Message.sent_at.asc(), Message.id.asc())
        .all()
    )

    total = len(messages)
    if total < 3:
        return {
            "period_days": period_days,
            "total_messages": total,
            "largest_campaign": {"name": "None", "count": 0},
            "peak_day": {"date_label": "-", "count": 0},
            "variance_explained_pct": 0,
            "cluster_counts": {"Safe": 0, "Unwanted": 0, "Suspicious": 0, "Dangerous": 0},
            "embedding_points": [],
            "near_known_bad": [],
            "novel_messages": [],
            "messages_per_day": [],
            "campaign_windows": [],
            "classification_mix": {
                "Safe": {"count": 0, "pct": 0},
                "Unwanted": {"count": 0, "pct": 0},
                "Suspicious": {"count": 0, "pct": 0},
                "Dangerous": {"count": 0, "pct": 0},
            },
        }

    corpus = [f"{m.subject} {m.sender} {m.body_text}" for m in messages]
    vectorizer = TfidfVectorizer(max_features=300, stop_words="english")
    tfidf_matrix = vectorizer.fit_transform(corpus).toarray()

    pca = PCA(n_components=2, random_state=42)
    coords = pca.fit_transform(tfidf_matrix)
    variance_explained_pct = int(round(float(np.sum(pca.explained_variance_ratio_)) * 100))
    variance_explained_pct = max(variance_explained_pct, 1)

    # Scale PCA coordinates cleanly into [-3.2, 2.8] x [-2.0, 1.6] for visual clarity
    xs = coords[:, 0]
    ys = coords[:, 1]
    if xs.max() > xs.min():
        xs = -3.1 + ((xs - xs.min()) / (xs.max() - xs.min())) * 5.8
    if ys.max() > ys.min():
        ys = -1.9 + ((ys - ys.min()) / (ys.max() - ys.min())) * 3.4

    # NearestNeighbors for "Near known bad" & "Novel"
    k = min(6, total)
    nn = NearestNeighbors(n_neighbors=k, metric="euclidean")
    nn.fit(tfidf_matrix)
    distances, indices = nn.kneighbors(tfidf_matrix)

    nearest_dists = distances[:, 1] if k > 1 else np.zeros(total)
    p95_dist = float(np.percentile(nearest_dists, 95)) if total > 1 else 999.0
    novel_cutoff = max_dt - timedelta(days=7)

    embedding_points = []
    near_known_bad = []
    novel_messages = []

    for idx, m in enumerate(messages):
        pt = {
            "id": m.id,
            "x": round(float(xs[idx]), 2),
            "y": round(float(ys[idx]), 2),
            "classification": m.classification,
            "subject": m.subject,
            "sender": m.sender,
            "date": m.sent_at.strftime("%Y-%m-%d"),
            "campaign_name": m.campaign_name,
        }
        embedding_points.append(pt)

        if k > 2 and m.classification != "Dangerous":
            neighbor_idxs = indices[idx][1:6]
            bad_neighbors = sum(1 for ni in neighbor_idxs if messages[ni].classification == "Dangerous")
            if bad_neighbors / len(neighbor_idxs) >= 0.6:
                near_known_bad.append(pt)

        if m.sent_at >= novel_cutoff and float(nearest_dists[idx]) > p95_dist:
            novel_messages.append(pt)

    # Daily series
    day_buckets: dict[str, dict[str, int]] = {}
    for offset in range(period_days):
        d = start_day + timedelta(days=offset)
        label = d.strftime("%-d %b") if hasattr(d, "strftime") else f"{d.day} {d.strftime('%b')}"
        # Cross-platform day formatting without leading zero
        label = f"{d.day} {d.strftime('%b')}"
        day_buckets[d.strftime("%Y-%m-%d")] = {"date_label": label, "other": 0, "dangerous": 0}

    for m in messages:
        key = m.sent_at.strftime("%Y-%m-%d")
        if key in day_buckets:
            if m.classification == "Dangerous":
                day_buckets[key]["dangerous"] += 1
            else:
                day_buckets[key]["other"] += 1

    messages_per_day = list(day_buckets.values())
    peak_entry = max(messages_per_day, key=lambda x: x["other"] + x["dangerous"])
    peak_count = peak_entry["other"] + peak_entry["dangerous"]

    # Cluster messages sharing source_ref into campaigns
    ref_groups: dict[str, list[Message]] = defaultdict(list)
    for m in messages:
        if m.source_ref:
            ref_groups[m.source_ref].append(m)

    campaign_windows = []
    for ref, grp in ref_groups.items():
        first_dt = min(g.sent_at for g in grp)
        last_dt = max(g.sent_at for g in grp)
        name = grp[0].campaign_name or ref
        start_offset = max(0, (first_dt.date() - start_day.date()).days)
        duration = max(1, (last_dt.date() - first_dt.date()).days + 1)
        campaign_windows.append(
            {
                "name": name,
                "start_date": first_dt.strftime("%Y-%m-%d"),
                "end_date": last_dt.strftime("%Y-%m-%d"),
                "start_label": f"{first_dt.day} {first_dt.strftime('%b')}",
                "end_label": f"{last_dt.day} {last_dt.strftime('%b')}",
                "start_offset_days": start_offset,
                "duration_days": duration,
                "message_count": len(grp),
            }
        )

    campaign_windows.sort(key=lambda c: c["message_count"], reverse=True)
    largest = (
        {"name": campaign_windows[0]["name"], "count": campaign_windows[0]["message_count"]}
        if campaign_windows
        else {"name": "None", "count": 0}
    )

    counts = {cls: sum(1 for m in messages if m.classification == cls) for cls in ("Safe", "Unwanted", "Suspicious", "Dangerous")}

    def pct(n: int) -> int:
        return int(round((n / total) * 100)) if total > 0 else 0

    # Cluster counts shown on Embedding map pills
    cluster_counts = {
        "Safe": counts["Safe"],
        "Unwanted": counts["Unwanted"],
        "Suspicious": counts["Suspicious"],
        "Dangerous": counts["Dangerous"],
    }

    return {
        "period_days": period_days,
        "total_messages": total,
        "largest_campaign": largest,
        "peak_day": {"date_label": peak_entry["date_label"], "count": peak_count},
        "variance_explained_pct": variance_explained_pct,
        "cluster_counts": cluster_counts,
        "embedding_points": embedding_points,
        "near_known_bad": near_known_bad[:10],
        "novel_messages": novel_messages[:10],
        "messages_per_day": messages_per_day,
        "campaign_windows": campaign_windows[:5],
        "classification_mix": {
            cls: {"count": counts[cls], "pct": pct(counts[cls])}
            for cls in ("Safe", "Unwanted", "Suspicious", "Dangerous")
        },
    }
