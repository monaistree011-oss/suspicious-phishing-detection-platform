import calendar
from datetime import datetime, timezone
from typing import Any
from sqlalchemy.orm import Session
from ..models import Submission, User


def _month_bounds(year: int, month: int) -> tuple[datetime, datetime]:
    last_day = calendar.monthrange(year, month)[1]
    start = datetime(year, month, 1, 0, 0, 0, tzinfo=timezone.utc)
    end = datetime(year, month, last_day, 23, 59, 59, tzinfo=timezone.utc)
    return start, end


def _prev_month(year: int, month: int) -> tuple[int, int]:
    if month == 1:
        return year - 1, 12
    return year, month - 1


def compute_dashboard(db: Session, year: int, month: int, scope: str, current_user: User) -> dict[str, Any]:
    start, end = _month_bounds(year, month)
    prev_y, prev_m = _prev_month(year, month)
    p_start, p_end = _month_bounds(prev_y, prev_m)

    query = db.query(Submission).filter(Submission.created_at >= start, Submission.created_at <= end)
    prev_query = db.query(Submission).filter(Submission.created_at >= p_start, Submission.created_at <= p_end)

    if scope != "Overall" and current_user.country:
        country_users = [u.id for u in db.query(User).filter(User.country == scope).all()]
        query = query.filter(Submission.user_id.in_(country_users or [-1]))
        prev_query = prev_query.filter(Submission.user_id.in_(country_users or [-1]))

    rows = query.all()
    prev_rows = prev_query.all()

    reports_total = len(rows)
    prev_reports_total = len(prev_rows)
    reports_delta = reports_total - prev_reports_total
    reports_delta_pct = (
        int(round((reports_delta / prev_reports_total) * 100)) if prev_reports_total > 0 else 0
    )

    # Weekly sparkline buckets (weeks 1-4+)
    week_counts = [0, 0, 0, 0]
    for r in rows:
        day = r.created_at.day
        idx = min(3, (day - 1) // 8)
        week_counts[idx] += 1
    weekly_sparkline = [{"week": f"W{i + 1}", "count": c} for i, c in enumerate(week_counts)]

    in_progress = sum(1 for r in rows if r.status in ("PENDING", "RUNNING"))
    completed = [r for r in rows if r.status in ("DONE", "FAILURE")]

    safe_c = sum(1 for r in completed if r.status == "DONE" and r.verdict == "SAFE")
    inc_c = sum(1 for r in completed if r.status == "DONE" and r.verdict == "INCONCLUSIVE")
    susp_c = sum(1 for r in completed if r.status == "DONE" and r.verdict == "SUSPICIOUS")
    dang_c = sum(1 for r in completed if r.status == "DONE" and r.verdict == "DANGEROUS")
    fail_c = sum(1 for r in completed if r.status == "FAILURE" or r.verdict == "FAILURE")

    total_verdict = safe_c + inc_c + susp_c + dang_c + fail_c

    def pct(n: int) -> int:
        return int(round((n / total_verdict) * 100)) if total_verdict > 0 else 0

    prev_dang = sum(1 for r in prev_rows if r.status == "DONE" and r.verdict == "DANGEROUS")
    dang_delta = dang_c - prev_dang
    dang_delta_pct = int(round((dang_delta / prev_dang) * 100)) if prev_dang > 0 else 0

    reporter_ids = {r.user_id for r in rows}
    new_accounts = (
        db.query(User)
        .filter(User.created_at >= start, User.created_at <= end)
        .count()
    )

    emails_c = sum(1 for r in rows if r.type == "MAIL")
    files_c = sum(1 for r in rows if r.type == "FILE")
    urls_c = sum(1 for r in rows if r.type == "URL")
    ips_c = sum(1 for r in rows if r.type == "IP")
    hashes_c = sum(1 for r in rows if r.type == "HASH")
    ioc_c = sum(1 for r in rows if r.type == "IOC")

    return {
        "month": month,
        "year": year,
        "month_label": calendar.month_name[month],
        "scope": scope,
        "has_country": bool(current_user.country),
        "reports_total": reports_total,
        "prev_reports_total": prev_reports_total,
        "reports_delta": reports_delta,
        "reports_delta_pct": reports_delta_pct,
        "weekly_sparkline": weekly_sparkline,
        "dangerous_total": dang_c,
        "dangerous_pct_of_verdict": pct(dang_c),
        "prev_dangerous_total": prev_dang,
        "dangerous_delta": dang_delta,
        "dangerous_delta_pct": dang_delta_pct,
        "reporters_total": len(reporter_ids),
        "new_accounts_month": new_accounts,
        "outcomes_total_with_verdict": total_verdict,
        "outcomes": {
            "safe": {"count": safe_c, "pct": pct(safe_c)},
            "inconclusive": {"count": inc_c, "pct": pct(inc_c)},
            "suspicious": {"count": susp_c, "pct": pct(susp_c)},
            "dangerous": {"count": dang_c, "pct": pct(dang_c)},
            "failure": {"count": fail_c, "pct": pct(fail_c)},
        },
        "in_progress": in_progress,
        "reported_breakdown": {
            "emails": emails_c,
            "files": files_c,
            "urls": urls_c,
            "ips": ips_c,
            "hashes": hashes_c,
            "ioc_groups": ioc_c,
        },
    }
