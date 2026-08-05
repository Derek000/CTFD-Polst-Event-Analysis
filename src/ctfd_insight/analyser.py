#!/usr/bin/env python3
"""
CTFd Insight
================================

Reads a CTFd MySQL/MariaDB .sql dump OFFLINE and produces:
  * report.html           - self-contained HTML report with embedded charts
  * report.md             - Markdown report
  * charts/*.png          - reusable charts
  * csv/*.csv             - sanitised analytics tables
  * summary.json          - machine-readable summary

Security:
  * Does NOT export flag submissions, passwords, secrets, emails, IP addresses,
    tokens, connection strings or config values.
  * Only reads selected analytics-safe tables/columns.
  * Designed to run without network access.

Example:
    python -m ctfd_insight ctfd-backup.sql -o ctfd-analysis

Optional:
    python -m ctfd_insight ctfd-backup.sql -o ctfd-analysis --event-name "Example CTF 2027"

Dependencies:
    Python 3.10+
    pandas
    matplotlib
"""

from __future__ import annotations

import argparse
import base64
import collections
import dataclasses
import datetime as dt
import html
import io
import json
import math
import os
import re
import statistics
import sys
from pathlib import Path
from typing import Any, Iterable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import matplotlib.pyplot as plt
import pandas as pd


VERSION = "1.1.0"

# Only these tables are parsed. This is deliberate to reduce accidental
# exposure of secrets contained in a complete CTFd SQL backup.
SAFE_TABLES = {
    "challenges",
    "dynamic_challenge",
    "submissions",
    "solves",
    "hints",
    "unlocks",
    "teams",
    "users",
    "tags",
    "topics",
    "challenge_topics",
    "ratings",
    "awards",
}

SENSITIVE_COLUMN_PATTERNS = (
    "password", "secret", "email", "ip", "token", "content", "provided",
    "connection_info", "oauth", "website",
)

OUTCOME_ORDER = ["correct", "incorrect", "partial", "ratelimited"]


# ---------------------------------------------------------------------------
# SQL dump parser
# ---------------------------------------------------------------------------

def _decode_mysql_string(s: str) -> str:
    """Decode a quoted MySQL literal body without executing SQL."""
    out = []
    i = 0
    escapes = {
        "0": "\0", "b": "\b", "n": "\n", "r": "\r",
        "t": "\t", "Z": "\x1a", "\\": "\\", "'": "'", '"': '"',
    }
    while i < len(s):
        ch = s[i]
        if ch == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            out.append(escapes.get(nxt, nxt))
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _parse_scalar(token: str) -> Any:
    token = token.strip()
    if token.upper() == "NULL":
        return None
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        return _decode_mysql_string(token[1:-1])
    # Numeric handling
    try:
        if re.fullmatch(r"[-+]?\d+", token):
            return int(token)
        if re.fullmatch(r"[-+]?(?:\d+\.\d*|\d*\.\d+)(?:[eE][-+]?\d+)?", token):
            return float(token)
    except ValueError:
        pass
    return token


def _parse_values_blob(blob: str) -> list[list[Any]]:
    """
    Parse:
        (1,'a',NULL),(2,'b',3)
    without eval and while respecting escaped quotes.
    """
    rows: list[list[Any]] = []
    row: list[Any] = []
    token: list[str] = []
    in_string = False
    escaped = False
    depth = 0

    def flush_token():
        nonlocal token, row
        text = "".join(token).strip()
        if text or row:
            row.append(_parse_scalar(text))
        token = []

    i = 0
    while i < len(blob):
        ch = blob[i]

        if in_string:
            token.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == "'":
                in_string = False
            i += 1
            continue

        if ch == "'":
            in_string = True
            token.append(ch)
        elif ch == "(":
            if depth == 0:
                row = []
                token = []
            else:
                token.append(ch)
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                flush_token()
                rows.append(row)
                row = []
                token = []
            else:
                token.append(ch)
        elif ch == "," and depth == 1:
            flush_token()
        elif depth >= 1:
            token.append(ch)
        i += 1

    return rows


def _extract_create_columns(sql_text: str, table: str) -> list[str]:
    m = re.search(
        rf"CREATE TABLE `{re.escape(table)}` \((.*?)\)\s*ENGINE=",
        sql_text,
        flags=re.S | re.I,
    )
    if not m:
        return []
    cols = []
    for line in m.group(1).splitlines():
        cm = re.match(r"\s*`([^`]+)`\s+", line)
        if cm:
            cols.append(cm.group(1))
    return cols


def load_dump(path: Path) -> dict[str, pd.DataFrame]:
    text = path.read_text(encoding="utf-8", errors="replace")
    tables: dict[str, pd.DataFrame] = {}

    for table in SAFE_TABLES:
        columns = _extract_create_columns(text, table)
        if not columns:
            continue

        # Extract INSERT statements with a quote-aware scanner. A regex that
        # simply stops at ";" is unsafe here because challenge descriptions
        # and submitted strings can legitimately contain semicolons.
        prefix_re = re.compile(
            rf"INSERT INTO `{re.escape(table)}`(?:\s*\([^)]*\))?\s+VALUES\s*",
            flags=re.I,
        )
        all_rows: list[list[Any]] = []
        pos = 0
        while True:
            match = prefix_re.search(text, pos)
            if not match:
                break
            start = match.end()
            i = start
            in_string = False
            escaped = False
            while i < len(text):
                chx = text[i]
                if in_string:
                    if escaped:
                        escaped = False
                    elif chx == "\\":
                        escaped = True
                    elif chx == "'":
                        in_string = False
                else:
                    if chx == "'":
                        in_string = True
                    elif chx == ";":
                        break
                i += 1
            if i >= len(text):
                break
            all_rows.extend(_parse_values_blob(text[start:i]))
            pos = i + 1

        if not all_rows:
            tables[table] = pd.DataFrame(columns=columns)
            continue

        width = len(columns)
        cleaned = []
        for r in all_rows:
            if len(r) == width:
                cleaned.append(r)
            elif len(r) < width:
                cleaned.append(r + [None] * (width - len(r)))
            else:
                cleaned.append(r[:width])

        tables[table] = pd.DataFrame(cleaned, columns=columns)

    return tables


# ---------------------------------------------------------------------------
# Analytics model
# ---------------------------------------------------------------------------

def boolish(series: pd.Series) -> pd.Series:
    return pd.to_numeric(series, errors="coerce").fillna(0).astype(int).astype(bool)


def safe_datetime(series: pd.Series) -> pd.Series:
    return pd.to_datetime(series, errors="coerce", utc=True)


def _parse_window_boundary(value: str | None, timezone: str, *, is_end: bool) -> pd.Timestamp | None:
    """Parse a user-supplied event boundary and return a UTC timestamp.

    A date-only end value includes the whole local calendar day. Exact datetime
    end values are treated as exclusive boundaries.
    """
    if not value:
        return None
    try:
        tz = ZoneInfo(timezone)
    except ZoneInfoNotFoundError as exc:
        raise ValueError(f"Unknown IANA timezone: {timezone}") from exc
    date_only = bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()))
    stamp = pd.Timestamp(value)
    if stamp.tzinfo is None:
        stamp = stamp.tz_localize(tz)
    else:
        stamp = stamp.tz_convert(tz)
    if is_end and date_only:
        stamp = stamp + pd.Timedelta(days=1)
    return stamp.tz_convert("UTC")


def filter_tables_by_window(tables: dict[str, pd.DataFrame], start: str | None, end: str | None, timezone: str) -> tuple[dict[str, pd.DataFrame], dict[str, Any]]:
    """Filter dated event telemetry to a competition window.

    Teams, users and challenge definitions are retained for eligibility and joins.
    Submissions, solves, hint unlocks, awards and ratings are scoped by date.
    """
    start_utc = _parse_window_boundary(start, timezone, is_end=False)
    end_utc = _parse_window_boundary(end, timezone, is_end=True)
    if start_utc is not None and end_utc is not None and start_utc >= end_utc:
        raise ValueError("Analysis start must be before analysis end.")
    filtered = {name: df.copy() for name, df in tables.items()}
    if start_utc is not None or end_utc is not None:
        for name in ("submissions", "solves", "unlocks", "awards", "ratings"):
            df = filtered.get(name)
            if df is None or df.empty or "date" not in df.columns:
                continue
            dates = safe_datetime(df["date"])
            mask = pd.Series(True, index=df.index)
            if start_utc is not None:
                mask &= dates >= start_utc
            if end_utc is not None:
                mask &= dates < end_utc
            filtered[name] = df.loc[mask].copy()
    tz = ZoneInfo(timezone)
    return filtered, {
        "timezone": timezone,
        "start_utc": start_utc.isoformat() if start_utc is not None else None,
        "end_utc_exclusive": end_utc.isoformat() if end_utc is not None else None,
        "start_local": start_utc.tz_convert(tz).isoformat() if start_utc is not None else None,
        "end_local_exclusive": end_utc.tz_convert(tz).isoformat() if end_utc is not None else None,
        "filtered": start_utc is not None or end_utc is not None,
    }


def calculate_team_id(subs: pd.DataFrame, users: pd.DataFrame) -> pd.Series:
    """
    Prefer submissions.team_id, but resolve via submissions.user_id -> users.team_id
    when the direct field is null or missing.
    """
    direct = pd.to_numeric(subs.get("team_id"), errors="coerce") if "team_id" in subs else pd.Series(index=subs.index, dtype=float)
    if users.empty or "id" not in users or "team_id" not in users or "user_id" not in subs:
        return direct

    u_map = (
        users[["id", "team_id"]]
        .assign(id=lambda x: pd.to_numeric(x["id"], errors="coerce"))
        .dropna(subset=["id"])
        .set_index("id")["team_id"]
    )
    via_user = pd.to_numeric(subs["user_id"], errors="coerce").map(u_map)
    return direct.fillna(via_user)


def visible_challenges(ch: pd.DataFrame) -> pd.DataFrame:
    if ch.empty:
        return ch.copy()
    out = ch.copy()
    if "state" in out:
        out = out[out["state"].astype(str).str.lower() == "visible"]
    return out


def legitimate_teams(teams: pd.DataFrame) -> pd.DataFrame:
    if teams.empty:
        return teams.copy()
    out = teams.copy()
    if "hidden" in out:
        out = out[~boolish(out["hidden"])]
    if "banned" in out:
        out = out[~boolish(out["banned"])]
    return out


def legitimate_users(users: pd.DataFrame) -> pd.DataFrame:
    if users.empty:
        return users.copy()
    out = users.copy()
    if "hidden" in out:
        out = out[~boolish(out["hidden"])]
    if "banned" in out:
        out = out[~boolish(out["banned"])]
    if "type" in out:
        out = out[out["type"].astype(str).str.lower().eq("user")]
    return out


def challenge_metrics(tables: dict[str, pd.DataFrame]) -> pd.DataFrame:
    ch = visible_challenges(tables.get("challenges", pd.DataFrame())).copy()
    subs = tables.get("submissions", pd.DataFrame()).copy()
    users = tables.get("users", pd.DataFrame()).copy()

    if ch.empty:
        return pd.DataFrame()

    for col in ("id", "value", "initial", "minimum", "decay"):
        if col in ch:
            ch[col] = pd.to_numeric(ch[col], errors="coerce")

    if not subs.empty:
        for col in ("challenge_id", "team_id", "user_id"):
            if col in subs:
                subs[col] = pd.to_numeric(subs[col], errors="coerce")
        subs["_team"] = calculate_team_id(subs, users)
        subs["_type"] = subs.get("type", "").astype(str).str.lower()
    else:
        subs = pd.DataFrame(columns=["challenge_id", "_team", "_type"])

    metrics = []
    for _, c in ch.iterrows():
        cid = c["id"]
        s = subs[subs["challenge_id"] == cid].copy()
        teams_attempted = int(s["_team"].dropna().nunique())
        correct = s[s["_type"] == "correct"]
        teams_solved = int(correct["_team"].dropna().nunique())
        total = len(s)
        incorrect = int((s["_type"] == "incorrect").sum())
        partial = int((s["_type"] == "partial").sum())
        ratelimited = int((s["_type"] == "ratelimited").sum())

        metrics.append({
            "challenge_id": cid,
            "name": c.get("name"),
            "category": c.get("category"),
            "type": c.get("type"),
            "state": c.get("state"),
            "author": c.get("attribution"),
            "logic": c.get("logic"),
            "value": c.get("value"),
            "initial": c.get("initial"),
            "minimum": c.get("minimum"),
            "decay": c.get("decay"),
            "position": c.get("position"),
            "description": c.get("description") or "",
            "requirements": c.get("requirements"),
            "total_submissions": total,
            "teams_attempted": teams_attempted,
            "teams_solved": teams_solved,
            "incorrect": incorrect,
            "partial": partial,
            "ratelimited": ratelimited,
            "solve_rate_attempted_pct": (100 * teams_solved / teams_attempted) if teams_attempted else 0.0,
            "incorrect_pct": (100 * incorrect / total) if total else 0.0,
            "partial_pct": (100 * partial / total) if total else 0.0,
            "ratelimited_pct": (100 * ratelimited / total) if total else 0.0,
            "submissions_per_solve": (total / teams_solved) if teams_solved else (float(total) if total else 0.0),
        })

    df = pd.DataFrame(metrics)

    # Hint metrics
    hints = tables.get("hints", pd.DataFrame()).copy()
    unlocks = tables.get("unlocks", pd.DataFrame()).copy()
    if not hints.empty and "challenge_id" in hints:
        hints["challenge_id"] = pd.to_numeric(hints["challenge_id"], errors="coerce")
        hint_count = hints.groupby("challenge_id").size().rename("hints_available")
        df = df.merge(hint_count, left_on="challenge_id", right_index=True, how="left")
    else:
        df["hints_available"] = 0

    if not unlocks.empty and not hints.empty and "target" in unlocks and "id" in hints:
        hmap = hints[["id", "challenge_id"]].copy()
        hmap["id"] = pd.to_numeric(hmap["id"], errors="coerce")
        hmap["challenge_id"] = pd.to_numeric(hmap["challenge_id"], errors="coerce")
        u = unlocks.copy()
        u["target"] = pd.to_numeric(u["target"], errors="coerce")
        u = u.merge(hmap, left_on="target", right_on="id", how="inner")
        if "type" in u:
            u = u[u["type"].astype(str).str.lower().eq("hints")]
        hu = u.groupby("challenge_id").size().rename("hint_unlocks")
        df = df.merge(hu, left_on="challenge_id", right_index=True, how="left")
    else:
        df["hint_unlocks"] = 0

    for col in ("hints_available", "hint_unlocks"):
        df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(int)

    df["hint_unlocks_per_attempting_team"] = df.apply(
        lambda r: r["hint_unlocks"] / r["teams_attempted"] if r["teams_attempted"] else 0.0, axis=1
    )

    # AI-resistance / learning-quality heuristics.
    ai = df.apply(ai_design_assessment, axis=1, result_type="expand")
    df = pd.concat([df, ai], axis=1)

    return df


def ai_design_assessment(row: pd.Series) -> dict[str, Any]:
    """
    Heuristic challenge-design assessment.

    It does NOT claim whether an LLM can solve a challenge. It assesses how
    readily a challenge appears to permit "prompt -> answer" behaviour versus
    requiring live observation, unique interaction, evidence or tooling.
    """
    text = f"{row.get('name','')} {row.get('description','')}".lower()
    category = str(row.get("category", "")).lower()

    score = 50
    reasons = []
    improvements = []

    dynamic_markers = ("http://", "https://", " nc ", "`nc ", "connect:", "service:")
    file_markers = ("file:", "download", ".zip", ".pdf", ".pcap", ".img", ".bin", ".wav")
    physical_markers = ("onsite", "village", "rf", "spectrum", "radio", "hardware", "car", "ics", "plc")

    if any(x in text for x in dynamic_markers):
        score += 12
        reasons.append("requires interaction with a live/dynamic target")
    else:
        score -= 8
        reasons.append("appears comparatively static")

    if any(x in text for x in file_markers):
        score += 4
        reasons.append("requires artefact inspection")
    if category in {"rf", "pwn", "rev", "reverse", "forensic", "forensics"}:
        score += 8
        reasons.append("typically requires specialist tooling or inspection")
    if any(x in text for x in physical_markers):
        score += 12
        reasons.append("contains physical/onsite/protocol context")

    if category in {"osint"}:
        score -= 7
        reasons.append("public-information tasks can often be delegated to AI/search agents")
    if category in {"crypto"} and not any(x in text for x in dynamic_markers):
        score -= 4
        reasons.append("static crypto prompts may be reproducible by code-generating models")
    if "flag format" in text and not any(x in text for x in dynamic_markers + physical_markers):
        score -= 3

    # Design signals from telemetry
    if row.get("partial", 0) > 0:
        improvements.append("Prefer explicit staged checkpoints over repeated partial flag submissions.")
    if row.get("teams_attempted", 0) >= 3 and row.get("teams_solved", 0) == 0:
        improvements.append("Validate intended technique with blind testers; add a non-spoiling orientation checkpoint.")
    if row.get("incorrect_pct", 0) >= 50:
        improvements.append("Review flag format/validation and distinguish technique failure from answer-format failure.")
    if row.get("ratelimited_pct", 0) >= 10:
        improvements.append("Review submission workflow and rate-limit tuning; legitimate solving may be generating retries.")

    # Universal AI-aware learning improvements
    if score < 60:
        improvements.extend([
            "Generate a per-team or per-session input/nonce so a copied answer cannot solve the task.",
            "Require one verifiable intermediate artefact or observation from the participant's instance.",
        ])
    else:
        improvements.append(
            "Keep AI permitted, but require evidence of live interaction/analysis so the assessed skill remains observable."
        )

    score = max(0, min(100, score))
    if score >= 75:
        band = "Strong"
    elif score >= 60:
        band = "Moderate"
    elif score >= 45:
        band = "Review"
    else:
        band = "High AI-substitution risk"

    return {
        "ai_learning_resilience_score": score,
        "ai_learning_resilience_band": band,
        "ai_assessment_basis": "; ".join(dict.fromkeys(reasons)),
        "ai_design_improvements": " ".join(dict.fromkeys(improvements)),
    }


def category_metrics(chm: pd.DataFrame) -> pd.DataFrame:
    if chm.empty:
        return pd.DataFrame()
    g = chm.groupby("category", dropna=False).agg(
        challenges=("challenge_id", "count"),
        submissions=("total_submissions", "sum"),
        teams_solved_total=("teams_solved", "sum"),
        incorrect=("incorrect", "sum"),
        partial=("partial", "sum"),
        ratelimited=("ratelimited", "sum"),
        median_solve_rate_pct=("solve_rate_attempted_pct", "median"),
        median_submissions_per_solve=("submissions_per_solve", "median"),
        median_ai_learning_resilience=("ai_learning_resilience_score", "median"),
    ).reset_index()
    g["incorrect_pct"] = 100 * g["incorrect"] / g["submissions"].replace(0, pd.NA)
    g["ratelimited_pct"] = 100 * g["ratelimited"] / g["submissions"].replace(0, pd.NA)
    return g.sort_values(["teams_solved_total", "submissions"], ascending=False)


def team_metrics(tables: dict[str, pd.DataFrame]) -> pd.DataFrame:
    subs = tables.get("submissions", pd.DataFrame()).copy()
    users = tables.get("users", pd.DataFrame()).copy()
    teams = legitimate_teams(tables.get("teams", pd.DataFrame())).copy()
    if subs.empty:
        return pd.DataFrame()

    subs["_team"] = calculate_team_id(subs, users)
    subs["_type"] = subs.get("type", "").astype(str).str.lower()

    # Only legitimate team IDs if team table exists
    if not teams.empty and "id" in teams:
        valid = set(pd.to_numeric(teams["id"], errors="coerce").dropna().astype(int))
        subs = subs[subs["_team"].isin(valid)]

    rows = []
    for tid, s in subs.dropna(subset=["_team"]).groupby("_team"):
        rows.append({
            "team_id": int(tid),
            "submissions": len(s),
            "correct": int((s["_type"] == "correct").sum()),
            "incorrect": int((s["_type"] == "incorrect").sum()),
            "partial": int((s["_type"] == "partial").sum()),
            "ratelimited": int((s["_type"] == "ratelimited").sum()),
            "unique_challenges_attempted": int(s["challenge_id"].nunique()) if "challenge_id" in s else 0,
            "unique_challenges_solved": int(s.loc[s["_type"] == "correct", "challenge_id"].nunique()) if "challenge_id" in s else 0,
        })
    return pd.DataFrame(rows)


def event_activity(tables: dict[str, pd.DataFrame]) -> pd.DataFrame:
    subs = tables.get("submissions", pd.DataFrame()).copy()
    if subs.empty or "date" not in subs:
        return pd.DataFrame()
    subs["date"] = safe_datetime(subs["date"])
    subs = subs.dropna(subset=["date"])
    if subs.empty:
        return pd.DataFrame()
    subs["_type"] = subs.get("type", "").astype(str).str.lower()
    subs["hour"] = subs["date"].dt.floor("h")
    p = subs.groupby(["hour", "_type"]).size().unstack(fill_value=0)
    for c in OUTCOME_ORDER:
        if c not in p:
            p[c] = 0
    p["total"] = p.sum(axis=1)
    return p.reset_index()


def overall_summary(tables: dict[str, pd.DataFrame], chm: pd.DataFrame, tm: pd.DataFrame, window: dict[str, Any] | None = None) -> dict[str, Any]:
    ch = visible_challenges(tables.get("challenges", pd.DataFrame()))
    teams = legitimate_teams(tables.get("teams", pd.DataFrame()))
    users = legitimate_users(tables.get("users", pd.DataFrame()))
    subs = tables.get("submissions", pd.DataFrame()).copy()
    hints = tables.get("hints", pd.DataFrame())
    unlocks = tables.get("unlocks", pd.DataFrame())

    outcomes = collections.Counter()
    if not subs.empty and "type" in subs:
        outcomes.update(subs["type"].astype(str).str.lower())

    active_team_count = int(tm["team_id"].nunique()) if not tm.empty else 0

    hint_unlocks = 0
    hint_cost = 0
    if not unlocks.empty:
        u = unlocks.copy()
        if "type" in u:
            u = u[u["type"].astype(str).str.lower().eq("hints")]
        hint_unlocks = len(u)
        # Standard CTFd stores hint cost on the hints table, while an unlock
        # references the hint through target. Some forks may also carry cost
        # directly on unlocks, so support both forms.
        if "cost" in u:
            hint_cost = int(pd.to_numeric(u["cost"], errors="coerce").fillna(0).sum())
        elif not hints.empty and {"id", "cost"}.issubset(hints.columns) and "target" in u.columns:
            hc = hints[["id", "cost"]].copy()
            hc["id"] = pd.to_numeric(hc["id"], errors="coerce")
            uu = u.copy()
            uu["target"] = pd.to_numeric(uu["target"], errors="coerce")
            uu = uu.merge(hc, left_on="target", right_on="id", how="left")
            hint_cost = int(pd.to_numeric(uu["cost"], errors="coerce").fillna(0).sum())

    first_date = last_date = None
    if not subs.empty and "date" in subs:
        dates = safe_datetime(subs["date"]).dropna()
        if not dates.empty:
            first_date = dates.min().isoformat()
            last_date = dates.max().isoformat()

    summary = {
        "visible_challenges": int(len(ch)),
        "registered_legitimate_teams": int(len(teams)),
        "active_submitting_teams": active_team_count,
        "legitimate_users": int(len(users)),
        "total_submissions": int(len(subs)),
        "correct": int(outcomes["correct"]),
        "incorrect": int(outcomes["incorrect"]),
        "partial": int(outcomes["partial"]),
        "ratelimited": int(outcomes["ratelimited"]),
        "incorrect_pct": round(100 * outcomes["incorrect"] / len(subs), 2) if len(subs) else 0,
        "ratelimited_pct": round(100 * outcomes["ratelimited"] / len(subs), 2) if len(subs) else 0,
        "hint_unlocks": int(hint_unlocks),
        "hint_points_spent": int(hint_cost),
        "zero_solve_challenges": int((chm["teams_solved"] == 0).sum()) if not chm.empty else 0,
        "event_first_submission_utc": first_date,
        "event_last_submission_utc": last_date,
    }
    window = window or {"timezone": "UTC", "filtered": False}
    summary["analysis_timezone"] = window.get("timezone", "UTC")
    summary["analysis_window_filtered"] = bool(window.get("filtered", False))
    summary["analysis_window_start_local"] = window.get("start_local")
    summary["analysis_window_end_local_exclusive"] = window.get("end_local_exclusive")
    try:
        tz = ZoneInfo(summary["analysis_timezone"])
    except ZoneInfoNotFoundError:
        tz = ZoneInfo("UTC")
    summary["event_first_submission_local"] = pd.Timestamp(first_date).tz_convert(tz).isoformat() if first_date else None
    summary["event_last_submission_local"] = pd.Timestamp(last_date).tz_convert(tz).isoformat() if last_date else None
    return summary


# ---------------------------------------------------------------------------
# Evidence-based findings
# ---------------------------------------------------------------------------

@dataclasses.dataclass
class Finding:
    priority: str
    area: str
    title: str
    evidence: str
    assessment: str
    recommendation: str


def make_findings(summary: dict[str, Any], chm: pd.DataFrame, catm: pd.DataFrame) -> list[Finding]:
    findings: list[Finding] = []

    if summary["ratelimited_pct"] >= 10:
        findings.append(Finding(
            "P1", "Platform UX / controls", "High rate-limited submission proportion",
            f'{summary["ratelimited"]:,} submissions ({summary["ratelimited_pct"]:.1f}%) were rate-limited.',
            "Rate limiting may be affecting legitimate human workflows as well as automated guessing.",
            "Analyse per-challenge retry patterns; tune thresholds and redesign multi-step submissions before weakening security controls."
        ))

    if summary["registered_legitimate_teams"]:
        active_pct = 100 * summary["active_submitting_teams"] / summary["registered_legitimate_teams"]
        if active_pct < 85:
            findings.append(Finding(
                "P2", "Onboarding", "Registered teams did not all engage",
                f'{summary["active_submitting_teams"]} of {summary["registered_legitimate_teams"]} legitimate teams submitted at least once ({active_pct:.1f}%).',
                "Registration alone did not reliably convert to gameplay.",
                "Use a zero-point pre-flight challenge before the event to validate login, team membership, flag syntax and connectivity."
            ))

    zero = chm[chm["teams_solved"] == 0]
    if not zero.empty:
        names = ", ".join(zero.sort_values("teams_attempted", ascending=False)["name"].head(8).astype(str))
        findings.append(Finding(
            "P1", "Challenge calibration", "Zero-solve challenges",
            f'{len(zero)} visible challenges had zero solves. Most-attempted examples: {names}.',
            "Some zero-solve expert tasks are healthy, but repeated zero-solve stages can break category progression.",
            "Blind-test intended solve paths and ensure each category has an accessible entry challenge plus intermediate bridges."
        ))

    high_retry = chm[(chm["teams_solved"] > 0) & (chm["submissions_per_solve"] >= 20)].sort_values("submissions_per_solve", ascending=False)
    if not high_retry.empty:
        examples = "; ".join(
            f'{r["name"]} ({r["submissions_per_solve"]:.1f}/solve)'
            for _, r in high_retry.head(6).iterrows()
        )
        findings.append(Finding(
            "P1", "Challenge UX", "High submission friction on solvable challenges",
            examples,
            "Large retry counts can represent healthy exploration, but may also indicate flag-format ambiguity, partial-answer workflow or accidental brute force.",
            "Review expected solve path, normalise equivalent flags where appropriate, and split multi-answer challenges into explicit checkpoints."
        ))

    high_partial = chm[chm["partial"] >= 5].sort_values("partial", ascending=False)
    if not high_partial.empty:
        examples = "; ".join(f'{r["name"]} ({int(r["partial"])} partial)' for _, r in high_partial.head(6).iterrows())
        findings.append(Finding(
            "P1", "Challenge architecture", "Partial submissions indicate multi-stage friction",
            examples,
            "A single answer box can make the CTF platform itself part of the puzzle.",
            "Prefer prerequisite-linked sub-challenges or a custom multi-checkpoint challenge type with visible progress."
        ))

    # AI-aware finding
    weak_ai = chm[chm["ai_learning_resilience_score"] < 60].sort_values("ai_learning_resilience_score")
    if not weak_ai.empty:
        examples = ", ".join(weak_ai["name"].head(8).astype(str))
        findings.append(Finding(
            "P1", "Learning / AI", "Some challenge designs permit AI substitution",
            f'{len(weak_ai)} challenges scored below 60/100 on the heuristic AI-learning-resilience assessment. Examples: {examples}.',
            "The issue is not AI use itself; it is whether a participant can obtain the flag without demonstrating the intended observation or technique.",
            "Allow AI, but randomise per-team inputs and require lightweight verifiable intermediate evidence from the live instance or artefact."
        ))

    # Category progression
    if not catm.empty:
        low = catm[(catm["challenges"] >= 3) & (catm["median_solve_rate_pct"] < 20)]
        for _, r in low.head(3).iterrows():
            findings.append(Finding(
                "P1", "Difficulty progression", f'{r["category"]} category may start too high',
                f'{int(r["challenges"])} challenges; median attempted-team solve rate {r["median_solve_rate_pct"]:.1f}%.',
                "A specialist category can remain difficult while still giving new participants an entry point.",
                "Add a Level 0/1 orientation task, then progress through identification, technique execution and expert exploitation."
            ))

    if summary["hint_unlocks"] > 0:
        findings.append(Finding(
            "P2", "Hints", "Formalise the hint economy",
            f'{summary["hint_unlocks"]} hints were unlocked with {summary["hint_points_spent"]:,} points spent.',
            "Hints are actively shaping scores and participant learning.",
            "Adopt a consistent three-level hint policy: orientation (free/low cost), technique (moderate), and major assistance (higher cost); never charge for correcting ambiguous instructions."
        ))

    findings.append(Finding(
        "P0", "Operational security", "Treat raw SQL backups as sensitive",
        "A full CTFd SQL backup can contain hashes, secrets, personal information, IP addresses, flag submissions and service configuration.",
        "Analytics should not require analysts to handle production secrets.",
        "Rotate any potentially exposed live credentials and produce a sanitised analytics export for future post-event review. This analyser intentionally excludes sensitive values."
    ))

    return sorted(findings, key=lambda f: (f.priority, f.area, f.title))


# ---------------------------------------------------------------------------
# Charts
# ---------------------------------------------------------------------------

def _savefig(path: Path):
    plt.tight_layout()
    plt.savefig(path, dpi=160, bbox_inches="tight")
    plt.close()


def make_charts(summary: dict[str, Any], chm: pd.DataFrame, catm: pd.DataFrame,
                tm: pd.DataFrame, activity: pd.DataFrame, chart_dir: Path) -> list[dict[str, str]]:
    chart_dir.mkdir(parents=True, exist_ok=True)
    charts = []

    # 1 outcomes
    labels = [x for x in OUTCOME_ORDER if summary.get(x, 0)]
    values = [summary[x] for x in labels]
    if values:
        plt.figure(figsize=(8, 4.5))
        plt.bar(labels, values)
        plt.title("Submission outcomes")
        plt.ylabel("Submissions")
        plt.xticks(rotation=20)
        p = chart_dir / "submission_outcomes.png"
        _savefig(p)
        charts.append({"title": "Submission outcomes", "file": p.name})

    # 2 category solves/submissions
    if not catm.empty:
        d = catm.sort_values("teams_solved_total", ascending=True)
        plt.figure(figsize=(9, max(4.5, 0.42 * len(d))))
        plt.barh(d["category"].astype(str), d["teams_solved_total"])
        plt.title("Successful challenge completions by category")
        plt.xlabel("Team challenge solves")
        p = chart_dir / "category_solves.png"
        _savefig(p)
        charts.append({"title": "Successful challenge completions by category", "file": p.name})

    # 3 challenge solve rate
    if not chm.empty:
        d = chm.sort_values("solve_rate_attempted_pct", ascending=True)
        plt.figure(figsize=(10, max(8, 0.25 * len(d))))
        plt.barh(d["name"].astype(str), d["solve_rate_attempted_pct"])
        plt.title("Solve rate among teams that attempted each challenge")
        plt.xlabel("Solve rate (%)")
        p = chart_dir / "challenge_solve_rate.png"
        _savefig(p)
        charts.append({"title": "Challenge solve rate", "file": p.name})

    # 4 retry friction top 20
    if not chm.empty:
        d = chm[chm["total_submissions"] > 0].nlargest(20, "submissions_per_solve").sort_values("submissions_per_solve")
        plt.figure(figsize=(10, 7))
        plt.barh(d["name"].astype(str), d["submissions_per_solve"])
        plt.title("Highest submission friction")
        plt.xlabel("Submissions per solve (zero-solve tasks use total attempts)")
        p = chart_dir / "submission_friction.png"
        _savefig(p)
        charts.append({"title": "Highest submission friction", "file": p.name})

    # 5 activity timeline
    if not activity.empty:
        plt.figure(figsize=(10, 4.8))
        plt.plot(activity["hour"], activity["total"], marker="o")
        plt.title("CTF submission activity over time")
        plt.ylabel("Submissions per hour")
        plt.xlabel("Time (UTC from SQL dump)")
        plt.xticks(rotation=30)
        p = chart_dir / "activity_timeline.png"
        _savefig(p)
        charts.append({"title": "Submission activity", "file": p.name})

    # 6 team solves distribution
    if not tm.empty:
        plt.figure(figsize=(8, 4.8))
        bins = range(0, int(tm["unique_challenges_solved"].max()) + 2)
        plt.hist(tm["unique_challenges_solved"], bins=bins, align="left")
        plt.title("Distribution of challenges solved per active team")
        plt.xlabel("Unique challenges solved")
        plt.ylabel("Active teams")
        p = chart_dir / "team_solve_distribution.png"
        _savefig(p)
        charts.append({"title": "Team solve distribution", "file": p.name})

    # 7 AI-learning resilience
    if not chm.empty:
        d = chm.sort_values("ai_learning_resilience_score", ascending=True)
        plt.figure(figsize=(10, max(8, 0.25 * len(d))))
        plt.barh(d["name"].astype(str), d["ai_learning_resilience_score"])
        plt.title("Heuristic AI-learning resilience by challenge")
        plt.xlabel("Design score (0–100; higher means more observable participant interaction)")
        p = chart_dir / "ai_learning_resilience.png"
        _savefig(p)
        charts.append({"title": "AI-learning resilience", "file": p.name})

    # 8 difficulty vs friction scatter
    if not chm.empty:
        d = chm[chm["teams_attempted"] > 0]
        plt.figure(figsize=(8, 5.5))
        plt.scatter(d["solve_rate_attempted_pct"], d["submissions_per_solve"])
        plt.title("Challenge difficulty vs submission friction")
        plt.xlabel("Solve rate among attempting teams (%)")
        plt.ylabel("Submissions per solve")
        p = chart_dir / "difficulty_vs_friction.png"
        _savefig(p)
        charts.append({"title": "Difficulty vs submission friction", "file": p.name})

    return charts


# ---------------------------------------------------------------------------
# Output formatting
# ---------------------------------------------------------------------------

def md_table(df: pd.DataFrame, columns: list[str] | None = None, limit: int | None = None) -> str:
    d = df.copy()
    if columns:
        d = d[[c for c in columns if c in d.columns]]
    if limit:
        d = d.head(limit)
    if d.empty:
        return "_No data._"
    # Avoid dependency on tabulate.
    headers = [str(c) for c in d.columns]
    rows = []
    for _, r in d.iterrows():
        vals = []
        for v in r:
            if pd.isna(v):
                vals.append("")
            elif isinstance(v, float):
                vals.append(f"{v:.1f}")
            else:
                vals.append(str(v).replace("|", "\\|").replace("\n", " "))
        rows.append(vals)
    widths = [len(h) for h in headers]
    for row in rows:
        widths = [max(w, len(v)) for w, v in zip(widths, row)]
    line1 = "| " + " | ".join(headers) + " |"
    line2 = "| " + " | ".join("---" for _ in headers) + " |"
    body = "\n".join("| " + " | ".join(row) + " |" for row in rows)
    return "\n".join([line1, line2, body])


def write_markdown(path: Path, event_name: str, summary: dict[str, Any], findings: list[Finding],
                   chm: pd.DataFrame, catm: pd.DataFrame, charts: list[dict[str, str]]):
    out = []
    out.append(f"# {event_name} — CTF Post-Event Analysis\n")
    out.append(f"_Generated offline by CTFd Insight v{VERSION}._\n")
    out.append("## WHY — purpose\n")
    out.append(
        "This report uses CTFd telemetry to identify challenge calibration, participant friction, "
        "learning outcomes, platform behaviour and AI-aware design opportunities. The AI assessment "
        "is a transparent heuristic about challenge design; it does **not** claim to detect whether "
        "a participant used AI.\n"
    )

    if summary.get("analysis_window_filtered"):
        out.append(f"**Analysis window:** {summary.get('analysis_window_start_local')} to {summary.get('analysis_window_end_local_exclusive')} (end exclusive), timezone `{summary.get('analysis_timezone')}`.\n")
    else:
        out.append(f"**Analysis window:** all dated telemetry in the backup; display timezone `{summary.get('analysis_timezone', 'UTC')}`.\n")

    out.append("## Executive metrics\n")
    metrics = pd.DataFrame([
        ["Visible challenges", summary["visible_challenges"]],
        ["Registered legitimate teams", summary["registered_legitimate_teams"]],
        ["Active submitting teams", summary["active_submitting_teams"]],
        ["Legitimate participant users", summary["legitimate_users"]],
        ["Submissions", summary["total_submissions"]],
        ["Correct", summary["correct"]],
        ["Incorrect", f'{summary["incorrect"]} ({summary["incorrect_pct"]:.1f}%)'],
        ["Partial", summary["partial"]],
        ["Rate-limited", f'{summary["ratelimited"]} ({summary["ratelimited_pct"]:.1f}%)'],
        ["Hint unlocks", summary["hint_unlocks"]],
        ["Hint points spent", summary["hint_points_spent"]],
        ["Zero-solve visible challenges", summary["zero_solve_challenges"]],
    ], columns=["Metric", "Result"])
    out.append(md_table(metrics) + "\n")

    out.append("## Lessons learnt and recommended actions\n")
    fdf = pd.DataFrame([dataclasses.asdict(f) for f in findings])
    out.append(md_table(fdf, ["priority", "area", "title", "evidence", "recommendation"]) + "\n")

    out.append("## AI-aware challenge design\n")
    out.append(
        "The recommended policy is **AI permitted, skill demonstration required**. Prefer challenges "
        "where participants must interact with a live or per-team instance, extract a unique observation, "
        "and provide a lightweight intermediate artefact/checkpoint before the final flag. This preserves "
        "AI as a research/tutoring tool while preventing a prompt-only answer from demonstrating the skill.\n\n"
        "Useful design patterns include:\n\n"
        "- Per-team/per-session randomised artefacts, credentials, nonces, packet captures or service state.\n"
        "- Stage gates that check observations (e.g. protocol field, offset, register, frequency, endpoint) before the final exploit.\n"
        "- Live services whose state changes per team rather than one universal static answer.\n"
        "- Evidence tokens generated only after performing the intended action.\n"
        "- Hardware/RF/ICS challenges requiring measured observations from the local environment.\n"
        "- A short optional post-solve technique reflection or automatic capture of commands/events for learning analytics.\n"
        "- Avoid anti-AI trivia. AI resistance should come from authentic interaction and unique evidence, not obscure wording.\n"
    )

    out.append("## Category assessment\n")
    cshow = catm.copy()
    if not cshow.empty:
        for col in ("median_solve_rate_pct", "median_submissions_per_solve", "median_ai_learning_resilience", "incorrect_pct", "ratelimited_pct"):
            if col in cshow:
                cshow[col] = cshow[col].round(1)
    out.append(md_table(cshow) + "\n")

    out.append("## Challenge assessment\n")
    show = chm.copy().sort_values(["category", "solve_rate_attempted_pct", "name"])
    for col in ("solve_rate_attempted_pct", "incorrect_pct", "ratelimited_pct", "submissions_per_solve"):
        show[col] = show[col].round(1)
    out.append(md_table(show, [
        "name", "category", "teams_attempted", "teams_solved", "solve_rate_attempted_pct",
        "total_submissions", "incorrect", "partial", "ratelimited", "submissions_per_solve",
        "hint_unlocks", "ai_learning_resilience_score", "ai_learning_resilience_band"
    ]) + "\n")

    out.append("## Charts\n")
    for chart in charts:
        out.append(f'### {chart["title"]}\n\n![{chart["title"]}](charts/{chart["file"]})\n')

    out.append("## Interpretation notes\n")
    out.append(
        "- A zero-solve challenge is not automatically defective; expert challenges can intentionally remain unsolved.\n"
        "- High incorrect counts may reflect healthy exploration, but combined with partial/rate-limited events they warrant UX review.\n"
        "- The AI-learning-resilience score is a design-review aid only. It is based on visible challenge metadata and telemetry.\n"
        "- Raw SQL backups are sensitive. This report deliberately omits flag submissions, credentials, emails, IP addresses and secrets.\n"
    )
    path.write_text("\n".join(out), encoding="utf-8")


def png_data_uri(path: Path) -> str:
    b64 = base64.b64encode(path.read_bytes()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def write_html(path: Path, event_name: str, summary: dict[str, Any], findings: list[Finding],
               chm: pd.DataFrame, catm: pd.DataFrame, charts: list[dict[str, str]], chart_dir: Path):
    def esc(x: Any) -> str:
        return html.escape("" if x is None else str(x))

    cards = [
        ("Challenges", summary["visible_challenges"]),
        ("Teams active", summary["active_submitting_teams"]),
        ("Submissions", f'{summary["total_submissions"]:,}'),
        ("Correct", f'{summary["correct"]:,}'),
        ("Incorrect", f'{summary["incorrect_pct"]:.1f}%'),
        ("Rate-limited", f'{summary["ratelimited_pct"]:.1f}%'),
        ("Hint unlocks", summary["hint_unlocks"]),
        ("Zero-solve", summary["zero_solve_challenges"]),
    ]
    cards_html = "".join(f'<div class="card"><div class="big">{esc(v)}</div><div>{esc(k)}</div></div>' for k, v in cards)

    findings_html = ""
    for f in findings:
        findings_html += f"""
        <tr>
          <td><span class="pill">{esc(f.priority)}</span></td>
          <td>{esc(f.area)}</td><td><strong>{esc(f.title)}</strong></td>
          <td>{esc(f.evidence)}</td><td>{esc(f.recommendation)}</td>
        </tr>"""

    chart_html = ""
    for c in charts:
        img = png_data_uri(chart_dir / c["file"])
        chart_html += f'<section><h3>{esc(c["title"])}</h3><img class="chart" src="{img}" alt="{esc(c["title"])}"></section>'

    crows = ""
    for _, r in catm.iterrows():
        crows += (
            f"<tr><td>{esc(r['category'])}</td><td>{int(r['challenges'])}</td>"
            f"<td>{int(r['submissions'])}</td><td>{int(r['teams_solved_total'])}</td>"
            f"<td>{r['median_solve_rate_pct']:.1f}%</td>"
            f"<td>{r['median_submissions_per_solve']:.1f}</td>"
            f"<td>{r['median_ai_learning_resilience']:.0f}/100</td></tr>"
        )

    challenge_rows = ""
    for _, r in chm.sort_values(["category", "solve_rate_attempted_pct", "name"]).iterrows():
        challenge_rows += f"""
        <tr>
          <td>{esc(r['name'])}</td><td>{esc(r['category'])}</td>
          <td>{int(r['teams_attempted'])}</td><td>{int(r['teams_solved'])}</td>
          <td>{r['solve_rate_attempted_pct']:.1f}%</td><td>{int(r['total_submissions'])}</td>
          <td>{int(r['incorrect'])}</td><td>{int(r['partial'])}</td><td>{int(r['ratelimited'])}</td>
          <td>{r['submissions_per_solve']:.1f}</td>
          <td>{int(r['hint_unlocks'])}</td>
          <td>{int(r['ai_learning_resilience_score'])}/100</td>
          <td>{esc(r['ai_learning_resilience_band'])}</td>
        </tr>"""

    doc = f"""<!doctype html>
<html lang="en-AU">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(event_name)} — CTF Post-Event Analysis</title>
<style>
:root {{ --fg:#17202a; --muted:#5d6d7e; --line:#d5d8dc; --panel:#f8f9f9; }}
body {{ font-family: Arial, Helvetica, sans-serif; color:var(--fg); max-width:1500px; margin:0 auto; padding:32px; line-height:1.45; }}
h1 {{ margin-bottom:4px; }} h2 {{ margin-top:42px; border-bottom:1px solid var(--line); padding-bottom:8px; }}
.small {{ color:var(--muted); }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:24px 0; }}
.card {{ background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:16px; }}
.big {{ font-size:28px; font-weight:700; }}
table {{ width:100%; border-collapse:collapse; font-size:14px; margin:16px 0 32px; }}
th, td {{ border-bottom:1px solid var(--line); text-align:left; vertical-align:top; padding:8px; }}
th {{ position:sticky; top:0; background:#fff; }}
.pill {{ display:inline-block; border:1px solid var(--line); border-radius:999px; padding:2px 8px; font-weight:700; }}
.chart {{ max-width:100%; height:auto; border:1px solid var(--line); border-radius:6px; }}
.notice {{ border-left:4px solid var(--fg); background:var(--panel); padding:14px 18px; }}
code {{ background:var(--panel); padding:2px 4px; }}
@media print {{ body {{ max-width:none; padding:10mm; }} th {{ position:static; }} section {{ break-inside:avoid; }} }}
</style>
</head>
<body>
<h1>{esc(event_name)}</h1>
<div class="small">CTF post-event analysis — generated fully offline by CTFd Insight v{VERSION}</div>

<h2>WHY — purpose</h2>
<p>This report uses CTFd telemetry to assess challenge calibration, participant friction, learning outcomes,
platform behaviour and AI-aware design opportunities. It does not attempt to detect whether an individual used AI.</p>
<p><strong>Analysis window:</strong> {esc(summary.get("analysis_window_start_local") or "all dated telemetry")}
{(" to " + esc(summary.get("analysis_window_end_local_exclusive")) + " (end exclusive)") if summary.get("analysis_window_end_local_exclusive") else ""}; timezone <code>{esc(summary.get("analysis_timezone", "UTC"))}</code>.</p>

<div class="cards">{cards_html}</div>

<div class="notice"><strong>AI design principle:</strong> AI permitted, skill demonstration required.
Use per-team inputs and observable intermediate evidence so AI can tutor or accelerate participants without replacing
the technique being assessed.</div>

<h2>Lessons learnt and recommended actions</h2>
<table><thead><tr><th>Priority</th><th>Area</th><th>Finding</th><th>Evidence</th><th>Recommendation</th></tr></thead>
<tbody>{findings_html}</tbody></table>

<h2>AI-aware challenge improvements</h2>
<ul>
<li>Generate per-team/per-session artefacts, nonces, packet captures, service state or credentials.</li>
<li>Require one or more lightweight intermediate observations before the final flag.</li>
<li>Use live services and instrumented environments rather than universal static answers where practical.</li>
<li>For RF/ICS/hardware, require measured values or evidence tokens from the local environment.</li>
<li>Permit AI for explanation, code assistance and research, but make authentic interaction necessary.</li>
<li>Avoid anti-AI trivia or intentionally obscure wording; these frustrate learners without measuring cyber capability.</li>
<li>After solving, provide an optional technique reflection or automated learning recap to reinforce the method.</li>
</ul>

<h2>Category assessment</h2>
<table><thead><tr><th>Category</th><th>Challenges</th><th>Submissions</th><th>Team-solves</th>
<th>Median solve rate</th><th>Median submissions/solve</th><th>AI-learning resilience</th></tr></thead>
<tbody>{crows}</tbody></table>

<h2>Challenge assessment</h2>
<table><thead><tr><th>Challenge</th><th>Category</th><th>Attempting teams</th><th>Solving teams</th>
<th>Solve rate</th><th>Submissions</th><th>Incorrect</th><th>Partial</th><th>Rate-limited</th>
<th>Submissions/solve</th><th>Hints</th><th>AI resilience</th><th>Band</th></tr></thead>
<tbody>{challenge_rows}</tbody></table>

<h2>Charts</h2>
{chart_html}

<h2>Interpretation and security notes</h2>
<ul>
<li>A zero-solve challenge is not automatically defective; expert challenges can intentionally remain unsolved.</li>
<li>High incorrect counts can be healthy exploration, but partial and rate-limited events strengthen the case for UX review.</li>
<li>The AI-learning-resilience score is a transparent heuristic based on challenge metadata and telemetry, not AI-use detection.</li>
<li>Raw CTFd SQL backups can contain personal data, hashes, flags, IP addresses and secrets. This report deliberately omits them.</li>
</ul>
</body></html>"""
    path.write_text(doc, encoding="utf-8")


def export_csvs(out_dir: Path, chm: pd.DataFrame, catm: pd.DataFrame, tm: pd.DataFrame,
                activity: pd.DataFrame, findings: list[Finding]):
    csv_dir = out_dir / "csv"
    csv_dir.mkdir(exist_ok=True)

    safe_ch_cols = [
        "challenge_id", "name", "category", "type", "author", "logic", "value", "initial",
        "minimum", "decay", "position", "total_submissions", "teams_attempted", "teams_solved",
        "incorrect", "partial", "ratelimited", "solve_rate_attempted_pct", "incorrect_pct",
        "partial_pct", "ratelimited_pct", "submissions_per_solve", "hints_available",
        "hint_unlocks", "hint_unlocks_per_attempting_team", "ai_learning_resilience_score",
        "ai_learning_resilience_band", "ai_assessment_basis", "ai_design_improvements"
    ]
    chm[[c for c in safe_ch_cols if c in chm]].to_csv(csv_dir / "challenge_metrics.csv", index=False)
    catm.to_csv(csv_dir / "category_metrics.csv", index=False)
    tm.to_csv(csv_dir / "team_metrics_pseudonymous.csv", index=False)
    activity.to_csv(csv_dir / "activity_timeline.csv", index=False)
    pd.DataFrame([dataclasses.asdict(f) for f in findings]).to_csv(csv_dir / "findings.csv", index=False)


def print_summary(summary: dict[str, Any], out_dir: Path):
    print("\nCTFd Insight analysis complete")
    print("-" * 36)
    print(f"Visible challenges : {summary['visible_challenges']}")
    print(f"Submissions        : {summary['total_submissions']}")
    print(f"Correct            : {summary['correct']}")
    print(f"Incorrect          : {summary['incorrect']} ({summary['incorrect_pct']:.1f}%)")
    print(f"Rate-limited       : {summary['ratelimited']} ({summary['ratelimited_pct']:.1f}%)")
    print(f"Active teams       : {summary['active_submitting_teams']}")
    if summary.get("analysis_window_filtered"):
        print(f"Timezone           : {summary['analysis_timezone']}")
        print(f"Window start       : {summary.get('analysis_window_start_local')}")
        print(f"Window end (excl.) : {summary.get('analysis_window_end_local_exclusive')}")
    print(f"Reports            : {out_dir / 'report.html'}")
    print(f"                     {out_dir / 'report.md'}")
    print("Sensitive submission values, IP addresses and credentials were not exported.")


def main() -> int:
    ap = argparse.ArgumentParser(description="Privacy-conscious offline analytics and lessons-learnt reporting for CTFd SQL backups.")
    ap.add_argument("sql_dump", type=Path, help="CTFd MySQL/MariaDB .sql backup")
    ap.add_argument("-o", "--output", type=Path, default=Path("ctfd-analysis"), help="Output directory")
    ap.add_argument("--event-name", default="CTF Event", help="Event name used in report titles")
    ap.add_argument("--start", help="Competition window start in local time, e.g. 2026-07-27 or 2026-07-27T10:00")
    ap.add_argument("--end", help="Competition window end. Date-only values include the whole local day; exact datetimes are end-exclusive")
    ap.add_argument("--timezone", default="UTC", help="IANA timezone for --start/--end and report timestamps, e.g. Australia/Adelaide")
    args = ap.parse_args()

    if not args.sql_dump.is_file():
        print(f"ERROR: SQL dump not found: {args.sql_dump}", file=sys.stderr)
        return 2

    args.output.mkdir(parents=True, exist_ok=True)
    chart_dir = args.output / "charts"

    tables = load_dump(args.sql_dump)
    required = {"challenges", "submissions"}
    missing = required - set(tables)
    if missing:
        print(f"ERROR: Could not locate required CTFd tables: {', '.join(sorted(missing))}", file=sys.stderr)
        return 3

    try:
        tables, window = filter_tables_by_window(tables, args.start, args.end, args.timezone)
    except (ValueError, TypeError) as exc:
        print(f"ERROR: Invalid analysis window: {exc}", file=sys.stderr)
        return 4

    chm = challenge_metrics(tables)
    catm = category_metrics(chm)
    tm = team_metrics(tables)
    activity = event_activity(tables)
    summary = overall_summary(tables, chm, tm, window)
    findings = make_findings(summary, chm, catm)
    charts = make_charts(summary, chm, catm, tm, activity, chart_dir)

    export_csvs(args.output, chm, catm, tm, activity, findings)
    write_markdown(args.output / "report.md", args.event_name, summary, findings, chm, catm, charts)
    write_html(args.output / "report.html", args.event_name, summary, findings, chm, catm, charts, chart_dir)
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print_summary(summary, args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
