from pathlib import Path

from ctfd_insight.analyser import (
    load_dump, visible_challenges, challenge_metrics, team_metrics, overall_summary,
    filter_tables_by_window,
)


FIXTURE = Path(__file__).resolve().parents[1] / "examples" / "synthetic_ctfd.sql"


def test_synthetic_fixture_metrics():
    tables = load_dump(FIXTURE)
    challenges = visible_challenges(tables["challenges"])
    assert len(challenges) == 3

    chm = challenge_metrics(tables)
    tm = team_metrics(tables)
    summary = overall_summary(tables, chm, tm)

    assert summary["visible_challenges"] == 3
    assert summary["total_submissions"] == 7
    assert summary["correct"] == 3
    assert summary["incorrect"] == 2
    assert summary["partial"] == 1
    assert summary["ratelimited"] == 1
    assert summary["active_submitting_teams"] == 2
    assert summary["hint_unlocks"] == 1
    assert summary["hint_points_spent"] == 25


def test_sensitive_values_not_in_challenge_metrics():
    tables = load_dump(FIXTURE)
    chm = challenge_metrics(tables)
    forbidden = {"provided", "ip", "email", "password", "secret", "content", "connection_info"}
    assert not (forbidden & set(chm.columns))


def test_event_window_date_only_end_is_inclusive():
    tables = load_dump(FIXTURE)
    filtered, window = filter_tables_by_window(
        tables, "2027-01-01", "2027-01-01", "Australia/Adelaide"
    )
    assert len(filtered["submissions"]) == 7
    assert window["start_local"].startswith("2027-01-01T00:00:00")
    assert window["end_local_exclusive"].startswith("2027-01-02T00:00:00")


def test_event_window_can_exclude_out_of_scope_telemetry():
    tables = load_dump(FIXTURE)
    filtered, window = filter_tables_by_window(
        tables, "2027-01-02", "2027-01-02", "Australia/Adelaide"
    )
    chm = challenge_metrics(filtered)
    tm = team_metrics(filtered)
    summary = overall_summary(filtered, chm, tm, window)
    assert summary["total_submissions"] == 0
    assert summary["hint_unlocks"] == 0
    assert summary["analysis_window_filtered"] is True
