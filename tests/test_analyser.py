from pathlib import Path

from ctfd_insight.analyser import load_dump, visible_challenges, challenge_metrics, team_metrics, overall_summary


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
