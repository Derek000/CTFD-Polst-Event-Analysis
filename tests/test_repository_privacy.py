from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[1]


def test_repository_contains_no_private_event_markers():
    # Construct project-specific private markers at runtime so the markers
    # themselves are not committed verbatim to this public repository.
    forbidden = [
        "B" + "Sides " + "Adelaide",
        "b" + "sides_" + "adelaide",
        "ctfd-" + "backup-" + "20260729",
    ]
    text_ext = {".py", ".md", ".toml", ".txt", ".yml", ".yaml", ".json", ".sql", ".gitignore"}
    for path in ROOT.rglob("*"):
        if not path.is_file() or ".git" in path.parts or path.suffix.lower() not in text_ext:
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        for marker in forbidden:
            assert marker.lower() not in text.lower(), f"Private marker found in {path}: {marker}"


def test_only_synthetic_sql_is_versioned():
    sql_files = sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*.sql"))
    assert sql_files == ["examples/synthetic_ctfd.sql"]


def test_no_obvious_live_secret_patterns():
    patterns = [
        r"AKIA[0-9A-Z]{16}",
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
        r"ghp_[A-Za-z0-9]{30,}",
        r"github_pat_[A-Za-z0-9_]{30,}",
    ]
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.stat().st_size > 2_000_000 or ".git" in path.parts:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for pattern in patterns:
            assert re.search(pattern, text) is None, f"Potential secret pattern found in {path}"
