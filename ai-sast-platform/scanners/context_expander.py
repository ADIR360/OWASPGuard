"""
Context Expansion Engine.

Provides each finding with a ±10-line code window around the matched line.
This is fed to the ML classifier and AI Security Council so they can see
variable assignments, control flow, and sanitization nearby.
"""
import logging
from pathlib import Path

log = logging.getLogger(__name__)

# Lines above and below the match to include
CONTEXT_RADIUS = 10


def expand_context(findings: list[dict], repo_path: Path) -> list[dict]:
    """
    Attach a ±5-line context_window to every finding by reading the source file.

    Side-effect: mutates findings in-place (also returns the list).
    """
    # Cache file contents to avoid reading the same file multiple times
    _file_cache: dict[str, list[str]] = {}

    for f in findings:
        file_rel = f.get("file", "")
        if not file_rel:
            continue

        # Resolve absolute path (findings store paths relative to repo root)
        abs_path = repo_path / file_rel
        if not abs_path.exists():
            # Some scanners return absolute paths already
            abs_path = Path(file_rel)

        cache_key = str(abs_path)
        if cache_key not in _file_cache:
            try:
                with open(abs_path, "r", encoding="utf-8", errors="ignore") as fp:
                    _file_cache[cache_key] = fp.readlines()
            except OSError as exc:
                log.debug("Could not read %s: %s", abs_path, exc)
                _file_cache[cache_key] = []

        lines = _file_cache[cache_key]
        line_num = f.get("line", 0)

        if line_num and lines:
            start = max(0, line_num - 1 - CONTEXT_RADIUS)   # 0-indexed
            end   = min(len(lines), line_num + CONTEXT_RADIUS)
            context = "".join(lines[start:end])
        else:
            context = f.get("code_snippet", "")

        f["context_window"] = context

        # Overwrite code_snippet with the exact matched line (1-indexed → 0-indexed)
        if line_num and lines and line_num <= len(lines):
            f["code_snippet"] = lines[line_num - 1].rstrip("\n")

    return findings
