"""An alert never contains what it detects."""

from __future__ import annotations

from collections.abc import Sequence

from detectlib.findings import Finding

MAX_EVIDENCE_CHARS = 300


def redact(line: str, findings: Sequence[Finding], max_chars: int = MAX_EVIDENCE_CHARS) -> str:
    """Replace every candidate, fired OR suppressed, with its redacted form.

    Suppressed candidates are masked too: an allowlist entry may be wrong.
    """
    out: list[str] = []
    cursor = 0
    for f in sorted(findings, key=lambda f: f.start):
        if f.start < cursor:
            continue
        out += [line[cursor : f.start], f.redacted]
        cursor = f.end
    out.append(line[cursor:])
    return "".join(out)[:max_chars]
