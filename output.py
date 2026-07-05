"""Render triage results as JSON or a human-readable table."""
from __future__ import annotations

import json
from typing import List

from .models import TriageResult


def to_json(results: List[TriageResult], indent: int = 2) -> str:
    return json.dumps([r.to_dict() for r in results], indent=indent)


def to_table(results: List[TriageResult]) -> str:
    headers = ("PURL", "CVE", "VERDICT", "SEVERITY", "FIXED", "NOTE")
    rows = []
    for r in results:
        sev = r.severity.level if r.severity and r.severity.level else "-"
        if r.severity and r.severity.score is not None:
            sev = f"{sev} ({r.severity.score})"
        rows.append((
            r.purl,
            r.cve,
            r.verdict.value,
            sev,
            ", ".join(r.fixed_versions) or "-",
            (r.note or "").strip(),
        ))

    # Pad every column except the note, which is left unpadded so long notes don't blow out the row.
    widths = [len(h) for h in headers[:-1]]
    for row in rows:
        for i in range(len(widths)):
            widths[i] = max(widths[i], len(row[i]))

    def fmt(cols) -> str:
        fixed_cols = "  ".join(str(c).ljust(widths[i]) for i, c in enumerate(cols[:-1]))
        return f"{fixed_cols}  {cols[-1]}".rstrip()

    lines = [fmt(headers), fmt(tuple("-" * w for w in widths) + ("----",))]
    lines.extend(fmt(row) for row in rows)
    return "\n".join(lines)


def render(results: List[TriageResult], fmt: str) -> str:
    return to_table(results) if fmt == "table" else to_json(results)
