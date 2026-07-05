"""Command-line interface for cve_triage."""
from __future__ import annotations

import argparse
import csv
import sys
from typing import List, Optional, Tuple

from .engine import TriageEngine
from .http import HttpClient
from .models import Verdict
from .output import render


def _load_pairs(path: str) -> List[Tuple[str, str]]:
    """Read (purl, cve) rows from a CSV. Blank lines, comments and the header are skipped."""
    pairs: List[Tuple[str, str]] = []
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row:
                continue
            first = row[0].strip()
            if not first or first.startswith("#"):
                continue
            if first.lower() == "purl":
                continue
            if len(row) < 2:
                raise SystemExit(f"malformed row (need purl,cve): {row!r}")
            pairs.append((first, row[1].strip()))
    return pairs


def _build_engine(args: argparse.Namespace) -> TriageEngine:
    http = HttpClient(timeout=args.timeout)
    return TriageEngine(http=http, with_severity=not args.no_severity)


def _run_triage(args: argparse.Namespace) -> int:
    if args.input:
        pairs = _load_pairs(args.input)
    elif args.purl and args.cve:
        pairs = [(args.purl, args.cve)]
    else:
        raise SystemExit("provide --input CSV, or a PURL and CVE as positionals")

    engine = _build_engine(args)
    results = engine.triage_all(pairs)
    text = render(results, args.format)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        counts = _summary(results)
        print(f"wrote {len(results)} result(s) to {args.output}  [{counts}]", file=sys.stderr)
    else:
        print(text)
    return 0


def _summary(results) -> str:
    tally = {v.value: 0 for v in Verdict}
    for r in results:
        tally[r.verdict.value] += 1
    return ", ".join(f"{k}={v}" for k, v in tally.items())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cve_triage",
        description="Triage (PURL, CVE) pairs: RELEVANT / FALSE_POSITIVE / NOT_TRACKED.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    t = sub.add_parser("triage", help="triage (PURL, CVE) pairs")
    t.add_argument("purl", nargs="?", help="a single PURL (with a CVE positional)")
    t.add_argument("cve", nargs="?", help="a single CVE id")
    t.add_argument("--input", "-i", help="CSV file with a 'purl,cve' header")
    t.add_argument("--output", "-o", help="write results to this file (default: stdout)")
    t.add_argument("--format", "-f", choices=("json", "table"), default="json",
                   help="output format (default: json)")
    t.add_argument("--no-severity", action="store_true",
                   help="skip NVD severity enrichment (faster, avoids rate limits)")
    t.add_argument("--timeout", type=int, default=20, help="HTTP timeout seconds")
    t.set_defaults(func=_run_triage)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
