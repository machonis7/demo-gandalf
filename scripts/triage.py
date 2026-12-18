#!/usr/bin/env python3
"""Summarize a scan for false-positive triage.

  scripts/triage.py <report-dir> [--source REPO] [--examples N] [--all]

Groups findings by tool and rule, separates what would block a pull request from advisory findings, and
writes <report-dir>/triage.md with a TP/FP column to fill in. With --source (the scanned checkout at the
same commit) each example shows the code line.
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / ".scanner"))
import to_sarif  # noqa: E402

ADVISORY_TOOLS = {"jscpd", "vulture", "cppcheck-misra"}
BLOCKING_LEVELS = {"error"}


def source_line(source: Path | None, uri: str, line: int) -> str:
    if source is None:
        return ""
    try:
        text = (source / uri).read_text(encoding="utf-8", errors="replace").splitlines()[line - 1]
    except (OSError, IndexError):
        return ""
    return " ".join(text.split())[:120]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("report_dir", type=Path)
    parser.add_argument("--source", type=Path, help="checkout of the scanned commit, to show code lines")
    parser.add_argument("--examples", type=int, default=3, help="examples per rule (default 3)")
    parser.add_argument("--all", action="store_true", help="also list advisory rules in detail")
    args = parser.parse_args()

    groups: dict = collections.defaultdict(list)
    totals = collections.Counter()
    for path in sorted(args.report_dir.glob("*.sarif")):
        data = to_sarif.read_sarif(path)
        if data is None:
            continue
        for run in data["runs"]:
            for result in run.get("results") or []:
                level = to_sarif.result_level(result, run)
                blocking = path.stem not in ADVISORY_TOOLS and level in BLOCKING_LEVELS
                phys = next(to_sarif.iter_physical_locations(result), {})
                uri = (phys.get("artifactLocation") or {}).get("uri", "?")
                line = int((phys.get("region") or {}).get("startLine", 1))
                groups[(blocking, path.stem, result.get("ruleId", "?"))].append(
                    (uri, line, " ".join(((result.get("message") or {}).get("text") or "").split())))
                totals[(path.stem, blocking)] += 1

    tools = sorted({tool for tool, _ in totals})
    out = ["# Triage", "", f"Reports: `{args.report_dir}`", "",
           "| Tool | Would block a PR | Advisory |", "|---|---:|---:|"]
    out += [f"| {t} | {totals[(t, True)]} | {totals[(t, False)]} |" for t in tools]
    out += ["", f"**Total blocking: {sum(v for (t, b), v in totals.items() if b)}**", ""]

    for blocking in (True, False):
        keys = sorted((k for k in groups if k[0] == blocking), key=lambda k: (-len(groups[k]), k[1], k[2]))
        if not keys:
            continue
        out += ["## Would block a pull request" if blocking else "## Advisory", ""]
        if not blocking and not args.all:
            out += ["| Tool | Rule | Count |", "|---|---|---:|"]
            out += [f"| {k[1]} | `{k[2]}` | {len(groups[k])} |" for k in keys] + [""]
            continue
        out += ["| Tool | Rule | Count | TP | FP | Note |", "|---|---|---:|---:|---:|---|"]
        out += [f"| {k[1]} | `{k[2]}` | {len(groups[k])} |  |  |  |" for k in keys]
        out.append("")
        for k in keys:
            out.append(f"### {k[1]} · `{k[2]}` ({len(groups[k])})")
            for uri, line, message in groups[k][: args.examples]:
                out.append(f"- `{uri}:{line}` {message[:140]}")
                code = source_line(args.source, uri, line)
                if code:
                    out.append(f"  `{code}`")
            out.append("")

    report = "\n".join(out) + "\n"
    (args.report_dir / "triage.md").write_text(report, encoding="utf-8")
    print(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
