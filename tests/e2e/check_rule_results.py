"""Check annotated custom rules after a real pull request scan, including line filtering."""

import json
import re
import sys
from pathlib import Path


def main(report: Path) -> None:
    expected = set()
    for file in (Path(__file__).resolve().parents[1] / "rules").iterdir():
        for number, text in enumerate(file.read_text(encoding="utf-8").splitlines(), 1):
            match = re.search(r"(?:#|//)\s*ruleid:\s*([\w.-]+)", text)
            if match:
                rule = match.group(1)
                level = "warning" if rule in {"c-taint-path-traversal", "py-taint-path-traversal"} else "error"
                expected.add((f"src/{file.name}", rule, number + 1, level))
                expected.add((f"tests/{file.name}", rule, number + 1, "note"))
    ids = {rule for _, rule, _, _ in expected}
    actual = set()
    for run in json.loads(report.read_text(encoding="utf-8"))["runs"]:
        defaults = {r["id"]: r.get("defaultConfiguration", {}).get("level", "warning")
                    for r in run["tool"]["driver"]["rules"]}
        for item in run["results"]:
            rule = item["ruleId"]
            if rule in ids:
                loc = item["locations"][0]["physicalLocation"]
                actual.add((loc["artifactLocation"]["uri"], rule, loc["region"]["startLine"],
                            item.get("level", defaults.get(rule, "warning"))))
    if not expected or actual != expected:
        raise SystemExit(f"Missing: {sorted(expected - actual)}\nUnexpected: {sorted(actual - expected)}")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
