#!/usr/bin/env python3
"""SARIF 2.1.0 helper for Gandalf.

Subcommands:
  convert    Convert clang-tidy text, ShellCheck JSON or Vulture text output to SARIF.
  normalize  Make artifact URIs repository-relative, enrich jscpd reports, drop empty files.
  filter     Keep only results that touch lines/files changed in the pull request.
  merge      Combine several SARIF files of one tool into one run (Cppcheck per-file mode).
  compile-db Copy compile_commands.json with absolute paths, sanitized for clang and Cppcheck.
  affected   List the translation units that include one of the given headers, directly or not.
  tidy-errors Extract the errors from clang-tidy output of a file that could not be analyzed.
"""

from __future__ import annotations

import argparse
import filecmp
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Set, Tuple
from urllib.parse import unquote

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

CLANG_TIDY_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+"
    r"(?P<severity>warning|error|note):\s+(?P<message>.+?)\s+"
    r"\[(?P<rule>[^\]]+)\]\s*$"
)
CLANG_NOTE_RE = re.compile(r"^(?P<file>.+?):(?P<line>\d+):(?P<col>\d+):\s+note:\s+(?P<message>.+?)\s*$")
# Assertion handlers that return (assimp: ai_assert) look to the analyzer like a program that continues after the check.
ASSERT_CALL_RE = re.compile(r"\b\w*assert\w*\s*\(", re.IGNORECASE)
# The analyzer does not follow how std::function and boost::function free the callable they store.
FUNCTION_WRAPPER_RE = re.compile(r"(^|/)(bits/std_function\.h|boost/function/[^/]+\.hpp)$")
ALLOCATED_RE = re.compile(r"\b(allocated|allocates)\b", re.IGNORECASE)
ASSUMED_NULL_RE = re.compile(r"^Assuming .*\b(is null|is equal to null|value is null|condition is false|is false)\b")
MAX_PATH_STEPS = 60
# Integer conversions behind real overflows: sizes cut to a signed type, products computed in a narrow type.
# Security patches of jq and libtiff: 4 of the 5 noticed defects. Other narrowing (double to float, ...) stays a note.
RISKY_CONVERSION_RE = re.compile(
    r"from '(size_t|ssize_t|ptrdiff_t|tmsize_t|off_t|unsigned long|long|unsigned int|uint32_t|uint64_t|int64_t)'.* to signed type")
VULTURE_RE = re.compile(
    r"^(?P<file>.+?):(?P<line>\d+): (?P<message>.+?) "
    r"\((?P<confidence>\d+)% confidence(?:, (?P<size>\d+) lines?)?\)\s*$"
)
JSCPD_FRAGMENT_RE = re.compile(
    r"(?P<file>[^\s,\[\]]+)\[(?P<start>\d+):\d+ - (?P<end>\d+):\d+\]"
)
OPENGREP_RULE_PREFIX_RE = re.compile(r"^(?:[\w-]*\.)*?rules\.(?:(?:custom|registry)\.)?")
HUNK_RE = re.compile(r"^@@ -\d+(?:,(?P<old>\d+))? \+(?P<start>\d+)(?:,(?P<count>\d+))? @@")

LineMap = Dict[str, Set[int]]


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #
def normalize_uri(raw_path: str, workspace: Path) -> str:
    """Return a repository-relative POSIX path when possible."""
    cleaned = raw_path
    if cleaned.startswith("file://"):
        # Ruff emits file URIs. Other tools can pass literal paths containing '%'.
        cleaned = unquote(cleaned[len("file://") :])
    ws = workspace.resolve()
    path = Path(cleaned)
    if path.is_absolute():
        try:
            return path.resolve().relative_to(ws).as_posix()
        except (OSError, ValueError):
            return cleaned
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    # Strip build-subdir relative prefixes (e.g. "../../src/x.cpp") when they match a workspace file.
    if cleaned.startswith("../"):
        parts = Path(cleaned).parts
        for idx, part in enumerate(parts):
            if part != "..":
                candidate = Path(*parts[idx:])
                if (ws / candidate).exists():
                    return candidate.as_posix()
                break
    return cleaned


def build_sarif(
    tool_name: str,
    info_uri: str,
    rules: Dict[str, Dict[str, Any]],
    results: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "informationUri": info_uri,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def make_location(
    uri: str,
    start_line: int,
    start_col: int = 1,
    end_line: Optional[int] = None,
    end_col: Optional[int] = None,
) -> Dict[str, Any]:
    region: Dict[str, Any] = {"startLine": max(1, start_line), "startColumn": max(1, start_col)}
    if end_line is not None:
        region["endLine"] = max(region["startLine"], end_line)
    if end_col is not None and end_line is not None:
        region["endColumn"] = max(1, end_col)
    return {
        "physicalLocation": {
            "artifactLocation": {"uri": uri, "uriBaseId": "%SRCROOT%"},
            "region": region,
        }
    }


def iter_physical_locations(result: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    """Yield every physicalLocation of a result, including data-flow steps."""
    for key in ("locations", "relatedLocations"):
        for loc in result.get(key) or []:
            phys = loc.get("physicalLocation")
            if phys:
                yield phys
    for flow in result.get("codeFlows") or []:
        for thread in flow.get("threadFlows") or []:
            for step in thread.get("locations") or []:
                phys = (step.get("location") or {}).get("physicalLocation")
                if phys:
                    yield phys


def walk_artifact_locations(node: Any) -> Iterator[Dict[str, Any]]:
    """Yield every artifactLocation object anywhere in a SARIF document."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "artifactLocation" and isinstance(value, dict):
                yield value
            elif key == "artifacts" and isinstance(value, list):
                for artifact in value:
                    if isinstance(artifact, dict) and isinstance(artifact.get("location"), dict):
                        yield artifact["location"]
            else:
                yield from walk_artifact_locations(value)
    elif isinstance(node, list):
        for item in node:
            yield from walk_artifact_locations(item)


def read_sarif(path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list) or not data["runs"]:
        return None
    return data


def write_sarif(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def sarif_files(report_dir: Path) -> List[Path]:
    return sorted(p for p in report_dir.glob("*.sarif") if p.is_file())


def result_level(result: Dict[str, Any], run: Dict[str, Any]) -> str:
    level = result.get("level")
    if level:
        return level
    rules = ((run.get("tool") or {}).get("driver") or {}).get("rules") or []
    rule: Optional[Dict[str, Any]] = None
    index = result.get("ruleIndex")
    if isinstance(index, int) and 0 <= index < len(rules):
        rule = rules[index]
    else:
        rule = next((r for r in rules if r.get("id") == result.get("ruleId")), None)
    if rule:
        default_level = (rule.get("defaultConfiguration") or {}).get("level")
        if default_level:
            return default_level
    return "warning"


# --------------------------------------------------------------------------- #
# convert
# --------------------------------------------------------------------------- #
def convert_clang_tidy(raw_text: str, workspace: Path) -> Dict[str, Any]:
    """Critical checks (listed in --warnings-as-errors) become `error`, the rest `note`."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    seen: Set[Tuple[Any, ...]] = set()
    steps: Optional[List[Dict[str, Any]]] = None  # path of the finding the following notes belong to

    for line in raw_text.splitlines():
        match = CLANG_TIDY_RE.match(line.strip())
        if not match or match.group("severity") == "note":
            note = CLANG_NOTE_RE.match(line)
            if note and steps is not None and len(steps) < MAX_PATH_STEPS \
                    and not note.group("message").startswith("expanded from macro"):
                step = make_location(normalize_uri(note.group("file"), workspace), int(note.group("line")),
                                     int(note.group("col")))
                step["message"] = {"text": note.group("message")}
                steps.append(step)
            continue
        steps = None

        raw_rule = match.group("rule")
        rule_id = raw_rule.split(",")[0].strip()
        if rule_id.startswith("clang-diagnostic-"):
            # Compiler diagnostics usually reflect the build environment, not code defects.
            level = "note"
        elif rule_id == "bugprone-sizeof-expression" and "pointer to aggregate" in match.group("message"):
            level = "warning"  # also flags the correct AcquireMemory(n, sizeof(**list)) (ImageMagick: 67 of 67)
        elif "-warnings-as-errors" in raw_rule:
            level = "error"
        elif rule_id == "bugprone-implicit-widening-of-multiplication-result" or (
                rule_id == "bugprone-narrowing-conversions" and RISKY_CONVERSION_RE.search(match.group("message"))):
            level = "warning"
        else:
            level = "note"

        uri = normalize_uri(match.group("file"), workspace)
        start_line = int(match.group("line"))
        start_col = int(match.group("col"))
        message = match.group("message").strip()

        key = (rule_id, uri, start_line, start_col, message)
        if key in seen:
            continue
        seen.add(key)

        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": rule_id},
                "helpUri": "https://clang.llvm.org/extra/clang-tidy/checks/list.html",
            },
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": message},
                "locations": [make_location(uri, start_line, start_col)],
            }
        )
        steps = results[-1]["steps"] = []

    sources: Dict[str, List[str]] = {}
    for result in results:
        path = result.pop("steps")
        if result["level"] == "error" and contradicts_assertion(result["message"]["text"], path, workspace, sources):
            result["level"] = "warning"
            result["message"]["text"] += " (only if an assertion fails)"
        elif result["level"] == "error" and leak_of_function_wrapper(result["message"]["text"], path):
            result["level"] = "warning"
            result["message"]["text"] += " (memory of std::function or boost::function)"
        if path:
            result["codeFlows"] = [{"threadFlows": [{"locations": [{"location": step} for step in path]}]}]
    return build_sarif("clang-tidy", "https://clang.llvm.org/extra/clang-tidy/", rules, results)


def leak_of_function_wrapper(message: str, path: List[Dict[str, Any]]) -> bool:
    """A leak without a named pointer whose memory was allocated only inside std::function or boost::function."""
    if message != "Potential memory leak":
        return False
    allocations = [step["physicalLocation"]["artifactLocation"]["uri"] for step in path
                   if ALLOCATED_RE.search(step["message"]["text"])]
    return bool(allocations) and all(FUNCTION_WRAPPER_RE.search(uri) for uri in allocations)


def contradicts_assertion(message: str, path: List[Dict[str, Any]], workspace: Path, sources: Dict[str, List[str]]) -> bool:
    """A null pointer that is only possible when an assertion on the path fails: the developer excluded it."""
    if "null" not in message:
        return False
    for step in path:
        if not ASSUMED_NULL_RE.search(step["message"]["text"]):
            continue
        phys = step["physicalLocation"]
        uri, line = phys["artifactLocation"]["uri"], phys["region"]["startLine"]
        if uri not in sources:
            try:
                sources[uri] = source_lines(workspace / uri)
            except OSError:
                sources[uri] = []
        if line <= len(sources[uri]) and ASSERT_CALL_RE.search(sources[uri][line - 1]):
            return True
    return False


def iter_json_arrays(raw_text: str) -> Iterator[Dict[str, Any]]:
    """Yield items from one or more concatenated JSON arrays (parallel ShellCheck output)."""
    decoder = json.JSONDecoder()
    pos = 0
    while True:
        while pos < len(raw_text) and raw_text[pos].isspace():
            pos += 1
        if pos >= len(raw_text):
            return
        chunk, pos = decoder.raw_decode(raw_text, pos)
        yield from chunk


def convert_shellcheck(raw_text: str, workspace: Path) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    level_map = {"error": "error", "warning": "warning", "info": "note", "style": "note"}

    for item in iter_json_arrays(raw_text):
        code = f"SC{item['code']}"
        start_line = int(item.get("line", 1))
        start_col = int(item.get("column", 1))
        rules.setdefault(
            code,
            {
                "id": code,
                "shortDescription": {"text": f"ShellCheck {code}"},
                "helpUri": f"https://www.shellcheck.net/wiki/{code}",
            },
        )
        results.append(
            {
                "ruleId": code,
                "level": level_map.get(item.get("level", "warning"), "warning"),
                "message": {"text": item.get("message", code)},
                "locations": [
                    make_location(
                        normalize_uri(item["file"], workspace),
                        start_line,
                        start_col,
                        int(item.get("endLine", start_line)),
                        int(item.get("endColumn", start_col)),
                    )
                ],
            }
        )

    return build_sarif("ShellCheck", "https://www.shellcheck.net/", rules, results)


def convert_vulture(raw_text: str, workspace: Path) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for line in raw_text.splitlines():
        match = VULTURE_RE.match(line.strip())
        if not match:
            continue
        message = match.group("message")
        kind = message.split(" '")[0].strip().lower().replace(" ", "-")
        if kind == "unused-import":
            # Already reported by Ruff F401.
            continue
        rule_id = f"vulture/{kind}"
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "shortDescription": {"text": f"Dead code: {kind.replace('-', ' ')}"},
                "helpUri": "https://github.com/jendrikseipp/vulture",
            },
        )
        start_line = int(match.group("line"))
        size = match.group("size")
        end_line = start_line + int(size) - 1 if size else None
        results.append(
            {
                "ruleId": rule_id,
                "level": "warning",
                "message": {"text": f"{message} ({match.group('confidence')}% confidence)"},
                "locations": [make_location(normalize_uri(match.group("file"), workspace), start_line, 1, end_line)],
            }
        )

    return build_sarif("Vulture", "https://github.com/jendrikseipp/vulture", rules, results)


CONVERTERS = {
    "clang-tidy": convert_clang_tidy,
    "shellcheck": convert_shellcheck,
    "vulture": convert_vulture,
}


def cmd_convert(args: argparse.Namespace) -> int:
    raw_path = Path(args.input)
    raw_text = raw_path.read_text(encoding="utf-8", errors="replace") if raw_path.exists() else ""
    sarif = CONVERTERS[args.tool](raw_text, Path(args.workspace))
    write_sarif(Path(args.output), sarif)
    return 0


# --------------------------------------------------------------------------- #
# normalize
# --------------------------------------------------------------------------- #
def enrich_jscpd(data: Dict[str, Any], workspace: Path) -> None:
    """jscpd only reports one fragment per clone; add the other one as relatedLocation."""
    for run in data["runs"]:
        for result in run.get("results") or []:
            text = (result.get("message") or {}).get("text", "")
            fragments = JSCPD_FRAGMENT_RE.findall(text)
            if len(fragments) < 2:
                continue
            primary = {
                (phys.get("artifactLocation", {}).get("uri"), (phys.get("region") or {}).get("startLine"))
                for phys in iter_physical_locations(result)
            }
            related = result.setdefault("relatedLocations", [])
            for idx, (raw_uri, start, end) in enumerate(fragments, start=1):
                uri = normalize_uri(raw_uri, workspace)
                if (uri, int(start)) in primary:
                    continue
                loc = make_location(uri, int(start), 1, int(end))
                loc["id"] = idx
                loc["message"] = {"text": "Duplicated fragment"}
                related.append(loc)


def shorten_opengrep_rule_ids(data: Dict[str, Any]) -> None:
    """`opt.scanner.rules.custom.py-taint-x` -> `py-taint-x` (path-derived prefixes are noise)."""
    for run in data["runs"]:
        for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
            if isinstance(rule.get("id"), str):
                rule["id"] = OPENGREP_RULE_PREFIX_RE.sub("", rule["id"])
        for result in run.get("results") or []:
            if isinstance(result.get("ruleId"), str):
                result["ruleId"] = OPENGREP_RULE_PREFIX_RE.sub("", result["ruleId"])


def dedupe_results(data: Dict[str, Any]) -> int:
    """Drop identical findings (e.g. a file compiled twice in compile_commands.json)."""
    removed = 0
    for run in data["runs"]:
        seen: Set[Tuple[Any, ...]] = set()
        unique = []
        for result in run.get("results") or []:
            phys = next(iter_physical_locations(result), {})
            key = (
                result.get("ruleId"),
                (phys.get("artifactLocation") or {}).get("uri"),
                (phys.get("region") or {}).get("startLine"),
                (result.get("message") or {}).get("text"),
            )
            if key in seen:
                removed += 1
                continue
            seen.add(key)
            unique.append(result)
        run["results"] = unique
    return removed


def apply_advisory_paths(data: Dict[str, Any], pattern: "re.Pattern[str]") -> None:
    """Findings whose primary location is test/fuzz/example code are reported as notes."""
    for run in data["runs"]:
        for result in run.get("results") or []:
            phys = next(iter_physical_locations(result), {})
            uri = (phys.get("artifactLocation") or {}).get("uri") or ""
            if pattern.search(uri):
                result["level"] = "note"


def parse_demotions(specs: List[str]) -> Dict[str, Dict[str, str]]:
    """Parse `tool:from=to` specs, e.g. `cppcheck:warning=note`."""
    demotions: Dict[str, Dict[str, str]] = {}
    for spec in specs:
        tool, _, mapping = spec.partition(":")
        src, _, dst = mapping.partition("=")
        if tool and src and dst:
            demotions.setdefault(tool, {})[src] = dst
    return demotions


def apply_demotions(data: Dict[str, Any], mapping: Dict[str, str]) -> None:
    for run in data["runs"]:
        for result in run.get("results") or []:
            level = result_level(result, run)
            if level in mapping:
                result["level"] = mapping[level]


def parse_rule_levels(specs: List[str]) -> Dict[str, List[Tuple["re.Pattern[str]", str]]]:
    """Parse `tool:regex=level` specs, e.g. `ruff:^(E|W|UP)=note`."""
    overrides: Dict[str, List[Tuple["re.Pattern[str]", str]]] = {}
    for spec in specs:
        tool, _, mapping = spec.partition(":")
        pattern, _, level = mapping.rpartition("=")
        if tool and pattern and level:
            overrides.setdefault(tool, []).append((re.compile(pattern), level))
    return overrides


def apply_rule_levels(data: Dict[str, Any], overrides: List[Tuple["re.Pattern[str]", str]]) -> None:
    for run in data["runs"]:
        for result in run.get("results") or []:
            rule_id = result.get("ruleId") or ""
            for pattern, level in overrides:
                if pattern.search(rule_id):
                    result["level"] = level
                    break


def drop_untracked(data: Dict[str, Any], tracked: Set[str]) -> int:
    """Drop findings located in files git does not track (build output, generated scripts)."""
    removed = 0
    for run in data["runs"]:
        kept = []
        for result in run.get("results") or []:
            phys = next(iter_physical_locations(result), {})
            uri = (phys.get("artifactLocation") or {}).get("uri")
            if uri is None or uri in tracked:
                kept.append(result)
            else:
                removed += 1
        run["results"] = kept
    return removed


OPENGREP_PARSE_ERROR_RE = re.compile(r"syntax error at line (?P<file>[^\n]+?):(?P<line>\d+):", re.IGNORECASE)


def parse_failure_rules(specs: List[str]) -> Dict[str, "re.Pattern[str]"]:
    """`tool:regex` specs: results of these rules mean the tool could not parse the file."""
    rules: Dict[str, "re.Pattern[str]"] = {}
    for spec in specs:
        tool, _, pattern = spec.partition(":")
        if not tool or not pattern:
            raise SystemExit(f"invalid --parse-failure-rule {spec!r}, expected tool:regex")
        rules[tool] = re.compile(pattern)
    return rules


def extract_parse_failures(data: Dict[str, Any], pattern: "re.Pattern[str]") -> List[Tuple[str, str]]:
    """Remove results whose rule says "file not parsed" and return (uri, reason) for not-analyzed.tsv.

    A parse failure is not a defect of the code under review, so it must not block a pull request,
    but the file was not (fully) analyzed and has to be visible as such.
    """
    failures: List[Tuple[str, str]] = []
    for run in data["runs"]:
        kept = []
        for result in run.get("results") or []:
            rule = result.get("ruleId") or ""
            if pattern.search(rule):
                phys = next(iter_physical_locations(result), {})
                uri = (phys.get("artifactLocation") or {}).get("uri")
                if uri:
                    failures.append((uri, f"parse error ({rule})"))
                continue
            kept.append(result)
        run["results"] = kept
    return failures


def opengrep_parse_failures(data: Dict[str, Any], workspace: Path) -> List[Tuple[str, str]]:
    """Files Opengrep reported syntax errors for: its rules, taint flows included, may miss findings there."""
    failures: List[Tuple[str, str]] = []
    for run in data["runs"]:
        for invocation in run.get("invocations") or []:
            for note in invocation.get("toolExecutionNotifications") or []:
                match = OPENGREP_PARSE_ERROR_RE.search((note.get("message") or {}).get("text") or "")
                if match:
                    uri = normalize_uri(match.group("file"), workspace)
                    failures.append((uri, f"parse error at line {match.group('line')}, {PARTLY_PARSED}"))
    return failures


# Opengrep skips the statement it cannot parse (mostly project macros) and analyzes the rest of the file.
PARTLY_PARSED = "taint flows may be missed"


def append_not_analyzed(path: Path, tool: str, entries: Iterable[Tuple[str, str]],
                        tracked: Optional[Set[str]]) -> int:
    lines = [f"{tool}\t{uri}\t{reason}\n" for uri, reason in entries if tracked is None or uri in tracked]
    if lines:
        with path.open("a", encoding="utf-8") as handle:
            handle.writelines(lines)
    return len(lines)


def complete_report(data: Dict[str, Any], tool: str) -> bool:
    """The required tools emit an explicit results array, even for a clean scan."""
    for run in data["runs"]:
        if not isinstance(run, dict) or not isinstance(run.get("results"), list):
            return False
        tool_info = run.get("tool")
        driver = tool_info.get("driver") if isinstance(tool_info, dict) else None
        if not isinstance(driver, dict) or str(driver.get("name")).casefold() != tool.casefold():
            return False
        calls = run.get("invocations", [])
        if not isinstance(calls, list) or not all(isinstance(call, dict) for call in calls):
            return False
        if any(not isinstance(r, dict) or not isinstance(r.get("ruleId"), str) or not r["ruleId"] for r in run["results"]):
            return False
    return True


def cmd_normalize(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    workspace = Path(args.workspace)
    demotions = parse_demotions(args.demote or [])
    rule_levels = parse_rule_levels(args.rule_level or [])
    advisory_paths = re.compile(args.advisory_paths) if args.advisory_paths else None
    path_exempt = {name.strip() for name in (args.advisory_paths_exempt or "").split(",") if name.strip()}
    parse_rules = parse_failure_rules(args.parse_failure_rule or [])
    not_analyzed = Path(args.not_analyzed) if args.not_analyzed else None
    pending = dict(args.required_tool)
    tracked: Optional[Set[str]] = None
    if args.tracked_files:
        tracked = set(Path(args.tracked_files).read_text(encoding="utf-8").splitlines())
    excluded: Set[str] = set()
    if args.excluded_files:
        excluded = set(Path(args.excluded_files).read_text(encoding="utf-8").splitlines())
    if not report_dir.exists():
        return 2 if pending else 0
    for path in sarif_files(report_dir):
        data = read_sarif(path)
        if data is None or (path.stem in pending and not complete_report(data, path.stem)):
            print(f"normalize: removing empty or invalid SARIF {path.name}", file=sys.stderr)
            path.unlink()
            continue
        if pending.get(path.stem) == "0":
            if any(call.get("executionSuccessful") is False
                   for run in data["runs"] for call in run.get("invocations") or []):
                pending[path.stem] = "unsuccessful"
            else:
                del pending[path.stem]
        for art in walk_artifact_locations(data):
            uri = art.get("uri")
            if isinstance(uri, str):
                norm = normalize_uri(uri, workspace)
                if norm != uri or "uriBaseId" not in art:
                    art["uri"] = norm
                    art["uriBaseId"] = "%SRCROOT%"
        ws_prefix = str(workspace.resolve()).rstrip("/") + "/"
        for run in data["runs"]:
            for result in run.get("results") or []:
                message = result.get("message") or {}
                if isinstance(message.get("text"), str):
                    message["text"] = message["text"].replace(ws_prefix, "")
        if path.stem == "opengrep":
            shorten_opengrep_rule_ids(data)
        if not_analyzed is not None:
            failures = extract_parse_failures(data, parse_rules[path.stem]) if path.stem in parse_rules else []
            if path.stem == "opengrep":
                failures += opengrep_parse_failures(data, workspace)
            listed = append_not_analyzed(not_analyzed, path.stem, failures,
                                         tracked if tracked is None else tracked - excluded)
            if listed:
                print(f"normalize: {path.stem}: {listed} file(s) could not be parsed, listed as not analyzed")
        if path.stem.startswith("jscpd"):
            enrich_jscpd(data, workspace)
        if tracked is not None and path.stem != args.keep_untracked:
            # Excluding a directory never hides a secret in it.
            removed = drop_untracked(data, tracked if path.stem == "gitleaks" else tracked - excluded)
            if removed:
                print(f"normalize: {path.stem}: dropped {removed} finding(s) in files not tracked by git or excluded")
        if path.stem in demotions:
            apply_demotions(data, demotions[path.stem])
        if path.stem in rule_levels:
            apply_rule_levels(data, rule_levels[path.stem])
        if advisory_paths is not None and path.stem not in path_exempt:
            apply_advisory_paths(data, advisory_paths)
        dedupe_results(data)
        write_sarif(path, data)
    for tool, status in pending.items():
        reason = {"0": "missing or invalid SARIF report", "unsuccessful": "SARIF reports an unsuccessful run"}.get(
            status, f"exited with code {status}")
        print(f"normalize: {tool}: {reason}", file=sys.stderr)
        if not_analyzed is None:
            return 2
        append_not_analyzed(not_analyzed, tool, [("(all files)", reason)], None)
    return 0


# --------------------------------------------------------------------------- #
# filter
# --------------------------------------------------------------------------- #
def source_lines(path: Path) -> List[str]:
    """Lines as compilers and git count them: str.splitlines() also breaks at form feeds, common in old C code."""
    return path.read_text(encoding="utf-8", errors="replace").split("\n")


def changed_lines(diff_base: str, workspace: Path) -> LineMap:
    """Map each added/modified file to the set of line numbers added in HEAD."""
    proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", "diff", "--no-color", "--no-ext-diff", "-U0", "--diff-filter=ACMR", f"{diff_base}...HEAD"],
        cwd=workspace,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return parse_unified_diff(proc.stdout)


def parse_unified_diff(diff_text: str) -> LineMap:
    lines: LineMap = {}
    current: Optional[str] = None
    body = 0  # lines left in the hunk: an added "++ i;" looks like a file header
    for line in diff_text.split("\n"):
        if body and line[:1] in ("+", "-", " "):
            body -= 1
            continue
        if line.startswith("+++ "):
            target = line[4:].strip()
            current = None if target == "/dev/null" else target[2:] if target.startswith("b/") else target
            if current is not None:
                lines.setdefault(current, set())
            continue
        match = HUNK_RE.match(line)
        if match and current is not None:
            start = int(match.group("start"))
            count = int(match.group("count")) if match.group("count") is not None else 1
            lines[current].update(range(start, start + count))
            body = count + int(match.group("old") or 1)
    return lines


def result_is_new(result: Dict[str, Any], changes: LineMap, scope: str, flows: bool = True) -> bool:
    """flows: a changed step of the data flow is enough. Not for clang-tidy: its paths pass through any branch, and
    touching one would report old findings."""
    places = iter_physical_locations(result) if flows else (
        loc["physicalLocation"] for loc in result.get("locations") or [] if loc.get("physicalLocation"))
    for phys in places:
        uri = (phys.get("artifactLocation") or {}).get("uri")
        if uri not in changes:
            continue
        if scope == "files":
            return True
        region = phys.get("region") or {}
        start = int(region.get("startLine", 1))
        end = int(region.get("endLine", start))
        if any(line in changes[uri] for line in range(start, end + 1)):
            return True
    return False


def filter_report(data: Dict[str, Any], changes: LineMap, scope: str, flows: bool = True) -> Tuple[int, int]:
    total = kept = 0
    for run in data["runs"]:
        results = run.get("results") or []
        total += len(results)
        run["results"] = [r for r in results if result_is_new(r, changes, scope, flows)]
        kept += len(run["results"])
    return total, kept


def cmd_filter(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    workspace = Path(args.workspace)
    exempt = {name.strip() for name in args.exempt.split(",") if name.strip()}
    full_dir = report_dir / "full"
    full_dir.mkdir(parents=True, exist_ok=True)

    changes = changed_lines(args.diff_base, workspace)
    for path in sarif_files(report_dir):
        data = read_sarif(path)
        if data is None:
            continue
        write_sarif(full_dir / f"{path.stem}.json", data)
        if path.stem in exempt:
            continue
        total, kept = filter_report(data, changes, args.scope, path.stem != "clang-tidy")
        print(f"filter: {path.stem}: {kept}/{total} result(s) touch changed {args.scope}")
        write_sarif(path, data)
    if args.not_analyzed and Path(args.not_analyzed).is_file():
        # Repository-wide tools (Opengrep) would otherwise list the same unparsable files in every pull request.
        path = Path(args.not_analyzed)
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
        # C/C++ targets already include the callers of changed headers. Their coverage
        # matters even when the translation units themselves were not edited.
        kept_lines = []
        for line in lines:
            row = line.split("\t", 2)
            if len(row) < 2 or row[0] in CPP_TOOLS or row[1].startswith("(") or row[1] in changes:
                kept_lines.append(line)
        path.write_text("".join(kept_lines), encoding="utf-8")
    return 0


# --------------------------------------------------------------------------- #
# not-analyzed.tsv (the gate itself is in policy.py)
# --------------------------------------------------------------------------- #
def count_results(path: Path) -> int:
    data = read_sarif(path)
    return sum(len(run.get("results") or []) for run in data["runs"]) if data else 0


def read_not_analyzed(path: Path) -> List[Tuple[str, str, str]]:
    """Read `tool<TAB>file<TAB>reason` lines written by the entrypoint, sorted and deduplicated."""
    if not path.is_file():
        return []
    entries: Set[Tuple[str, str, str]] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) == 3 and all(parts):
            entries.add((parts[0], parts[1], parts[2]))
    return sorted(entries)


CPP_TOOLS = ("clang-tidy", "cppcheck", "compile-db")


def not_analyzed_counts(entries: List[Tuple[str, str, str]], cpp_files: int) -> str:
    """`clang-tidy 36 of 243 C/C++ files (15 %) · opengrep 46 files`, one part per tool."""
    files: Dict[str, Set[str]] = {}
    for tool, uri, _ in entries:
        files.setdefault(tool, set()).add(uri)
    parts = []
    for tool in sorted(files):
        parts += [f"{tool} {uri.strip('()')}" for uri in sorted(files[tool]) if uri.startswith("(")]
        count = sum(1 for uri in files[tool] if not uri.startswith("("))
        if not count:
            continue
        if tool in CPP_TOOLS and cpp_files:
            parts.append(f"{tool} {count} of {cpp_files} C/C++ files ({round(100 * count / cpp_files)} %)")
        else:
            parts.append(f"{tool} {count} file{'s' if count != 1 else ''}")
    return " · ".join(parts)


def group_not_analyzed(entries: List[Tuple[str, str, str]]) -> List[Tuple[Tuple[str, str], int]]:
    """Count files per (tool, reason); line numbers and exit codes are folded into one reason."""
    groups: Dict[Tuple[str, str], int] = {}
    for tool, _, reason in entries:
        key = (tool, re.sub(r" at line \d+| \(exit \d+\)", "", reason))
        groups[key] = groups.get(key, 0) + 1
    return sorted(groups.items(), key=lambda item: (-item[1], item[0]))


# --------------------------------------------------------------------------- #
# merge
# --------------------------------------------------------------------------- #
def merge_sarif(reports: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Combine the runs of several reports of the same tool into one run.

    Rule indexes differ between the inputs, so results keep their ruleId and drop ruleIndex.
    """
    runs = [run for data in reports for run in data.get("runs") or []]
    if not runs:
        return None
    merged = json.loads(json.dumps(runs[0]))
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    for run in runs:
        for rule in ((run.get("tool") or {}).get("driver") or {}).get("rules") or []:
            rules.setdefault(rule.get("id", ""), rule)
        for result in run.get("results") or []:
            result = dict(result)
            result.pop("ruleIndex", None)
            results.append(result)
    merged.setdefault("tool", {}).setdefault("driver", {})["rules"] = list(rules.values())
    merged["results"] = results
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [merged]}


def cmd_merge(args: argparse.Namespace) -> int:
    reports = []
    invalid = False
    for path in map(Path, args.inputs):
        if not path.is_file():  # an unmatched shell glob after all files timed out
            continue
        data = read_sarif(path)
        if data is None or not complete_report(data, "cppcheck"):
            invalid = True
            continue
        reports.append(data)
    merged = merge_sarif(reports)
    if merged is not None:
        write_sarif(Path(args.output), merged)
    return 2 if invalid else 0


# --------------------------------------------------------------------------- #
# tidy-errors
# --------------------------------------------------------------------------- #
DIAG_HEADER_RE = re.compile(r"^\S.*?:\d+:\d+: (?P<level>fatal error|error|warning|note): ")
TIDY_ALWAYS_RE = re.compile(r"^(Error while processing |\d+ (warning|error)s?( and \d+ errors?)? generated|"
                            r"LLVM ERROR|terminate called)")
TIDY_SKIP_RE = re.compile(r"^(Suppressed \d+ warnings|Use -header-filter=|Use -system-headers )")


def tidy_error_blocks(raw_text: str, max_lines: int = 200) -> str:
    """The parts of clang-tidy output that explain why a file was not analyzed.

    A diagnostic is a block: a "file:line:col: level:" header, then its code snippet and caret lines;
    notes belong to the block before them. Error blocks are kept with their notes (compiler errors
    first, then findings promoted to errors), warning blocks are dropped entirely: on template-heavy
    code their snippets would otherwise fill the log before the first error. Without any error block
    (a crash), the end of the output is kept, where LLVM prints the reason and the stack.
    """
    blocks: List[Tuple[str, List[str]]] = []
    always: List[str] = []
    current: Optional[List[str]] = None
    keep_current = False
    for line in raw_text.splitlines():
        match = DIAG_HEADER_RE.match(line)
        if match and match.group("level") != "note":
            keep_current = match.group("level") in ("error", "fatal error")
            current = [line]
            if keep_current:
                kind = "compiler" if "[clang-diagnostic-error]" in line or match.group("level") == "fatal error" \
                    else "finding"
                blocks.append((kind, current))
            continue
        if TIDY_ALWAYS_RE.match(line) or TIDY_SKIP_RE.match(line):
            if not TIDY_SKIP_RE.match(line):
                always.append(line)
            current = None
            continue
        if current is not None and keep_current:
            current.append(line)
    if not blocks:
        tail = raw_text.splitlines()[-max_lines:]
        return "\n".join(tail) + ("\n" if tail else "")
    ordered = [line for kind in ("compiler", "finding") for k, block in blocks if k == kind for line in block]
    lines = always + ordered
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... {len(lines) - max_lines} more line(s)"]
    return "\n".join(lines) + "\n"


def cmd_tidy_errors(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_text(encoding="utf-8", errors="replace")
    sys.stdout.write(tidy_error_blocks(raw, args.max_lines))
    return 0


# --------------------------------------------------------------------------- #
# compile-db
# --------------------------------------------------------------------------- #
PATH_FLAGS = ("-I", "-isystem", "-iquote", "-idirafter", "-include", "-imacros", "--include-directory")
GCC_DROP_EXACT = frozenset({
    "-Werror", "-rdynamic", "-fconserve-stack", "-fno-allow-store-data-races",
    "-fanalyzer", "-Wno-maybe-uninitialized", "-Wlogical-op", "-Wduplicated-cond",
    "-Wuseless-cast", "-Wrestrict", "-fdirectives-only",
})
# -fopenmp: clang would need its own omp.h, and the static analyzer stops at OpenMP directives; without it the code is
# analyzed as the serial program it also is.
GCC_DROP_PREFIXES = ("-Werror=", "-l", "-Wl,", "-fconcepts-diagnostics-depth=", "-fopenmp")
CPPCHECK_SYSTEM_INCLUDES = frozenset({
    "/usr/include", "/usr/local/include", "/usr/include/c++", "/usr/include/x86_64-linux-gnu",
    "/usr/include/aarch64-linux-gnu", "/usr/include/boost",
})


def _remap_prefix(value: str, src_from: str, src_to: str) -> str:
    if src_from and src_to:
        prefix = src_from.rstrip("/")
        if value == prefix or value.startswith(prefix + "/"):
            return src_to.rstrip("/") + value[len(prefix):]
    return value


def _remap_sysroot_include(value: str, sysroot_include: str) -> str:
    if not sysroot_include:
        return value
    sr = sysroot_include.rstrip("/")
    if value == "/usr/include":
        return sr
    if value.startswith("/usr/include/"):
        return sr + value[len("/usr/include"):]
    # gandalf-prepare keeps include directories from elsewhere (/usr/lib/<arch>/glib-2.0/include) in _root/
    elsewhere = f"{sr}/_root{value}"
    return elsewhere if value.startswith("/") and os.path.isdir(elsewhere) else value


def _sysroot_cpp_flags(sysroot_include: str, is_cxx: bool) -> List[str]:
    """Build ordered -isystem flags for foreign distribution C++ / glibc headers.

    For C++ the scanner's own libstdc++ (another GCC version) is switched off with -nostdinc++,
    otherwise clang mixes both versions and fails on the first header that differs.
    """
    if not sysroot_include:
        return []
    sr = Path(sysroot_include)
    if not sr.is_dir():
        return []
    flags: List[str] = []
    cpp_root = sr / "c++"
    if is_cxx and cpp_root.is_dir():
        versions = sorted((p.name for p in cpp_root.iterdir() if p.is_dir()), key=_version_key, reverse=True)
        for ver in versions[:1]:
            flags.extend(["-nostdinc++", "-isystem", str(cpp_root / ver)])
            for arch_dir in sorted(sr.glob("*-linux-gnu")):
                arch_cpp = arch_dir / "c++" / ver
                if arch_cpp.is_dir():
                    flags.extend(["-isystem", str(arch_cpp)])
            flags.extend(["-isystem", str(cpp_root / ver / "backward")])
    for arch_dir in sorted(sr.glob("*-linux-gnu")):
        flags.extend(["-isystem", str(arch_dir)])
    flags.extend(["-isystem", str(sr)])
    return flags


def _version_key(name: str) -> Tuple[int, ...]:
    """Numeric sort key for GCC header directories ("12", "9", "13.2")."""
    return tuple(int(part) for part in re.findall(r"\d+", name)) or (-1,)


CXX_SUFFIXES = (".cc", ".cpp", ".cxx", ".c++", ".C", ".mm")


# Old C that GCC up to 13 compiles with a warning, while clang rejects the file.
LEGACY_C_FLAGS = [f"-Wno-error={name}" for name in (
    "implicit-function-declaration", "implicit-int", "int-conversion", "incompatible-function-pointer-types")]


def _is_cxx(args: List[str], source: str) -> bool:
    """True for C++ translation units (by extension, compiler name or -x/-std flags)."""
    if source.endswith(CXX_SUFFIXES) or (args and "++" in Path(args[0]).name):
        return True
    pairs = zip([""] + args, args)
    return any(a == "-xc++" or (prev == "-x" and a == "c++") or a.startswith(("-std=c++", "-std=gnu++"))
               for prev, a in pairs)


def _expand_generated_include(abs_val: str, src_to: str, generated_src_dir: str) -> List[str]:
    """Resolve out-of-tree / generated include paths mirrored under generated_src_dir."""
    if not src_to or not generated_src_dir:
        return [abs_val]
    ws_root = Path(src_to)
    gen_root = Path(generated_src_dir)
    p = Path(abs_val)
    if not gen_root.is_dir() or not p.is_relative_to(ws_root):
        return [abs_val]
    gp = gen_root / p.relative_to(ws_root)
    if not p.exists() and gp.exists():
        return [str(gp)]
    if p.exists() and gp.exists() and gp != p:
        return [abs_val, str(gp)]
    return [abs_val]


def _existing_directory(directory: Path, src_to: str, generated_src_dir: str) -> str:
    """Return a working directory that exists, for the "directory" field of an entry.

    Out-of-tree builds (dh -B build, cmake -B build) record a build directory that is not part of the
    mounted sources. clang-tidy changes into "directory" before every file and aborts with
    "LLVM ERROR: Cannot chdir" (exit 134) when it is missing. All paths in the entry are already absolute,
    so any existing directory works: its mirror under generated_src_dir, else the nearest existing parent.
    """
    if directory.is_dir():
        return str(directory)
    mirrored = Path(_expand_generated_include(str(directory), src_to, generated_src_dir)[0])
    if mirrored != directory and mirrored.is_dir():
        return str(mirrored)
    for parent in directory.parents:
        if parent.is_dir():
            return str(parent)
    return str(directory)


def absolutize_entry(
    entry: Dict[str, Any],
    src_from: str = "",
    src_to: str = "",
    sysroot_include: str = "",
    generated_src_dir: str = "",
    sanitize_clang: bool = False,
    cppcheck_mode: bool = False,
) -> Dict[str, Any]:
    """Make file and include paths absolute, remap prefixes/sysroot, and optionally sanitize flags."""
    raw_dir = _remap_prefix(entry.get("directory", "."), src_from, src_to)
    directory = Path(raw_dir)

    def absolute(value: str) -> str:
        remapped = _remap_prefix(value, src_from, src_to)
        path = Path(remapped)
        resolved = str(path if path.is_absolute() else (directory / path).resolve())
        return _remap_sysroot_include(resolved, sysroot_include)

    sysroot_prefix = sysroot_include.rstrip("/")

    def include_flag(flag: str, abs_val: str) -> str:
        """-I into the build environment's headers becomes -isystem for clang.

        With -I clang treats Boost, Thrift and SDK headers as user code: every compiler warning and
        clang-tidy check fires in them (~190k diagnostics per file on a large internal repository, minutes of CPU), and
        they are searched before the -isystem libstdc++ directories, which breaks #include_next.
        """
        if (sanitize_clang and not cppcheck_mode and sysroot_prefix and flag == "-I"
                and (abs_val == sysroot_prefix or abs_val.startswith(sysroot_prefix + "/"))):
            return "-isystem"
        return flag

    args = list(entry["arguments"]) if "arguments" in entry else shlex.split(entry.get("command", ""))
    fixed: List[str] = []
    expect_path = False
    drop_next_path = False
    for idx, arg in enumerate(args):
        if drop_next_path:
            drop_next_path = False
            continue
        if expect_path:
            expect_path = False
            abs_val = absolute(arg)
            if cppcheck_mode and (arg.rstrip("/") in CPPCHECK_SYSTEM_INCLUDES or abs_val == sysroot_include.rstrip("/")):
                # Drop bare /usr/include (-I /usr/include) for Cppcheck; keep package subdirs.
                if fixed and fixed[-1] in ("-I", "-isystem"):
                    fixed.pop()
                continue
            if fixed and fixed[-1] in ("-I", "-isystem"):
                inc_flag = include_flag(fixed.pop(), abs_val)
                for inc_dir in _expand_generated_include(abs_val, src_to, generated_src_dir):
                    fixed.extend([inc_flag, inc_dir])
            else:
                fixed.append(abs_val)
            continue

        if sanitize_clang and idx > 0 and (arg in GCC_DROP_EXACT or arg.startswith(GCC_DROP_PREFIXES)):
            continue

        if arg in PATH_FLAGS:
            if cppcheck_mode and arg == "-isystem":
                drop_next_path = True
                continue
            fixed.append(arg)
            expect_path = True
            continue

        flag = next((f for f in PATH_FLAGS if arg.startswith(f) and len(arg) > len(f)), None)
        if flag:
            val = arg[len(flag):]
            abs_val = absolute(val)
            if cppcheck_mode and (
                flag == "-isystem"
                or val.rstrip("/") in CPPCHECK_SYSTEM_INCLUDES
                or abs_val == sysroot_include.rstrip("/")
            ):
                continue
            if flag in ("-I", "-isystem"):
                for inc_dir in _expand_generated_include(abs_val, src_to, generated_src_dir):
                    fixed.append(include_flag(flag, abs_val) + inc_dir)
            else:
                fixed.append(flag + abs_val)
            continue

        fixed.append(arg)

    if sanitize_clang and fixed:
        extra = ["-Wno-enum-constexpr-conversion", "-Wno-unknown-warning-option"]
        is_cxx = _is_cxx(args, entry["file"])
        if not is_cxx:
            extra.extend(LEGACY_C_FLAGS)
        extra.extend(_sysroot_cpp_flags(sysroot_include, is_cxx))
        fixed = [fixed[0]] + extra + fixed[1:]

    source = absolute(entry["file"])
    # The source argument may be spelled differently from "file" (bear: absolute file, relative argument).
    fixed = [source if not arg.startswith("-") and absolute(arg) == source else arg for arg in fixed]
    return {"directory": _existing_directory(directory, src_to, generated_src_dir), "file": source,
            "arguments": fixed}


def one_entry_per_file(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """clang-tidy and Cppcheck repeat a file for every entry: static and shared objects, several configurations."""
    first: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        first.setdefault(os.path.normpath(os.path.join(entry.get("directory", "."), entry["file"])), entry)
    return list(first.values())


def _common_tail(left: Path, right: Path) -> int:
    """Number of equal path components, counted from the end."""
    count = 0
    for a, b in zip(reversed(left.parts), reversed(right.parts)):
        if a != b:
            break
        count += 1
    return count


def use_original_sources(entries: List[Dict[str, Any]], workspace: str, generated: str) -> List[Dict[str, Any]]:
    """Point entries of copied sources to the files in the repository.

    Some packages copy their sources before the build (expat: expat/ to src/ and srcw/), so the compiler never sees
    the files of the repository. The copy is among the generated files; its original is the repository file with the
    same name and content, the one with the most similar path if there are several. No clear original: unchanged.
    """
    if not workspace or not generated:
        return entries
    root, gen = Path(workspace), Path(generated)
    copies = {}
    for entry in entries:
        source = Path(entry["file"])
        if source.is_relative_to(root) and not source.exists() and (gen / source.relative_to(root)).is_file():
            copies[entry["file"]] = source.relative_to(root)
    if not copies:
        return entries
    by_name: Dict[str, List[Path]] = {rel.name: [] for rel in copies.values()}
    for folder, dirs, names in os.walk(root):
        dirs[:] = [name for name in dirs if name != ".git"]
        for name in by_name.keys() & set(names):
            by_name[name].append(Path(folder, name).relative_to(root))
    originals = {}
    for file, rel in copies.items():
        same = sorted(((_common_tail(rel, other), other) for other in by_name[rel.name]
                       if filecmp.cmp(root / other, gen / rel, shallow=False)), reverse=True)
        if same and (len(same) == 1 or same[0][0] > same[1][0]):
            originals[file] = (rel, *same[0])
    if originals:
        print(f"compile-db: {len(originals)} compiled file(s) are copies made by the build, the originals are analyzed")
    result = []
    for entry in entries:
        if entry["file"] not in originals:
            result.append(entry)
            continue
        rel, tail, original = originals[entry["file"]]
        copied_dir, original_dir = Path(*rel.parts[:-tail]), Path(*original.parts[:-tail])
        source = str(root / original)
        arguments: List[str] = []
        for arg in entry["arguments"]:
            flag = next((f for f in ("-I", "-isystem", "-iquote") if arg.startswith(f) and len(arg) > len(f)), "")
            value = arg[len(flag):]
            separate = not flag and bool(arguments) and arguments[-1] in ("-I", "-isystem", "-iquote")
            for base in (root / copied_dir, gen / copied_dir):
                if copied_dir.parts and (flag or separate) and Path(value).is_relative_to(base):
                    # headers of the repository first, the copy may hold generated ones
                    folder = str(root / original_dir / Path(value).relative_to(base))
                    if Path(folder).is_dir():
                        arguments += [folder, arguments[-1]] if separate else [flag + folder]
                    break
            arguments.append(source if arg == entry["file"] else arg)
        result.append({**entry, "file": source, "arguments": arguments})
    return one_entry_per_file(result)


def cmd_compile_db(args: argparse.Namespace) -> int:
    recorded = json.loads(Path(args.input).read_text(encoding="utf-8"))
    entries = one_entry_per_file(recorded)
    if len(entries) < len(recorded):
        print(f"compile-db: {len(recorded)} compiler calls for {len(entries)} files, the first of each file is used")
    out = Path(args.output_dir)
    out.mkdir(parents=True, exist_ok=True)
    clang_entries = [
        absolutize_entry(
            e,
            src_from=args.src_prefix_from or "",
            src_to=args.src_prefix_to or "",
            sysroot_include=args.sysroot_include or "",
            generated_src_dir=args.generated_src_dir or "",
            sanitize_clang=args.sanitize_clang,
            cppcheck_mode=False,
        )
        for e in entries
    ]
    clang_entries = use_original_sources(clang_entries, args.src_prefix_to or "", args.generated_src_dir or "")
    (out / "compile_commands.json").write_text(json.dumps(clang_entries, indent=1) + "\n", encoding="utf-8")

    if args.cppcheck_output_dir:
        cpp_out = Path(args.cppcheck_output_dir)
        cpp_out.mkdir(parents=True, exist_ok=True)
        cpp_entries = [
            absolutize_entry(
                e,
                src_from=args.src_prefix_from or "",
                src_to=args.src_prefix_to or "",
                sysroot_include=args.sysroot_include or "",
                sanitize_clang=False,
                cppcheck_mode=True,
            )
            for e in entries
        ]
        cpp_entries = use_original_sources(cpp_entries, args.src_prefix_to or "", args.generated_src_dir or "")
        (cpp_out / "compile_commands.json").write_text(json.dumps(cpp_entries, indent=1) + "\n", encoding="utf-8")
    return 0


# --------------------------------------------------------------------------- #
# affected
# --------------------------------------------------------------------------- #
INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*(?:include|include_next|import)[ \t]+(?:["<]([^">\n]+)[">]|(\S))', re.M)
CPP_UNITS = (".c", ".cc", ".cpp", ".cxx")


def affected_units(changed: Iterable[str], sources: Dict[str, str]) -> List[str]:
    """Translation units including a changed header, from the text of the sources ({path: content}).

    Headers are matched by file name only, so include directories do not matter: another header of the
    same name adds files to the analysis but never hides one. `#include MACRO` counts as any header.
    """
    includers: Dict[str, Set[str]] = {}
    any_header: Set[str] = set()
    for path, text in sources.items():
        for name, macro in INCLUDE_RE.findall(text):
            if macro:
                any_header.add(path)
            else:
                includers.setdefault(name.rsplit("/", 1)[-1], set()).add(path)
    affected: Set[str] = set(any_header)
    queue = list(changed) + list(any_header)
    while queue:
        for path in includers.get(queue.pop().rsplit("/", 1)[-1], ()):
            if path not in affected:
                affected.add(path)
                queue.append(path)
    return sorted(path for path in affected if path.endswith(CPP_UNITS))


def cmd_affected(args: argparse.Namespace) -> int:
    sources = {}
    for root, listing in ((args.workspace, args.files), (args.generated_src_dir, None)):
        if not root:
            continue
        base = Path(root)
        names = Path(listing).read_text(encoding="utf-8").splitlines() if listing else \
            [p.relative_to(base).as_posix() for p in base.rglob("*") if p.is_file()]
        for name in names:
            path = base / name
            if path.is_file():
                sources[name] = path.read_text(encoding="utf-8", errors="replace")
    print("\n".join(affected_units(args.headers, sources)))
    return 0


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv: Iterable[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("convert", help="Convert raw tool output to SARIF")
    p.add_argument("--tool", choices=sorted(CONVERTERS), required=True)
    p.add_argument("--input", required=True)
    p.add_argument("--output", required=True)
    p.add_argument("--workspace", default=".")
    p.set_defaults(func=cmd_convert)

    p = sub.add_parser("normalize", help="Normalize URIs and drop invalid SARIF files")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--workspace", default=".")
    p.add_argument("--demote", action="append", help="Level remap per report, e.g. cppcheck:warning=note")
    p.add_argument("--rule-level", action="append", help="Set level by ruleId regex, e.g. ruff:^(E|W)=note")
    p.add_argument("--advisory-paths", help="Regex of file paths whose findings never block (tests, fuzzing)")
    p.add_argument("--advisory-paths-exempt", default="gitleaks", help="Reports not affected by --advisory-paths")
    p.add_argument("--tracked-files", help="File listing git-tracked paths; findings elsewhere are dropped")
    p.add_argument("--excluded-files", help="File listing excluded paths; findings there are dropped, except secrets")
    p.add_argument("--keep-untracked", help="Report that keeps findings in files git no longer tracks")
    p.add_argument("--not-analyzed", help="not-analyzed.tsv to append files a tool could not parse to")
    p.add_argument("--required-tool", nargs=2, action="append", default=[], metavar=("TOOL", "EXIT_CODE"),
                   help="Expect a successful run and a readable report for this tool")
    p.add_argument("--parse-failure-rule", action="append",
                   help="tool:regex of rule ids meaning 'file not parsed', moved from findings to --not-analyzed")
    p.set_defaults(func=cmd_normalize)

    p = sub.add_parser("filter", help="Keep only results touching changed code")
    p.add_argument("--report-dir", required=True)
    p.add_argument("--workspace", default=".")
    p.add_argument("--diff-base", required=True)
    p.add_argument("--scope", choices=["lines", "files"], default="lines")
    p.add_argument("--exempt", default="gitleaks", help="Comma-separated report names never filtered")
    p.add_argument("--not-analyzed", help="not-analyzed.tsv: keep only files changed in the pull request")
    p.set_defaults(func=cmd_filter)

    p = sub.add_parser("merge", help="Combine SARIF files of one tool into one run")
    p.add_argument("--output", required=True)
    p.add_argument("inputs", nargs="*")
    p.set_defaults(func=cmd_merge)

    p = sub.add_parser("compile-db", help="Absolutize paths and sanitize flags in a compile_commands.json")
    p.add_argument("--input", required=True)
    p.add_argument("--output-dir", required=True)
    p.add_argument("--cppcheck-output-dir", help="Also emit a Cppcheck-friendly compile_commands.json")
    p.add_argument("--src-prefix-from", help="Remap build container source prefix (e.g. /workdir/src)")
    p.add_argument("--src-prefix-to", help="Target workspace root prefix")
    p.add_argument("--sysroot-include", help="Mounted foreign /usr/include directory")
    p.add_argument("--generated-src-dir", help="Mounted generated sources root mirroring workspace layout")
    p.add_argument("--sanitize-clang", action="store_true", help="Drop GCC-only/linker flags for clang-tidy")
    p.set_defaults(func=cmd_compile_db)

    p = sub.add_parser("affected", help="Translation units that include a changed header")
    p.add_argument("--workspace", default=".")
    p.add_argument("--files", required=True, help="File listing the C/C++ files of the repository")
    p.add_argument("--generated-src-dir", default="")
    p.add_argument("headers", nargs="+")
    p.set_defaults(func=cmd_affected)

    p = sub.add_parser("tidy-errors", help="Errors of clang-tidy output (for not-analyzed-logs/)")
    p.add_argument("--input", required=True)
    p.add_argument("--max-lines", type=int, default=200)
    p.set_defaults(func=cmd_tidy_errors)

    return parser.parse_args(list(argv))


def main(argv: Iterable[str]) -> int:
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
