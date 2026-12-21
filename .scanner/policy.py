#!/usr/bin/env python3
"""Gate policy for Gandalf: suppressions, analysis health, quality gate and reports.

Works on the SARIF reports prepared by to_sarif.py (normalize). Subcommands:
  check-config  Validate .gandalf.yml before anything else runs.
  suppress  Fingerprint every finding and mark those accepted in .gandalf.yml as suppressed.
  health    Decide whether the analysis itself can be trusted (code of this change was not analyzed).
  gate      Quality gate + analysis health: summary.md, result.json and the exit code.
  html      Self-contained HTML report.
  annotate  GitHub workflow commands (::error file=...) for findings; works without GitHub Code Security.

Exit codes of the scanner: 0 passed, 1 quality gate failed, 2 analysis failed, 3 invalid configuration.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, NamedTuple, Optional, Set, Tuple

import to_sarif as ts

EXIT_OK, EXIT_QUALITY, EXIT_ANALYSIS, EXIT_CONFIG = 0, 1, 2, 3
FINGERPRINT_KEY = "gandalf/v1"
# Secrets are never accepted next to the change that adds them, and their lines are never hashed or shown.
SECRET_TOOLS = frozenset({"gitleaks"})
ENTRY_KEYS = frozenset({"rule", "path", "fingerprint", "also", "reason", "expires"})
MIN_REASON = 10


class ConfigError(Exception):
    """Invalid .gandalf.yml; the message lists every problem."""


class Finding(NamedTuple):
    tool: str
    run: Dict[str, Any]
    result: Dict[str, Any]

    @property
    def rule(self) -> str:
        return f"{self.tool}/{self.result.get('ruleId') or '?'}"

    @property
    def location(self) -> Tuple[str, int]:
        phys = next(ts.iter_physical_locations(self.result), {})
        uri = (phys.get("artifactLocation") or {}).get("uri") or "?"
        return uri, int((phys.get("region") or {}).get("startLine") or 1)

    @property
    def level(self) -> str:
        return ts.result_level(self.result, self.run)

    @property
    def message(self) -> str:
        return " ".join(((self.result.get("message") or {}).get("text") or "").split())

    @property
    def fingerprint(self) -> str:
        return (self.result.get("partialFingerprints") or {}).get(FINGERPRINT_KEY, "")

    @property
    def steps(self) -> List[Tuple[str, int, str]]:
        """How the program gets there, as (file, line, text)."""
        flow = next(iter(self.result.get("codeFlows") or []), {})
        thread = next(iter(flow.get("threadFlows") or []), {})
        steps = []
        for step in thread.get("locations") or []:
            location = step.get("location") or {}
            phys = location.get("physicalLocation") or {}
            text = (location.get("message") or {}).get("text") or ""
            if text and phys:
                steps.append(((phys.get("artifactLocation") or {}).get("uri") or "?",
                              int((phys.get("region") or {}).get("startLine") or 1), " ".join(text.split())))
        return steps

    @property
    def suppression(self) -> str:
        """Reason of the .gandalf.yml entry accepting this finding ("" when it is open)."""
        return next((s.get("justification") or "accepted" for s in self.result.get("suppressions") or []
                     if s.get("kind") == "external"), "")


def load_findings(data: Dict[str, Any], tool: str) -> Iterator[Finding]:
    for run in data["runs"]:
        for result in run.get("results") or []:
            yield Finding(tool, run, result)


def read_reports(report_dir: Path) -> Iterator[Tuple[Path, Dict[str, Any]]]:
    for path in ts.sarif_files(report_dir):
        data = ts.read_sarif(path)
        if data is not None:
            yield path, data


class Sources:
    """Cached source lines of the workspace."""

    def __init__(self, workspace: Path) -> None:
        self.root = workspace.resolve()
        self.cache: Dict[str, List[str]] = {}

    def lines(self, uri: str) -> List[str]:
        if uri not in self.cache:
            path = (self.root / uri).resolve()
            try:
                inside = path.is_relative_to(self.root)
                self.cache[uri] = ts.source_lines(path) if inside else []
            except OSError:
                self.cache[uri] = []
        return self.cache[uri]


# --------------------------------------------------------------------------- #
# suppress
# --------------------------------------------------------------------------- #
def context_key(finding: Finding, sources: Sources) -> str:
    """Hash of rule, path and the code at the finding: its line and the nearest non-blank neighbours.

    No line number: code added elsewhere in the file keeps the fingerprint. Editing the flagged code
    changes it, so the finding is reviewed again.
    """
    uri, line = finding.location
    if finding.tool in SECRET_TOOLS:
        parts = [str(line)]
    else:
        lines = sources.lines(uri)
        before = next((s for s in (" ".join(t.split()) for t in reversed(lines[: line - 1])) if s), "")
        after = next((s for s in (" ".join(t.split()) for t in lines[line:]) if s), "")
        parts = [before, " ".join(lines[line - 1].split()) if line <= len(lines) else "", after]
    return hashlib.sha256("\0".join([finding.rule, uri, *parts]).encode()).hexdigest()[:16]


def add_fingerprints(findings: Iterable[Finding], sources: Sources) -> None:
    """Identical code gets a counter (":2", ":3"), so one .gandalf.yml entry accepts exactly one finding.

    Findings about different names on the same code (`left` and `right` on one line) get the names in their
    fingerprint instead: with a counter, fixing the first one would pass its acceptance on to the second. Other
    fingerprints stay as they were, so existing entries keep matching.
    """
    ordered = sorted(findings, key=lambda f: (f.location, f.message))
    keys = [context_key(finding, sources) for finding in ordered]
    names: Dict[str, Set[Tuple[str, ...]]] = {}
    for finding, key in zip(ordered, keys):
        names.setdefault(key, set()).add(tuple(sorted(names_in(finding))))
    seen: Dict[str, int] = {}
    for finding, key in zip(ordered, keys):
        subjects = sorted(names_in(finding))
        if len(names[key]) > 1 and subjects:
            key = hashlib.sha256("\0".join([key, *subjects]).encode()).hexdigest()[:16]
        seen[key] = seen.get(key, 0) + 1
        value = key if seen[key] == 1 else f"{key}:{seen[key]}"
        finding.result.setdefault("partialFingerprints", {})[FINGERPRINT_KEY] = value


def load_suppressions(path: Path) -> List[Dict[str, Any]]:
    if not path.is_file():
        return []
    import yaml  # only needed when the repository has a .gandalf.yml

    class UniqueKeys(yaml.SafeLoader):
        """A second `suppressions:` would silently replace the first list."""

        def construct_mapping(self, node: Any, deep: bool = False) -> Any:
            seen: Set[Any] = set()
            for key_node, _ in node.value:
                key = self.construct_object(key_node, deep=deep)
                if key in seen:
                    raise ConfigError(f"{path.name}:{key_node.start_mark.line + 1}: '{key}' appears twice")
                seen.add(key)
            return super().construct_mapping(node, deep=deep)

    try:
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeys) or {}  # noqa: S506 (a SafeLoader)
    except (yaml.YAMLError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{path.name}: not valid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{path.name}: expected a mapping with 'version' and 'suppressions'")
    problems = [f"unknown setting '{key}' (the gate policy is central and cannot be changed here)"
                for key in data if key not in ("version", "suppressions")]
    if data.get("version") != 1:
        problems.append("'version: 1' is required")
    raw_entries = data.get("suppressions") or []
    if not isinstance(raw_entries, list):
        raise ConfigError(f"{path.name}: 'suppressions' must be a list")
    entries: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for number, raw in enumerate(raw_entries, 1):
        where = f"suppression {number}"
        if not isinstance(raw, dict):
            problems.append(f"{where}: expected a mapping")
            continue
        also = raw.get("also") or []
        entry: Dict[str, Any] = {str(k): str(v).strip() for k, v in raw.items() if v is not None and k != "also"}
        where += f" ({entry.get('rule', '?')})"
        problems += [f"{where}: unknown key '{key}'" for key in entry if key not in ENTRY_KEYS]
        problems += [f"{where}: '{key}' is required" for key in ("rule", "path", "fingerprint") if not entry.get(key)]
        reason = entry.get("reason", "")
        if len(reason) < MIN_REASON or reason.startswith("<"):
            problems.append(f"{where}: 'reason' must explain why this is not a defect")
        if entry.get("rule", "").split("/")[0] in SECRET_TOOLS:
            problems.append(f"{where}: secrets cannot be suppressed here; revoke the secret and remove it")
        if entry.get("expires"):
            try:
                datetime.date.fromisoformat(entry["expires"])
            except ValueError:
                problems.append(f"{where}: 'expires' must be YYYY-MM-DD")
        if not isinstance(also, list):
            problems.append(f"{where}: 'also' must be a list of fingerprints")
            also = []
        entry["also"] = [str(value).strip() for value in also]
        for fingerprint in filter(None, [entry.get("fingerprint", ""), *entry["also"]]):
            if fingerprint in seen:
                problems.append(f"{where}: fingerprint {fingerprint} is listed twice")
            seen.add(fingerprint)
        entries.append(entry)
    if problems:
        raise ConfigError("\n".join(f"{path.name}: {problem}" for problem in problems))
    return entries


def apply_suppressions(findings: List[Finding], entries: List[Dict[str, Any]], today: datetime.date,
                       not_analyzed: Set[Tuple[str, str]], full_scan: bool) -> List[Dict[str, Any]]:
    """Mark accepted findings and return the entries with a status.

    A missing finding proves nothing unless its file was analyzed: "stale" is only reported by a full
    scan that analyzed the file; otherwise the entry is "unverified".
    """
    by_key = {(f.rule, f.location[0], f.fingerprint): f for f in findings}
    # The fingerprint contains the rule; "also" names findings of other rules about the same problem.
    by_fingerprint = {(f.location[0], f.fingerprint): f for f in findings if f.tool not in SECRET_TOOLS}
    report = []
    for entry in entries:
        tool = entry["rule"].split("/")[0]
        matches = [by_key.get((entry["rule"], entry["path"], entry["fingerprint"])),
                   *(by_fingerprint.get((entry["path"], value)) for value in entry.get("also", []))]
        accepted = [finding for finding in matches if finding is not None]
        if entry.get("expires") and datetime.date.fromisoformat(entry["expires"]) < today:
            status = "expired"
        elif accepted:
            for finding in accepted:
                finding.result["suppressions"] = [
                    {"kind": "external", "status": "accepted", "justification": entry["reason"]}]
            status = "active"
        elif full_scan and covered(not_analyzed, tool, entry["path"]):
            status = "stale"
        else:
            status = "unverified"
        report.append({**entry, "status": status})
    return report


def cmd_check_config(args: argparse.Namespace) -> int:
    """Runs before the analysis: a typo must not cost a whole build and scan."""
    try:
        load_suppressions(Path(args.config))
    except ConfigError as exc:
        problems = str(exc).splitlines()
        for line in problems:
            print(f"::error file={Path(args.config).name}::{escape_data(line)}")
        (Path(args.report_dir) / "summary.md").write_text("\n".join([
            "## Gandalf: ❌ INVALID CONFIGURATION", "", "Nothing was scanned. Fix these entries:", "",
            *(f"- {line}" for line in problems), ""]), encoding="utf-8")
        return EXIT_CONFIG
    return EXIT_OK


def cmd_suppress(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    entries = load_suppressions(Path(args.config))  # valid: checked by check-config
    reports = list(read_reports(report_dir))
    findings = [f for path, data in reports for f in load_findings(data, path.stem)]
    add_fingerprints(findings, Sources(Path(args.workspace)))
    skipped = missing_coverage(ts.read_not_analyzed(Path(args.not_analyzed)))
    status = apply_suppressions(findings, entries, datetime.date.today(), skipped, args.scope == "full")
    for path, data in reports:
        ts.write_sarif(path, data)
    (report_dir / "suppressions.json").write_text(json.dumps(status, indent=2) + "\n", encoding="utf-8")
    if entries:
        active = sum(1 for e in status if e["status"] == "active")
        print(f"suppress: {active} of {len(entries)} .gandalf.yml entries match a finding")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# health
# --------------------------------------------------------------------------- #
# Full scan: more failed files than this and the result says little about the package. One or two odd files in a
# small package are only listed.
MAX_FAILED_SHARE = 0.2
MIN_FAILED_FILES = 3
COMPILE_ERROR_RE = re.compile(r"^(?P<file>\S.*?):\d+:\d+: (?:fatal )?error: .*\[clang-diagnostic-error\]\s*$")


def health_problems(not_analyzed: List[Tuple[str, str, str]], changes: Optional[ts.LineMap], log_dir: Path,
                    workspace: Path, cpp_analyzed: int) -> List[Tuple[str, str]]:
    """Files whose missing analysis makes a passed gate meaningless, as (file, reason).

    Pull request: changed files clang-tidy could not analyze, and files that fail to compile because
    of an error in a changed file (a broken header takes its users down with it). Files that fail for
    other reasons are old problems and only listed. In every scope, flag failed mandatory tools
    and a complete loss of C/C++ coverage.
    """
    tidy = [(uri, reason) for tool, uri, reason in not_analyzed if tool == "clang-tidy"]
    problems: Dict[str, str] = {}
    if changes is not None:
        for uri, reason in tidy:
            if uri in changes:
                problems[uri] = reason
                continue
            log = log_dir / (uri.replace("/", "_") + ".txt")
            if not log.is_file():
                continue
            for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
                match = COMPILE_ERROR_RE.match(line)
                culprit = ts.normalize_uri(match.group("file"), workspace) if match else ""
                if culprit in changes:
                    problems[uri] = f"does not compile since {culprit} changed"
                    break
    failed = len({uri for uri, _ in tidy})
    if not problems and cpp_analyzed and failed >= cpp_analyzed:
        problems["(all C/C++ files)"] = f"clang-tidy could not analyze any of {cpp_analyzed} file(s)"
    elif changes is None and failed >= MIN_FAILED_FILES and failed > MAX_FAILED_SHARE * cpp_analyzed:
        problems["(whole package)"] = f"clang-tidy could not analyze {failed} of {cpp_analyzed} C/C++ files"
    for tool, uri, reason in not_analyzed:
        if uri == "(all files)":
            problems[f"({tool})"] = reason
    return sorted(problems.items())


def common_errors(log_dir: Path, limit: int = 3) -> List[str]:
    """First compiler error of every file, counted: usually one missing header explains hundreds of files."""
    counts: Dict[str, int] = {}
    for log in sorted(log_dir.glob("*.txt")):
        for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
            if COMPILE_ERROR_RE.match(line):
                text = line.split("error: ", 1)[1].rsplit(" [", 1)[0]
                counts[text] = counts.get(text, 0) + 1
                break
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [f"- {count} file(s): `{text[:200]}`" for text, count in ordered[:limit]]


def first_compile_error(log_dir: Path, uris: List[str], workspace: Path) -> List[str]:
    """First compiler error of these files with its code lines, enough to fix it without the artifact."""
    for uri in uris:
        log = log_dir / (uri.replace("/", "_") + ".txt")
        lines = log.read_text(encoding="utf-8", errors="replace").splitlines() if log.is_file() else []
        for index, line in enumerate(lines):
            if COMPILE_ERROR_RE.match(line):
                block = [line]
                for extra in lines[index + 1: index + 12]:
                    if COMPILE_ERROR_RE.match(extra):
                        break
                    block.append(extra)
                return [text.replace(f"{workspace.resolve()}/", "") for text in block]
    return []


def cmd_health(args: argparse.Namespace) -> int:
    workspace = Path(args.workspace)
    changes = ts.changed_lines(args.diff_base, workspace) if args.diff_base else None
    report_dir = Path(args.report_dir)
    problems = health_problems(ts.read_not_analyzed(Path(args.not_analyzed)), changes,
                               report_dir / "not-analyzed-logs", workspace, args.cpp_analyzed)
    with (report_dir / "health.tsv").open("a", encoding="utf-8") as out:
        out.writelines(f"{uri}\t{reason}\n" for uri, reason in problems)
    return EXIT_OK


def read_health(report_dir: Path) -> List[Tuple[str, str]]:
    path = report_dir / "health.tsv"
    if not path.is_file():
        return []
    rows = (line.split("\t", 1) for line in path.read_text(encoding="utf-8", errors="replace").splitlines())
    return [(row[0], row[1]) for row in rows if len(row) == 2]


# --------------------------------------------------------------------------- #
# gate
# --------------------------------------------------------------------------- #
class Policy(NamedTuple):
    levels: Set[str]
    advisory: Set[str]
    mode: str
    enforced: List["re.Pattern[str]"]

    def decide(self, finding: Finding) -> str:
        """"block", "would-block" (shadow and report mode), "suppressed" or "" for one finding."""
        if finding.tool in self.advisory or finding.level not in self.levels:
            return ""
        if finding.suppression:
            return "suppressed"
        if self.mode == "enforce" or (self.mode == "shadow" and any(p.search(finding.rule) for p in self.enforced)):
            return "block"
        return "would-block"


def make_policy(args: argparse.Namespace) -> Policy:
    return Policy(
        levels={v.strip() for v in args.levels.split(",") if v.strip()},
        advisory={v.strip() for v in args.advisory.split(",") if v.strip()},
        mode=args.mode,
        enforced=[re.compile(p) for p in args.enforced_rules.split()],
    )


# Tools name the same defect differently; findings of one kind close together are one problem.
PROBLEM_KINDS = [(kind, re.compile(pattern, re.IGNORECASE)) for kind, pattern in (
    ("free", r"after (it is|it was|being) (freed|deallocated|released)|use-after-free|double.?free|deallocret|freed twice"),
    ("leak", r"\bleak|memleak|resourceLeak|va_end_missing|Unterminated"),
    ("null", r"null pointer|pointer is null|nullPointer|NullDereference"),
    ("uninit", r"uninitiali[sz]ed|garbage value|uninitvar|uninitdata"),
    ("shell syntax", r"^shellcheck/SC10\d\d "),
)]
QUOTED_NAME_RE = re.compile(r"(['`])([^\W\d][\w.:>-]*)\1")
CPPCHECK_NAME_RE = re.compile(r":\s([^\W\d][\w.:>-]*)$")
TOOL_ORDER = ("gitleaks", "clang-tidy", "cppcheck", "opengrep")
NEARBY_LINES = 3
# Steps that only repeat the control flow; the ones left explain the values.
PLAIN_STEP_RE = re.compile(r"^(Taking (true|false) branch|Entered call from|Entering loop body|Loop |Control jumps|Looping back)")
MAX_COMMENT_STEPS = 8


class Problem(NamedTuple):
    """One defect: what the developer reads, fixes or accepts once."""
    findings: List[Finding]  # the first one describes it best
    state: str

    @property
    def lead(self) -> Finding:
        return self.findings[0]

    @property
    def id(self) -> str:
        """Short name for `/gandalf accept`; keeps the counter of identical code."""
        value, _, counter = self.lead.fingerprint.partition(":")
        return value[:6] + (f":{counter}" if counter else "")


def problem_kind(finding: Finding) -> str:
    text = f"{finding.rule} {finding.message}"
    return next((kind for kind, pattern in PROBLEM_KINDS if pattern.search(text)), finding.rule)


def names_in(finding: Finding) -> Set[str]:
    return {match[2] for match in QUOTED_NAME_RE.finditer(finding.message)} | set(CPPCHECK_NAME_RE.findall(finding.message))


# One defect reported at many lines of a file: later syntax errors follow from the first one, and an escaping stack
# address is reported at every return. The second needs the same message, which names both variables.
WHOLE_FILE_RULES = {"ruff/invalid-syntax": False, "clang-tidy/clang-analyzer-core.StackAddressEscape": True}


def same_problem(first: Finding, second: Finding) -> bool:
    if first.location[0] == second.location[0] and first.rule == second.rule and first.rule in WHOLE_FILE_RULES:
        return not WHOLE_FILE_RULES[first.rule] or first.message == second.message
    distance = abs(first.location[1] - second.location[1])
    if first.location[0] != second.location[0] or distance > NEARBY_LINES or problem_kind(first) != problem_kind(second):
        return False
    names, others = names_in(first), names_in(second)
    return not names or not others or bool(names & others)


def group_problems(decided: Iterable[Tuple[Finding, str]]) -> List[Problem]:
    """Merge findings about one defect. Nothing is hidden: the other rules and lines are listed with it."""
    rank = {"block": 0, "would-block": 1, "warning": 2, "suppressed": 3}
    groups: List[List[Tuple[Finding, str]]] = []
    by_file: Dict[Tuple[str, bool], List[List[Tuple[Finding, str]]]] = {}
    for finding, state in sorted(decided, key=lambda item: (item[0].location, item[0].rule, item[0].message)):
        # Open and accepted findings never mix, secrets stay alone.
        siblings = by_file.setdefault((finding.location[0], state == "suppressed"), [])
        group = None if finding.tool in SECRET_TOOLS else next(
            (g for g in reversed(siblings) if g[0][0].tool not in SECRET_TOOLS
             and all(same_problem(member, finding) for member, _ in g)), None)
        if group is None:
            group = []
            siblings.append(group)
            groups.append(group)
        group.append((finding, state))

    def order(item: Tuple[Finding, str]) -> Tuple[int, int, int]:
        tool = item[0].tool
        return rank[item[1]], TOOL_ORDER.index(tool) if tool in TOOL_ORDER else len(TOOL_ORDER), item[0].location[1]

    problems = []
    for group in groups:
        group.sort(key=order)
        problems.append(Problem([finding for finding, _ in group], group[0][1]))
    return sorted(problems, key=lambda p: (rank[p.state], p.lead.location))


def related(problem: Problem) -> str:
    """Other rules and lines merged into this problem."""
    lead = problem.lead
    rules = sorted({f.rule for f in problem.findings} - {lead.rule})
    lines = sorted({f.location[1] for f in problem.findings} - {lead.location[1]})
    places = f"line{'s' if len(lines) > 1 else ''} {', '.join(map(str, lines))}" if lines else ""
    return "; ".join(part for part in (places, ", ".join(rules)) if part)


def short_path(finding: Finding) -> List[str]:
    steps = [f"{uri}:{line}: {text}" for uri, line, text in finding.steps if not PLAIN_STEP_RE.match(text)]
    return steps[-MAX_COMMENT_STEPS:] if len(steps) > 1 else []


def warning_section(problems: List[Problem], max_items: int = 20) -> List[str]:
    """Warnings never block and get no comment; folded, so that they do not hide what matters."""
    if not problems:
        return []
    lines = ["", f"<details><summary>Worth a look: {len(problems)} warning(s) in the changed code, they never block</summary>", ""]
    lines += [f"- {describe(p, False)}" for p in problems[:max_items]]
    if len(problems) > max_items:
        lines.append(f"- … and {len(problems) - max_items} more (see report.html)")
    return lines + ["", "</details>"]


def describe(problem: Problem, with_id: bool = True) -> str:
    finding = problem.lead
    uri, line = finding.location
    text = finding.message if len(finding.message) <= 160 else finding.message[:157] + "..."
    # Markdown would drop std::vector<int>, and @name would notify somebody.
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace("@", "@\u200b")
    also = related(problem)
    name = "" if finding.tool in SECRET_TOOLS or not with_id else f"`{problem.id}` "
    return f"{name}`{uri}:{line}` **{finding.rule}** {text}" + (f" <sub>also: {also}</sub>" if also else "")


def yaml_entry(problem: Problem) -> List[str]:
    """Ready-to-paste .gandalf.yml entry; JSON strings are valid YAML."""
    finding = problem.lead
    also = [f.fingerprint for f in problem.findings[1:]]
    return [f"  - rule: {json.dumps(finding.rule)}",
            f"    path: {json.dumps(finding.location[0])}",
            f"    fingerprint: {json.dumps(finding.fingerprint)}",
            *([f"    also: {json.dumps(also)}"] if also else []),
            '    reason: "<why this is not a defect>"']


def finding_section(title: str, problems: List[Problem], max_items: int) -> List[str]:
    if not problems:
        return []
    lines = ["", f"### {title} ({len(problems)})", ""]
    lines += [f"- {describe(p)}" for p in problems[:max_items]]
    if len(problems) > max_items:
        lines.append(f"- … and {len(problems) - max_items} more (see report.html)")
    return lines


def read_baseline(base_dir: Path) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """A partial scan cannot establish that a problem was absent."""
    before = read_json(base_dir / "problems.json", None)
    info = read_json(base_dir / "result.json", {})
    if not isinstance(before, list) or not isinstance(info, dict):
        return [], {}
    if info.get("scope") != "full" or info.get("analysis_health") != "passed":
        return [], {}
    fields = ("fingerprint", "state", "path", "rule")
    for item in before:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) for k in fields):
            return [], {}
        if not isinstance(item.get("also"), list) or not all(isinstance(v, str) for v in item["also"]):
            return [], {}
        if not isinstance(item.get("line"), int) or not isinstance(item.get("related", ""), str):
            return [], {}
    return before, info


def missing_coverage(entries: List[Tuple[str, str, str]]) -> Set[Tuple[str, str]]:
    """Check the relevant tool only. Other checks can cover the same file."""
    skipped = set()
    for tool, uri, reason in entries:
        if reason.endswith(ts.PARTLY_PARSED):
            continue  # the rest of the file was analyzed
        if tool == "compile-db":
            skipped.update({("clang-tidy", uri), ("cppcheck", uri)})
        elif uri in ("(all files)", "(flows between files)"):
            skipped.add((tool, "*"))
        else:
            skipped.add((tool, uri))
    return skipped


def covered(skipped: Set[Tuple[str, str]], tool: str, path: str) -> bool:
    return (tool, path) not in skipped and (tool, "*") not in skipped


def changes_since(base_dir: Path, problems: List[Problem], not_analyzed: List[Tuple[str, str, str]],
                  image: str) -> Tuple[List[Problem], List[Dict[str, Any]], List[str]]:
    """Compare a full scan with an earlier one: new problems, fixed problems, lines for the summary.

    Fingerprints follow the code, so a problem that only moved to another line is neither new nor fixed.
    """
    before, info = read_baseline(base_dir)
    if not info:
        return [], [], []
    known = {value for p in before for value in (p["fingerprint"], *p["also"])}
    current = {f.fingerprint for p in problems for f in p.findings}
    skipped = missing_coverage(not_analyzed)
    earlier_skipped = missing_coverage(ts.read_not_analyzed(base_dir / "not-analyzed.tsv"))
    added = [p for p in problems if p.state != "suppressed" and not known & {f.fingerprint for f in p.findings}]
    new = [p for p in added if any(covered(earlier_skipped, f.tool, f.location[0]) for f in p.findings)]
    gone = [p for p in before if p["state"] != "suppressed" and not current & {p["fingerprint"], *p["also"]}]
    fixed = [p for p in gone if covered(skipped, p["rule"].partition("/")[0], p["path"])]
    lines = ["", f"### Since the last scan{' of `' + info['commit'] + '`' if info.get('commit') else ''}: "
             f"{len(new)} new, {len(fixed)} fixed"]
    if image and info.get("image") and image != info["image"]:
        lines += ["", "The scanner was updated in between, so some of the differences may come from its rules."]
    if len(gone) > len(fixed):
        lines += ["", f"{len(gone) - len(fixed)} earlier finding(s) could not be verified with the current coverage."]
    if len(added) > len(new):
        lines += ["", f"{len(added) - len(new)} finding(s) could not be verified against the earlier coverage."]
    return new, fixed, lines


def changes_section(new: List[Problem], fixed: List[Dict[str, Any]], lines: List[str], max_items: int) -> List[str]:
    if new:
        lines = [*lines, "", "New:", "", *(f"- {describe(p)}" for p in new[:max_items])]
        if len(new) > max_items:
            lines.append(f"- … and {len(new) - max_items} more (see report.html)")
    if fixed:
        lines = [*lines, "", "<details><summary>Fixed</summary>", "",
                 *(f"- `{p['path']}:{p['line']}` **{p['rule']}**" for p in fixed[:max_items])]
        if len(fixed) > max_items:
            lines.append(f"- … and {len(fixed) - max_items} more")
        lines += ["", "</details>"]
    return lines


def git_output(workspace: Path, *args: str) -> Optional[str]:
    proc = subprocess.run(["git", "-c", "core.quotePath=false", *args], cwd=workspace, capture_output=True,
                          encoding="utf-8", errors="replace")
    return proc.stdout if proc.returncode == 0 else None


def side_effects(args: argparse.Namespace, policy: Policy, shown: List[Finding]) -> Tuple[List[Problem], str]:
    """Findings a pull request causes in lines it does not change, and the commit of the full scan they are missing in.

    A changed function can break its callers. Everything that has another possible explanation is left out: another
    scanner, files the target branch changed between that scan and the branch point, files it could not analyze, old findings next to a
    changed line (their fingerprint changes with the neighbours).
    """
    base_dir, workspace = Path(args.baseline), Path(args.workspace)
    before, info = read_baseline(base_dir)
    commit = info.get("commit")
    if not commit or not args.image or info.get("image") != args.image:
        print("side effects: no full scan by this scanner image to compare with")
        return [], ""
    fork = (git_output(workspace, "merge-base", args.diff_base, "HEAD") or "").strip()
    # The scan may be older than the branch, or newer when the branch is behind its target.
    if not fork or all(git_output(workspace, "merge-base", "--is-ancestor", *pair) is None for pair in ((commit, fork), (fork, commit))):
        print(f"side effects: the full scan of {commit} is not in the history of the target branch")
        return [], ""
    moved = set((git_output(workspace, "diff", "--name-only", commit, fork) or "").splitlines())
    skipped = missing_coverage(ts.read_not_analyzed(base_dir / "not-analyzed.tsv"))
    candidates = [f for path in sorted((Path(args.report_dir) / "full").glob("*.json")) for f in
                  load_findings(ts.read_sarif(path) or {"runs": []}, path.stem) if f.tool not in SECRET_TOOLS]
    current = {f.fingerprint.partition(":")[0] for f in candidates}
    known: Set[str] = set()
    edited: Set[Tuple[str, str]] = set()
    for problem in before:
        keys = {value.partition(":")[0] for value in (problem["fingerprint"], *problem["also"])}
        known |= keys
        if not keys <= current:
            edited |= {(problem["path"], rule) for rule in (problem["rule"], *re.split(r"[;,]\s*", problem.get("related", "")))}
    visible = {f.fingerprint for f in shown}
    found = []
    for finding in candidates:
        uri = finding.location[0]
        if (policy.decide(finding) in ("block", "would-block") and finding.fingerprint not in visible
                and finding.fingerprint.partition(":")[0] not in known and (uri, finding.rule) not in edited
                and uri not in moved and covered(skipped, finding.tool, uri)
                and not any(same_problem(other, finding) for other in shown)):
            found.append((finding, "would-block"))
    return group_problems(found), commit


def side_effect_section(problems: List[Problem], commit: str, max_items: int) -> List[str]:
    if not problems:
        return []
    return ["", f"### New in unchanged code ({len(problems)})", "",
            f"Not in the last full scan (`{commit}`), so this change probably causes them. They never block.", "",
            *(f"- {describe(p, with_id=False)}" for p in problems[:max_items]),
            *([f"- … and {len(problems) - max_items} more"] if len(problems) > max_items else [])]


def debt_section(findings: List[Finding], max_rules: int = 25) -> List[str]:
    """Existing findings by rule: hundreds of single lines do not help to plan the work."""
    if not findings:
        return []
    groups: Dict[str, List[Finding]] = {}
    for finding in findings:
        groups.setdefault(finding.rule, []).append(finding)
    ordered = sorted(groups.items(), key=lambda item: (-len(item[1]), item[0]))
    lines = ["", f"### Existing findings that would block in new code ({len(findings)})", "",
             "Pull requests are not blocked by them. Details, code and `.gandalf.yml` entries: `report.html`.", "",
             "| Rule | Findings | Files | Example |", "|---|---:|---:|---|"]
    for rule, items in ordered[:max_rules]:
        uri, line = items[0].location
        lines.append(f"| {rule} | {len(items)} | {len({f.location[0] for f in items})} | `{uri}:{line}` |")
    if len(ordered) > max_rules:
        lines.append(f"| … {len(ordered) - max_rules} more rules | {sum(len(i) for _, i in ordered[max_rules:])} | | |")
    return lines


def suppression_help(problems: List[Problem], max_items: int) -> List[str]:
    candidates = [p for p in problems if p.lead.tool not in SECRET_TOOLS][:max_items]
    if not candidates:
        return []
    lines = ["", "<details><summary><b>Not a defect?</b> Accept a finding in <code>.gandalf.yml</code></summary>", "",
             "Add the entry to `.gandalf.yml` in the repository root, replace the reason and commit it to this pull "
             "request. Each entry accepts one problem and stops applying when the flagged code changes.", "",
             "```yaml", "version: 1", "suppressions:"]
    for problem in candidates:
        uri, line = problem.lead.location
        lines += [f"  # {uri}:{line}", *yaml_entry(problem)]
    return lines + ["```", "", "</details>"]


def suppression_section(status: List[Dict[str, Any]]) -> List[str]:
    notable = [e for e in status if e["status"] in ("stale", "expired")]
    if not notable:
        return []
    lines = ["", "### Suppressions to clean up", "",
             "`stale`: the finding is gone, delete the entry. `expired`: the finding counts again.", "",
             "| Status | Rule | File | Reason |", "|---|---|---|---|"]
    return lines + [f"| {e['status']} | {cell(e['rule'])} | `{e['path']}` | {cell(e['reason'])} |" for e in notable]


def cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return default


def cmd_gate(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    policy = make_policy(args)
    decisions: List[Tuple[Finding, str]] = []
    warnings: List[Tuple[Finding, str]] = []
    shown: List[Finding] = []
    rows: List[Tuple[Any, ...]] = []
    by_rule: Dict[str, int] = {}
    for path, data in read_reports(report_dir):
        counts = {"error": 0, "warning": 0, "note": 0}
        accepted = blocking = would = 0
        total = 0
        for finding in load_findings(data, path.stem):
            total += 1
            shown.append(finding)
            by_rule[finding.rule] = by_rule.get(finding.rule, 0) + 1
            decision = policy.decide(finding)
            if decision:
                decisions.append((finding, decision))
            elif finding.level == "warning" and not finding.suppression and finding.tool not in policy.advisory:
                warnings.append((finding, "warning"))
            if finding.suppression:
                accepted += 1
                continue
            counts[finding.level if finding.level in counts else "note"] += 1
            blocking += decision == "block"
            would += decision == "would-block"
        full = report_dir / "full" / f"{path.stem}.json"
        scanned = ts.count_results(full) if full.is_file() else total
        rows.append((path.stem + (" (advisory)" if path.stem in policy.advisory else ""), scanned, total - accepted,
                     counts["error"], counts["warning"], counts["note"], accepted, blocking,
                     *([would] if policy.mode != "enforce" else [])))

    problems = group_problems(decisions)
    decided = {state: [p for p in problems if p.state == state] for state in ("block", "would-block", "suppressed")}
    health = read_health(report_dir)
    quality_failed = bool(decided["block"])
    health_failed = bool(health) and args.health == "enforce"
    code = EXIT_QUALITY if quality_failed else EXIT_ANALYSIS if health_failed else EXIT_OK
    status = read_json(report_dir / "suppressions.json", [])
    not_analyzed = ts.read_not_analyzed(Path(args.not_analyzed))

    # Passing the health thresholds does not guarantee that every target was covered.
    health_note = "no analysis failures reported"
    if health:
        health_note = f"{len(health)} problem(s), [see below](#analysis-health)"
    elif not_analyzed:
        health_note = "passed with [coverage limits](#not-analyzed)"
    health_text = "✅ PASSED" if not health else "❌ FAILED" if health_failed else "⚠️ INCOMPLETE (reported only)"
    quality_text = "❌ FAILED" if quality_failed else "ℹ️ REPORT ONLY" if policy.mode == "report" else "✅ PASSED"
    lines = [
        "## Gandalf: " + ("✅ PASSED" if code == EXIT_OK else "❌ FAILED"), "",
        "| Check | Result | |", "|---|---|---|",
        f"| Quality gate | {quality_text} | {len(decided['block'])} blocking"
        + (f", {len(decided['would-block'])} would block ({policy.mode} mode)" if policy.mode != "enforce" else "")
        + (f", {len(decided['suppressed'])} suppressed" if decided["suppressed"] else "") + " |",
        f"| Analysis health | {health_text} | {health_note} |", "",
        f"Scope: `{args.scope}` · blocking levels: `{', '.join(sorted(policy.levels)) or 'none (report only)'}`"
        f" · mode: `{args.mode}`",
    ]
    # Files outside the build are expected (tests, examples, other platforms); failures are not.
    not_built = [entry for entry in not_analyzed if entry[0] == "compile-db"]
    partly = {uri for _, uri, reason in not_analyzed if reason.endswith(ts.PARTLY_PARSED)}
    failures = [entry for entry in not_analyzed if entry[0] != "compile-db" and not entry[2].endswith(ts.PARTLY_PARSED)]
    coverage = {
        "cpp_outside_build": len({uri for _, uri, _ in not_built}),
        "opengrep_partial_files": len(partly),
        "opengrep_interfile_fallback": any(t == "opengrep" and u == "(flows between files)" for t, u, _ in failures),
        "failed_tools": sorted({t for t, u, _ in failures if u == "(all files)"}),
        "failed_files_by_tool": {
            tool: len({u for t, u, _ in failures if t == tool and not u.startswith("(")})
            for tool in sorted({t for t, u, _ in failures if not u.startswith("(")})
        },
    }
    if failures:
        lines += ["", "> [!WARNING]", f"> **Not analyzed:** {ts.not_analyzed_counts(failures, args.cpp_files)}. "
                  "Findings of these tools are missing there, see [below](#not-analyzed)."]
    if partly:
        lines += ["", f"Opengrep skipped code it cannot parse (often macros) in {len(partly)} file(s) and analyzed the rest of them."]
    if not_built:
        lines += ["", f"{len(not_built)} of {args.cpp_files} C/C++ files are not part of this build and were not analyzed"
                  + (": " + ", ".join(f"`{uri}`" for _, uri, _ in not_built) if len(not_built) <= 5 else "") + "."]
    lines += finding_section("Blocking findings", decided["block"], args.max_items)
    if any(p.lead.tool in SECRET_TOOLS for p in decided["block"]):
        lines += ["", "**Secrets:** revoke the secret first, everybody with access to the repository has it. Then remove it "
                  "and rewrite the branch: it stays in the history otherwise. Test data: `.gitleaksignore`."]
    new: List[Problem] = []
    fixed: List[Dict[str, Any]] = []
    compared = False
    effects: List[Problem] = []
    if args.scope == "full":
        if args.baseline and health:
            lines += ["", "Baseline comparison skipped because this scan is incomplete."]
        elif args.baseline:
            base_dir = Path(args.baseline)
            new, fixed, changes = changes_since(base_dir, problems, not_analyzed, args.image)
            compared = bool(changes)
            if compared:
                lines += changes_section(new, fixed, changes, args.max_items)
            elif (base_dir / "problems.json").is_file():
                lines += ["", "Baseline comparison skipped. The baseline must come from a healthy full scan."]
        lines += debt_section([p.lead for p in decided["would-block"]])
    else:
        lines += finding_section("Would block once enforced", decided["would-block"], args.max_items)
        if args.baseline and args.diff_base and not health:
            effects, scanned_commit = side_effects(args, policy, shown)
            lines += side_effect_section(effects, scanned_commit, args.max_items)
        lines += suppression_help(decided["block"] + decided["would-block"], args.max_items)
        lines += warning_section(group_problems(warnings))
    log_dir = report_dir / "not-analyzed-logs"
    if health:
        lines += ["", "### Analysis health", "",
                  "Some checks did not finish or produced unusable reports. Findings may be missing.", ""]
        lines += [f"- `{uri}`: {reason}" for uri, reason in health[: args.max_items]]
        if len(health) > args.max_items:
            lines.append(f"- … and {len(health) - args.max_items} more (see health.tsv)")
        error = first_compile_error(log_dir, [uri for uri, _ in health], Path(args.workspace))
        if error:
            lines += ["", "First error (clang; the package compiler may accept this code):", "", "```", *error, "```"]
    lines += ["", "<details><summary>Findings per tool</summary>", "",
              "| Tool | In scanned files | In scope | error | warning | note | Suppressed | Blocking |"
              + (" Would block |" if policy.mode != "enforce" else ""),
              "|---|---:|---:|---:|---:|---:|---:|---:|" + ("---:|" if policy.mode != "enforce" else "")]
    lines += ["| " + " | ".join(str(value) for value in row) + " |" for row in rows]
    lines += ["", "</details>"]
    lines += suppression_section(status)
    if not_analyzed:
        lines += ["", "### Not analyzed", "", "| Tool | Reason | Files |", "|---|---|---:|"]
        lines += [f"| {tool} | {cell(reason)} | {count} |"
                  for (tool, reason), count in ts.group_not_analyzed(not_analyzed)]
        errors = common_errors(log_dir)
        if errors:
            lines += ["", "Most common compiler errors:", "", *errors]
        lines += ["", "Full list: `not-analyzed.tsv`." + (" Compiler logs: `not-analyzed-logs/`." if log_dir.is_dir() else "")]
    summary = "\n".join(lines) + "\n"
    print(summary)
    (report_dir / "summary.md").write_text(summary, encoding="utf-8")

    (report_dir / "result.json").write_text(json.dumps({
        "exit_code": code, "quality_gate": "failed" if quality_failed else "passed",
        "analysis_health": "passed" if not health else "failed" if health_failed else "incomplete",
        "scope": args.scope, "mode": args.mode, "scanner_version": args.scanner_version,
        "commit": args.commit, "image": args.image,
        **({"new": len(new), "fixed": len(fixed)} if compared else {}),
        "blocking": [p.lead.rule for p in decided["block"]],
        "would_block": [p.lead.rule for p in decided["would-block"]],
        "suppressed": [p.lead.rule for p in decided["suppressed"]],
        "new_in_unchanged_code": [p.lead.rule for p in effects],
        "coverage": coverage,
        "not_analyzed": len(not_analyzed), "cpp_files": args.cpp_files, "findings_by_rule": by_rule,
    }, indent=2) + "\n", encoding="utf-8")
    # Input of `gandalf publish`, `/gandalf accept` and `--baseline`.
    (report_dir / "problems.json").write_text(json.dumps([{
        "id": p.id, "state": p.state, "path": p.lead.location[0], "line": p.lead.location[1], "rule": p.lead.rule,
        "message": p.lead.message, "related": related(p), "fingerprint": p.lead.fingerprint,
        "also": [f.fingerprint for f in p.findings[1:]], "reason": p.lead.suppression,
        "secret": p.lead.tool in SECRET_TOOLS, "steps": short_path(p.lead),
    } for p in problems], indent=2) + "\n", encoding="utf-8")
    return code


# --------------------------------------------------------------------------- #
# annotate
# --------------------------------------------------------------------------- #
def escape_data(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(text: str) -> str:
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def decide_all(report_dir: Path, policy: Policy) -> List[Tuple[Finding, str]]:
    pairs = ((finding, policy.decide(finding)) for path, data in read_reports(report_dir)
             for finding in load_findings(data, path.stem))
    return [(finding, state) for finding, state in pairs if state]


def cmd_annotate(args: argparse.Namespace) -> int:
    """GitHub shows at most 10 errors and 10 warnings per step. Findings that never block stay in the report."""
    report_dir = Path(args.report_dir)
    output: Dict[str, List[str]] = {"error": [], "warning": []}
    for problem in group_problems(decide_all(report_dir, make_policy(args))):
        if problem.state == "suppressed":
            continue
        uri, line = problem.lead.location
        kind, suffix = ("error", "") if problem.state == "block" else ("warning", " (would block)")
        output[kind].append(f"::{kind} file={escape_property(uri)},line={line},"
                            f"title={escape_property(problem.lead.rule + suffix)}::{escape_data(problem.lead.message)}")
    for uri, reason in read_health(report_dir):
        location = "" if uri.startswith("(") else f" file={escape_property(uri)},line=1,title=Not analyzed"
        output["error"].append(f"::error{location}::{escape_data(reason)}")
    for lines in output.values():
        for text in lines[: args.limit]:
            print(text)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# html
# --------------------------------------------------------------------------- #
HTML_TEMPLATE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>__TITLE__</title><style>
:root{color-scheme:light dark;--line:#8884;--dim:#888}
body{font:14px/1.5 system-ui,sans-serif;margin:24px auto;max-width:1200px;padding:0 16px}
h1{font-size:20px;margin:0}header p{color:var(--dim);margin:4px 0 16px}
form{display:flex;gap:8px;flex-wrap:wrap;position:sticky;top:0;padding:8px 0;background:Canvas}
input,select,button{font:inherit;padding:4px 8px}input{flex:1;min-width:200px}
details{border-top:1px solid var(--line);padding:6px 0}summary{cursor:pointer;overflow-wrap:anywhere}
b.block{color:#c62828}b.would-block{color:#b26a00}b.suppressed{color:var(--dim)}
code,pre{font:12px/1.5 ui-monospace,monospace}pre{overflow:auto;padding:8px;border:1px solid var(--line)}
mark{display:inline-block;min-width:100%;background:#f9a82540;color:inherit}.dim{color:var(--dim)}table{border-collapse:collapse}td,th{padding:2px 12px 2px 0;text-align:left}
</style></head><body><header><h1>__TITLE__</h1><p id="meta"></p></header>
<form onsubmit="return false"><input id="q" placeholder="Filter by id, file, rule, message or reason" aria-label="Filter">
<select id="state" aria-label="State"></select><select id="tool" aria-label="Tool"></select>
<select id="level" aria-label="Level"></select></form><p id="count" class="dim"></p><main id="list"></main>
<button id="more" hidden>Show more</button><section id="extra"></section>
<script type="application/json" id="data">__DATA__</script><script>
const D=JSON.parse(document.getElementById('data').textContent),$=i=>document.getElementById(i);
const el=(t,c,x)=>{const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e};
$('meta').textContent=D.meta;
const STATE={'block':'blocking','would-block':'would block','suppressed':'suppressed','':'other'};
const fill=(id,label,vals,names={})=>{$(id).append(new Option(label,'*'));vals.forEach(v=>$(id).append(new Option(names[v]??v,v)))};
fill('state','All states',Object.keys(STATE),STATE);fill('tool','All tools',[...new Set(D.findings.map(f=>f.tool))]);
fill('level','All levels',['error','warning','note']);
let shown=200;
function draw(){const q=$('q').value.toLowerCase(),pick=(id,v)=>$(id).value==='*'||$(id).value===v;
const rows=D.findings.filter(f=>pick('state',f.state)&&pick('tool',f.tool)&&pick('level',f.level)&&(!q||[f.id,f.path,f.rule,f.message,f.reason].join(' ').toLowerCase().includes(q)));
$('count').textContent=rows.length+' of '+D.findings.length+' findings';$('list').replaceChildren(...rows.slice(0,shown).map(row));
$('more').hidden=rows.length<=shown}
function row(f){const d=el('details'),s=el('summary');s.append(el('b',f.state,f.state?STATE[f.state]:f.level),' ',...(f.id?[el('code','',f.id),' ']:[]),el('code','',f.path+':'+f.line),' ',el('span','dim',f.rule),' ',f.message);
d.append(s);d.ontoggle=()=>{if(d.dataset.open)return;d.dataset.open=1;
if(f.reason)d.append(el('p','','Accepted: '+f.reason));
if(f.code){const p=el('pre');f.code.forEach((t,i)=>{const n=f.first+i;p.append(el(n===f.line?'mark':'span','',String(n).padStart(6)+'  '+t),'\\n')});d.append(p)}
if(f.steps)d.append(el('p','dim','How the program gets there:'),el('pre','',f.steps.join('\\n')));
if(f.also)d.append(el('p','dim','Same problem, line and rule:'),el('pre','',f.also.join('\\n')));
if(f.yaml)d.append(el('p','dim','Not a defect? Entry for .gandalf.yml:'),el('pre','',f.yaml))};return d}
['q','state','tool','level'].forEach(i=>$(i).addEventListener('input',()=>{shown=200;draw()}));
$('more').onclick=()=>{shown+=500;draw()};
function table(title,head,rows){if(!rows.length)return;const t=el('table'),h=el('tr');head.forEach(x=>h.append(el('th','',x)));t.append(h);
rows.forEach(r=>{const tr=el('tr');r.forEach(x=>tr.append(el('td','',x)));t.append(tr)});$('extra').append(el('h2','',title),t)}
table('Analysis health',['File','Problem'],D.health);table('Suppressions',['Status','Rule','File','Reason'],D.suppressions);
table('Not analyzed',['Tool','File','Reason'],D.not_analyzed);draw();
</script></body></html>
"""


def cmd_html(args: argparse.Namespace) -> int:
    report_dir = Path(args.report_dir)
    policy = make_policy(args)
    sources = Sources(Path(args.workspace))
    order = {"block": 0, "would-block": 1, "": 2, "suppressed": 3}
    levels = {"error": 0, "warning": 1, "note": 2}
    items = []
    others = [Problem([finding], "") for path, data in read_reports(report_dir)
              for finding in load_findings(data, path.stem) if not policy.decide(finding)]
    for problem in [*group_problems(decide_all(report_dir, policy)), *others]:
        finding = problem.lead
        uri, line = finding.location
        state = "suppressed" if finding.suppression else problem.state
        item: Dict[str, Any] = {"tool": finding.tool, "rule": finding.rule, "level": finding.level, "path": uri,
                                "line": line, "message": finding.message, "state": state}
        if finding.suppression:
            item["reason"] = finding.suppression
        if len(finding.steps) > 1 and finding.level != "note":
            item["steps"] = [f"{path}:{number}: {text}" for path, number, text in finding.steps]
        if len(problem.findings) > 1:
            item["also"] = [f"{f.location[1]}: {f.rule}: {f.message}" for f in problem.findings[1:]]
        if finding.tool not in SECRET_TOOLS:
            first = max(1, line - 3)
            item.update(first=first, code=[text[:300] for text in sources.lines(uri)[first - 1: line + 3]])
            if state in ("block", "would-block"):
                item["id"] = problem.id
                item["yaml"] = "\n".join(yaml_entry(problem))
        items.append(item)
    items.sort(key=lambda i: (order[i["state"]], levels.get(i["level"], 2), i["path"], i["line"]))
    data_json = json.dumps({
        "meta": args.meta, "findings": items, "health": read_health(report_dir),
        "suppressions": [[e["status"], e["rule"], e["path"], e["reason"]]
                         for e in read_json(report_dir / "suppressions.json", [])],
        "not_analyzed": ts.read_not_analyzed(Path(args.not_analyzed)),
    }).replace("<", "\\u003c")  # source code must not end the script element
    page = HTML_TEMPLATE.replace("__TITLE__", "Gandalf report").replace("__DATA__", data_json)
    (report_dir / "report.html").write_text(page, encoding="utf-8")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv: Iterable[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    def command(name: str, func: Any, gate_options: bool = False) -> argparse.ArgumentParser:
        p = sub.add_parser(name)
        p.add_argument("--report-dir", required=True)
        p.add_argument("--workspace", default=".")
        p.add_argument("--not-analyzed", default="")
        if gate_options:
            p.add_argument("--levels", default="error")
            p.add_argument("--advisory", default="jscpd,vulture")
            p.add_argument("--mode", choices=["enforce", "shadow", "report"], default="enforce")
            p.add_argument("--enforced-rules", default="",
                           help="Space-separated tool/rule regexes blocking in shadow mode")
        p.set_defaults(func=func)
        return p

    p = command("check-config", cmd_check_config)
    p.add_argument("--config", default=".gandalf.yml")

    p = command("suppress", cmd_suppress)
    p.add_argument("--config", default=".gandalf.yml")
    p.add_argument("--scope", default="lines")

    p = command("health", cmd_health)
    p.add_argument("--diff-base", default="", help="Pull request base; empty for a full scan")
    p.add_argument("--cpp-analyzed", type=int, default=0, help="Number of files given to clang-tidy")

    p = command("gate", cmd_gate, gate_options=True)
    p.add_argument("--scope", default="lines")
    p.add_argument("--health", choices=["enforce", "warn"], default="enforce")
    p.add_argument("--cpp-files", type=int, default=0)
    p.add_argument("--scanner-version", default="dev")
    p.add_argument("--max-items", type=int, default=50)
    p.add_argument("--baseline", default="", help="Reports of an earlier full scan (problems.json, result.json)")
    p.add_argument("--diff-base", default="", help="Pull request base, to find what it causes in unchanged code")
    p.add_argument("--commit", default="")
    p.add_argument("--image", default="", help="Id of the scanner image")

    p = command("annotate", cmd_annotate, gate_options=True)
    p.add_argument("--limit", type=int, default=10)

    p = command("html", cmd_html, gate_options=True)
    p.add_argument("--meta", default="")
    return parser.parse_args(list(argv))


def main(argv: Iterable[str]) -> int:
    args = parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
