#!/usr/bin/env python3
"""Gandalf in GitHub pull requests: `gandalf publish` and the comment command `/gandalf accept`.

Uses only the REST API with a normal token (no GitHub Code Security), so it also works outside GitHub Actions.

Environment: GH_TOKEN, GITHUB_API_URL (GitHub Enterprise Server), GANDALF_BOT (login that owns the token).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

SUMMARY_MARK = "<!-- gandalf-report -->"
DATA_RE = re.compile(r"<!-- gandalf-data:([A-Za-z0-9+/=]*) -->")
HEAD_RE = re.compile(r"<!-- gandalf-head:([0-9a-f]{40}) -->")
COMMENT_RE = re.compile(r"^<!-- gandalf:(?P<key>\S+) (?P<state>open|closed) -->")
HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
ID_RE = re.compile(r"^[0-9a-f]{6}(:\d+)?$")
OPEN_STATES = ("block", "would-block")
MAX_SUMMARY = 45000  # GitHub accepts 65536 characters, the data block needs the rest
MAX_DATA_PROBLEMS = 60
MIN_REASON, MAX_REASON = 10, 500
CONFIG = ".gandalf.yml"
USAGE = "Usage: `/gandalf accept <id> [<id> ...] -- <why this is not a defect>`"


class GitHubError(Exception):
    def __init__(self, message: str, status: int = 0) -> None:
        super().__init__(message)
        self.status = status


class GitHub:
    def __init__(self, repo: str) -> None:
        if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo):
            raise GitHubError(f"invalid repository '{repo}', expected owner/name")
        self.api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
        self.token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
        self.bot = os.environ.get("GANDALF_BOT", "github-actions[bot]")
        self.repo = repo
        if not self.token:
            raise GitHubError("GH_TOKEN is not set")

    def call(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Any:
        url = f"{self.api}/repos/{self.repo}/{path}"
        request = urllib.request.Request(url, method=method, data=None if body is None else json.dumps(body).encode(), headers={
            "Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
            "Content-Type": "application/json", "User-Agent": "gandalf"})
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                data = response.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:500]
            raise GitHubError(f"{method} {path}: HTTP {exc.code}: {detail}", exc.code) from exc
        except urllib.error.URLError as exc:
            raise GitHubError(f"{method} {path}: {exc.reason}") from exc
        return json.loads(data) if data else None

    def pages(self, path: str) -> Iterator[Dict[str, Any]]:
        page = 1
        while True:
            items = self.call("GET", f"{path}?per_page=100&page={page}")
            yield from items
            if len(items) < 100:
                return
            page += 1

    def own(self, comment: Dict[str, Any]) -> bool:
        return (comment.get("user") or {}).get("login") == self.bot

    def summary_comment(self, number: int) -> Optional[Dict[str, Any]]:
        return next((c for c in self.pages(f"issues/{number}/comments")
                     if self.own(c) and c["body"].startswith(SUMMARY_MARK)), None)


# --------------------------------------------------------------------------- #
# publish
# --------------------------------------------------------------------------- #
def plain(text: str) -> str:
    """Tool messages quote source code: no mentions, HTML or markers from there."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace("@", "@\u200b")


def encode_problems(problems: List[Dict[str, Any]]) -> str:
    """What `/gandalf accept` needs to write an entry, hidden in the summary comment."""
    keys = ("id", "path", "line", "rule", "fingerprint", "also", "secret")
    data = [{key: p[key] for key in keys} for p in problems if p["state"] in OPEN_STATES][:MAX_DATA_PROBLEMS]
    return f"<!-- gandalf-data:{base64.b64encode(json.dumps(data).encode()).decode()} -->"


def decode_problems(body: str) -> List[Dict[str, Any]]:
    match = DATA_RE.search(body)
    try:
        return json.loads(base64.b64decode(match.group(1))) if match else []
    except ValueError:
        return []


def accept_hint(problem: Dict[str, Any]) -> str:
    return f"/gandalf accept {problem['id']} -- <why this is not a defect>"


def comment_body(problem: Dict[str, Any]) -> str:
    label = "❌ **Blocking**" if problem["state"] == "block" else "⚠️ **Would block once enforced**"
    lines = [f"<!-- gandalf:{problem['fingerprint']} open -->", f"{label} · `{problem['rule']}`", "", plain(problem["message"])]
    if problem.get("steps"):
        lines += ["", "<details><summary>How it happens</summary>", "", "```", *problem["steps"], "```", "", "</details>"]
    if problem["related"]:
        lines += ["", f"<sub>also: {problem['related']}</sub>"]
    if problem["secret"]:
        lines += ["", "Revoke this secret first, then remove it and rewrite the branch: it stays in the history otherwise."]
    else:
        lines += ["", "Not a defect? Comment on the pull request:", "", "```", accept_hint(problem), "```"]
    return "\n".join(lines)


def closed_body(body: str, text: str) -> str:
    """Closed comment: the original stays readable, but folded."""
    key = COMMENT_RE.match(body).group("key")  # type: ignore[union-attr]
    original = COMMENT_RE.sub("", body, count=1).strip()
    return f"<!-- gandalf:{key} closed -->\n{text}\n\n<details><summary>Original finding</summary>\n\n{original}\n\n</details>"


def diff_lines(patch: str) -> Set[int]:
    """Lines of the new file that GitHub accepts comments on."""
    lines: Set[int] = set()
    number = 0
    for text in patch.split("\n"):
        hunk = HUNK_RE.match(text)
        if hunk:
            number = int(hunk.group(1))
        elif number and not text.startswith(("-", "\\")):
            lines.add(number)
            number += 1
    return lines


def publish_summary(github: GitHub, number: int, summary: str, problems: List[Dict[str, Any]], commit: str) -> None:
    if len(summary) > MAX_SUMMARY:
        summary = summary[:MAX_SUMMARY] + "\n\n… shortened, see the full report.\n"
    # The commit the ids belong to: `/gandalf accept` refuses them once the pull request moved on.
    body = "\n".join([SUMMARY_MARK, summary, f"<!-- gandalf-head:{commit} -->", encode_problems(problems)])
    existing = github.summary_comment(number)
    if existing is None:
        github.call("POST", f"issues/{number}/comments", {"body": body})
    else:
        github.call("PATCH", f"issues/comments/{existing['id']}", {"body": body})


def publish_lines(github: GitHub, number: int, commit: str, problems: List[Dict[str, Any]], complete: bool,
                  limit: int, skipped: Set[str]) -> Tuple[int, int]:
    """One comment per problem, across pushes: new ones as one review, vanished ones are closed. Returns both counts."""
    wanted = {p["fingerprint"]: p for p in problems if p["state"] in OPEN_STATES}
    accepted = {p["fingerprint"]: p for p in problems if p["state"] == "suppressed"}
    closed = 0
    known: Set[str] = set()
    for comment in github.pages(f"pulls/{number}/comments"):
        match = COMMENT_RE.match(comment["body"])
        if not github.own(comment) or not match:
            continue
        key, state = match.group("key"), match.group("state")
        known.add(key)
        if key in wanted:
            body = comment_body(wanted[key])
        elif state == "closed" or not (key in accepted or (complete and comment.get("path") not in skipped)):
            continue  # without a complete analysis a missing finding proves nothing
        elif key in accepted:
            body = closed_body(comment["body"], f"☑️ Accepted in `{CONFIG}`: {plain(accepted[key]['reason'])}")
        else:
            body = closed_body(comment["body"], f"✅ No longer reported in {commit[:7]}")
        if body != comment["body"]:
            github.call("PATCH", f"pulls/comments/{comment['id']}", {"body": body})
            closed += key not in wanted
    new = [p for key, p in wanted.items() if key not in known][:limit]
    if not new:
        return 0, closed
    allowed = {f["filename"]: diff_lines(f.get("patch") or "") for f in github.pages(f"pulls/{number}/files")}
    comments = [{"path": p["path"], "line": p["line"], "side": "RIGHT", "body": comment_body(p)}
                for p in new if p["line"] in allowed.get(p["path"], ())]
    if comments:
        github.call("POST", f"pulls/{number}/reviews", {"commit_id": commit, "event": "COMMENT", "comments": comments})
    return len(comments), closed


def publish(repo: str, number: int, commit: str, reports: Path, report_url: str, limit: int) -> str:
    github = GitHub(repo)
    summary_file = reports / "summary.md"
    if not summary_file.is_file():
        raise GitHubError(f"no summary.md in {reports}: the scan did not finish")
    head = github.call("GET", f"pulls/{number}")["head"]["sha"]
    if head != commit:  # an old run was started again, or somebody pushed during the scan
        return f"skipped, {commit[:7]} is not the last commit of the pull request ({head[:7]})"
    problems = read_json(reports / "problems.json", None)
    result = read_json(reports / "result.json", {})
    if result.get("commit") and not commit.startswith(result["commit"]):
        raise GitHubError("the report is for a different commit")
    if result.get("analysis_health") == "passed" and not isinstance(problems, list):
        raise GitHubError("missing or invalid problems.json for a successful scan")
    problems = problems or []
    complete = result.get("analysis_health") == "passed"
    skipped: Set[str] = set()
    listing = reports / "not-analyzed.tsv"
    if listing.is_file():
        for line in listing.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split("\t", 2)
            if len(parts) != 3 or parts[1].startswith("("):
                complete = False
            else:
                skipped.add(parts[1])
    elif result.get("not_analyzed"):
        complete = False
    summary = summary_file.read_text(encoding="utf-8")
    if any(p["state"] in OPEN_STATES and not p["secret"] for p in problems):
        summary += "\nAccept a finding: comment `/gandalf accept <id> -- <why this is not a defect>`.\n"
    if report_url:
        summary += f"\n[Full report (report.html, SARIF, logs)]({report_url}) · commit {commit[:7]}\n"
    publish_summary(github, number, summary, problems, commit)
    new, closed = publish_lines(github, number, commit, problems, complete, limit, skipped)
    return f"summary updated, {new} new comment(s) on lines, {closed} closed"


def read_json(path: Path, default: Any) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return default


# --------------------------------------------------------------------------- #
# /gandalf accept
# --------------------------------------------------------------------------- #
class Rejected(Exception):
    """The command cannot be carried out; the message is the answer to the user."""


def parse_command(body: str, problems: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], str]:
    words = body.split()
    if words[:2] != ["/gandalf", "accept"]:
        raise Rejected(f"Unknown command. {USAGE}")
    by_id: Dict[str, List[Dict[str, Any]]] = {}
    for problem in problems:
        by_id.setdefault(problem["id"], []).append(problem)
    words = words[2:]
    explicit = "--" in words  # ids before it, the reason after it
    chosen: List[Dict[str, Any]] = []
    while words:
        name = words[0].strip("`,")
        if name == "--":
            words.pop(0)
            break
        if not explicit and not ID_RE.match(name):
            break
        if name not in by_id:
            # A typo must not become the start of the reason while the other ids are accepted.
            raise Rejected(f"No open finding `{plain(name)}` in the last report of this pull request, nothing was "
                           "accepted. If the reason starts with a word like `facade`, put `--` before it.")
        if len(by_id[name]) > 1:
            raise Rejected(f"`{name}` is ambiguous, please add the entry from the summary by hand.")
        if by_id[name][0] not in chosen:
            chosen.append(by_id[name][0])
        words.pop(0)
    reason = " ".join(words).strip("`").strip()
    if not chosen:
        raise Rejected(f"Which finding? {USAGE}")
    if any(p["secret"] for p in chosen):
        raise Rejected("Secrets cannot be accepted: revoke the secret and remove it from the branch.")
    if len(reason) < MIN_REASON or reason.startswith("<"):
        raise Rejected(f"Please write why this is not a defect. {USAGE}")
    if len(reason) > MAX_REASON:
        raise Rejected(f"The reason is longer than {MAX_REASON} characters.")
    return chosen, reason


def quote(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False)  # JSON strings are valid YAML


def add_entries(text: str, problems: List[Dict[str, Any]], reason: str, note: str) -> str:
    """Append entries as text: comments and formatting of the file stay as they are."""
    if not text.strip():
        text = "version: 1\nsuppressions:\n"
    text = re.sub(r"^suppressions:[ \t]*\[\][ \t]*$", "suppressions:", text, flags=re.MULTILINE).rstrip() + "\n"
    top = [line for line in text.splitlines() if line and not line[0].isspace() and not line.startswith(("#", "-"))]
    if not top or not re.fullmatch(r"suppressions:\s*(#.*)?", top[-1]):
        raise Rejected(f"`{CONFIG}` does not end with the `suppressions:` list, please add the entry by hand.")
    section = text[text.rindex("suppressions:"):]
    item = re.search(r"^( *)- ", section, re.MULTILINE)
    indent = item.group(1) if item else "  "
    for problem in problems:
        # Any quoting, and the other findings of the problem; "abc" must not match "abc:2".
        if any(re.search(r"(?<![\w:])" + re.escape(key) + r"(?![\w:])", text) for key in (problem["fingerprint"], *problem["also"])):
            raise Rejected(f"`{problem['id']}` is already in `{CONFIG}`. If its entry expired, update it there.")
        text += (f"{indent}# {problem['path']}:{problem['line']}, {note}\n"
                 + f"{indent}- rule: {quote(problem['rule'])}\n"
                 + f"{indent}  path: {quote(problem['path'])}\n"
                 + f"{indent}  fingerprint: {quote(problem['fingerprint'])}\n"
                 + (f"{indent}  also: {quote(problem['also'])}\n" if problem["also"] else "")
                 + f"{indent}  reason: {quote(reason)}\n")
    return text


def accept(repo: str, number: int, comment_id: int, body: str, user: str, workflow: str) -> str:
    """Answer one `/gandalf ...` comment. Never runs or checks out code of the pull request."""
    github = GitHub(repo)
    try:
        answer = commit_acceptance(github, number, body, user)
    except Rejected as exc:
        github.call("POST", f"issues/comments/{comment_id}/reactions", {"content": "confused"})
        github.call("POST", f"issues/{number}/comments", {"body": str(exc)})
        return f"rejected: {exc}"
    github.call("POST", f"issues/comments/{comment_id}/reactions", {"content": "+1"})
    branch, commit, text = answer
    if workflow:
        # The scan of a commit made with the workflow token waits for an approval: start one that does not.
        try:
            github.call("POST", f"actions/workflows/{urllib.parse.quote(workflow)}/dispatches",
                        {"ref": branch, "inputs": {"pull-request": str(number)}})
        except GitHubError:
            github.call("POST", f"issues/{number}/comments", {"body": text.replace(
                "The scan starts again.", "The scan could not be started: start it in Actions, do not accept again.")})
            raise
        remove_waiting_scan(github, commit, workflow)
    github.call("POST", f"issues/{number}/comments", {"body": text})
    return "accepted"


def remove_waiting_scan(github: GitHub, commit: str, workflow: str, attempts: int = 10, pause: float = 3) -> bool:
    """Delete the scan of this commit that waits for an approval; it would keep the pull request yellow.

    Waiting runs of other workflows are left for a person to approve.
    """
    for attempt in range(attempts):
        if attempt:
            time.sleep(pause)  # GitHub creates the run shortly after the commit
        runs = github.call("GET", f"actions/runs?head_sha={commit}&event=pull_request&per_page=100")["workflow_runs"]
        for run in runs:
            if run["conclusion"] == "action_required" and run["path"].split("@")[0].endswith(f"/{workflow}"):
                github.call("DELETE", f"actions/runs/{run['id']}")
                return True
    return False


def commit_acceptance(github: GitHub, number: int, body: str, user: str) -> Tuple[str, str, str]:
    """Returns the branch, the new commit and the answer."""
    permission = github.call("GET", f"collaborators/{urllib.parse.quote(user)}/permission").get("permission")
    if permission not in ("admin", "maintain", "write"):
        raise Rejected("Only people with write access to this repository can accept findings.")
    pull = github.call("GET", f"pulls/{number}")
    if pull["state"] != "open":
        raise Rejected("This pull request is not open.")
    if (pull["head"].get("repo") or {}).get("full_name") != pull["base"]["repo"]["full_name"]:
        raise Rejected("The branch is in a fork: please commit the entry from the summary yourself.")
    summary = github.summary_comment(number)
    if summary is None:
        raise Rejected("There is no Gandalf report for this pull request yet.")
    head = HEAD_RE.search(summary["body"])
    if head and head[1] != pull["head"]["sha"]:
        # The ids of an older commit may mean other code now.
        raise Rejected("The report is for an older commit of this pull request. Wait for the scan of the last commit, "
                       "then use the ids of that report. Nothing was accepted.")
    chosen, reason = parse_command(body, decode_problems(summary["body"]))
    branch = pull["head"]["ref"]
    path = f"contents/{CONFIG}"
    for attempt in range(3):
        sha, text = None, ""
        try:
            current = github.call("GET", f"{path}?ref={urllib.parse.quote(branch, safe='')}")
            if not isinstance(current, dict) or current.get("type") != "file":
                raise Rejected(f"`{CONFIG}` is not a regular file.")
            sha, text = current["sha"], base64.b64decode(current["content"]).decode("utf-8")
        except GitHubError as exc:
            if exc.status != 404:
                raise
        rules = ", ".join(sorted({p["rule"] for p in chosen}))
        payload = {
            "branch": branch, "message": f"Gandalf: accept {rules}\n\n{reason}\n\nAccepted by {user} in #{number}",
            "content": base64.b64encode(add_entries(text, chosen, reason, f"accepted by {user} in #{number}").encode()).decode(),
        }
        try:
            result = github.call("PUT", path, {**payload, **({"sha": sha} if sha else {})})
        except GitHubError as exc:
            if exc.status == 409 and attempt < 2:
                continue  # somebody pushed in between
            raise
        names = ", ".join(f"`{p['id']}`" for p in chosen)
        commit = result["commit"]["sha"]
        return branch, commit, (f"Accepted {names} in {commit}. The scan starts again. "
                                "Run `git pull` before your next push.")
    raise GitHubError("unreachable")


def main(argv: Optional[List[str]] = None) -> int:
    """Entry point of .github/workflows/accept.yml; everything comes from the environment, nothing through a shell.

    `github_pr.py publish REPORTS --pr N --commit SHA` publishes a scan made without cli/gandalf (scan.yml).
    """
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["publish"]:
        parser = argparse.ArgumentParser(prog="github_pr.py publish")
        parser.add_argument("reports", type=Path)
        parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
        parser.add_argument("--pr", type=int, required=True)
        parser.add_argument("--commit", required=True)
        parser.add_argument("--report-url", default="")
        parser.add_argument("--line-comments", type=int, default=10)
        args = parser.parse_args(argv[1:])
        print("Publishing: " + publish(args.repo, args.pr, args.commit, args.reports, args.report_url, args.line_comments))
        return 0
    env = os.environ
    print(accept(env["GITHUB_REPOSITORY"], int(env["PR_NUMBER"]), int(env["COMMENT_ID"]), env["COMMENT_BODY"],
                 env["COMMENT_USER"], env.get("SCAN_WORKFLOW", "")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
