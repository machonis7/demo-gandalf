import base64
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "cli"))
sys.path.insert(0, str(ROOT / ".scanner"))
import github_pr  # noqa: E402

HAS_YAML = importlib.util.find_spec("yaml") is not None
BOT = {"login": "github-actions[bot]"}
COMMIT = "a" * 40


def problem(number, state="would-block", **extra):
    return {"id": f"{number:06x}", "state": state, "path": "src/a.c", "line": 10 + number, "rule": "cppcheck/leak",
            "message": "Memory leak: std::vector<int>", "related": "", "fingerprint": f"{number:06x}0123456789", "also": [],
            "reason": "", "secret": False, "steps": ["src/a.c:9: 'p' initialized here", "src/a.c:11: leaked"], **extra}


class FakeGitHub(github_pr.GitHub):
    """Pull request 5 of one repository, in memory."""

    def __init__(self, repo="o/r"):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "t"}):
            super().__init__(repo)
        self.issue, self.review, self.files, self.log = [], [], {}, []
        self.permission, self.fork, self.conflicts = "write", False, 0
        self.runs, self.head = [], COMMIT
        self.patch = "@@ -1,2 +10,9 @@\n ctx\n" + "+new\n" * 7 + " ctx"

    def call(self, method, path, body=None):
        self.log.append((method, path, body))
        path = path.split("?page")[0]
        if method == "GET" and path.startswith("issues/5/comments"):
            return self.issue
        if method == "GET" and path.startswith("pulls/5/comments"):
            return self.review
        if method == "GET" and path.startswith("pulls/5/files"):
            return [{"filename": "src/a.c", "patch": self.patch}, {"filename": "big.bin"}]
        if path.startswith("actions/runs?"):
            return {"workflow_runs": self.runs}
        if path.startswith("collaborators/"):
            return {"permission": self.permission}
        if method == "GET" and path == "pulls/5":
            return {"state": "open", "head": {"ref": "feature/x", "sha": self.head, "repo": {"full_name": "f/r" if self.fork else "o/r"}},
                    "base": {"repo": {"full_name": "o/r"}}}
        if method == "POST" and path == "issues/5/comments":
            self.issue.append({"id": 100 + len(self.issue), "user": BOT, "body": body["body"]})
        elif method == "POST" and path == "pulls/5/reviews":
            for comment in body["comments"]:
                self.review.append({"id": 200 + len(self.review), "user": BOT, "body": comment["body"], "path": comment["path"]})
        elif method == "PATCH":
            number = int(path.rsplit("/", 1)[1])
            next(c for c in self.issue + self.review if c["id"] == number)["body"] = body["body"]
        elif path.startswith("contents/") and method == "GET":
            if ".gandalf.yml" not in self.files:
                raise github_pr.GitHubError("missing", 404)
            return {"type": "file", "sha": "s", "content": base64.b64encode(self.files[".gandalf.yml"].encode()).decode()}
        elif path.startswith("contents/"):
            if self.conflicts:
                self.conflicts -= 1
                raise github_pr.GitHubError("conflict", 409)
            self.files[".gandalf.yml"] = base64.b64decode(body["content"]).decode()
            return {"commit": {"sha": COMMIT}}
        return {}

    def count(self, method, prefix):
        return sum(1 for m, p, _ in self.log if m == method and p.startswith(prefix))


class PublishTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.reports = Path(tmp.name)
        self.github = FakeGitHub()

    def publish(self, problems, health="passed", limit=10):
        (self.reports / "summary.md").write_text("## Gandalf\n")
        (self.reports / "problems.json").write_text(json.dumps(problems))
        (self.reports / "result.json").write_text(json.dumps({"analysis_health": health}))
        with mock.patch.object(github_pr, "GitHub", return_value=self.github):
            return github_pr.publish("o/r", 5, COMMIT, self.reports, "https://report", limit)

    def test_publish_from_the_command_line(self):
        with mock.patch.object(github_pr, "publish", return_value="done") as publish, \
                mock.patch.dict(os.environ, {"GITHUB_REPOSITORY": "o/r"}):
            github_pr.main(["publish", str(self.reports), "--pr", "5", "--commit", COMMIT, "--line-comments", "0"])
        publish.assert_called_once_with("o/r", 5, COMMIT, self.reports, "", 0)

    def test_second_push_updates_instead_of_repeating(self):
        self.publish([problem(1), problem(2)])
        self.assertEqual((len(self.github.issue), len(self.github.review)), (1, 2))
        self.assertIn("std::vector&lt;int>", self.github.review[0]["body"])
        self.assertIn("/gandalf accept 000001 ", self.github.review[0]["body"])
        self.assertIn("src/a.c:9: 'p' initialized here", self.github.review[0]["body"])
        self.publish([problem(1), problem(2), problem(3)])
        self.assertEqual((len(self.github.issue), len(self.github.review)), (1, 3))
        self.assertEqual(self.github.count("POST", "pulls/5/reviews"), 2)
        self.assertEqual(self.github.count("PATCH", "pulls/comments"), 0)

    def test_scan_of_an_old_commit_changes_nothing(self):
        self.publish([problem(1)])
        self.github.head = "b" * 40
        writes = [entry for entry in self.github.log if entry[0] != "GET"]
        self.assertIn("skipped, aaaaaaa is not the last commit", self.publish([problem(2)]))
        self.assertEqual([entry for entry in self.github.log if entry[0] != "GET"], writes)

    def test_fixed_accepted_and_returned_findings(self):
        self.publish([problem(1), problem(2)])
        original = self.github.review[0]["body"]
        self.publish([problem(2, "suppressed", reason="checked by the caller")])
        self.assertIn("No longer reported in aaaaaaa", self.github.review[0]["body"])
        self.assertIn("Accepted in `.gandalf.yml`: checked by the caller", self.github.review[1]["body"])
        closed = [c["body"] for c in self.github.review]
        self.publish([problem(2, "suppressed", reason="checked by the caller")])
        self.assertEqual([c["body"] for c in self.github.review], closed)
        self.publish([problem(1)])
        self.assertEqual(self.github.review[0]["body"], original)
        self.assertEqual(len(self.github.review), 2)

    def test_incomplete_analysis_closes_nothing(self):
        self.publish([problem(1)])
        self.publish([], health="failed")
        self.assertIn(" open -->", self.github.review[0]["body"])

    def test_missing_or_stale_reports_do_not_close_comments(self):
        self.publish([problem(1)])
        (self.reports / "problems.json").unlink()
        with mock.patch.object(github_pr, "GitHub", return_value=self.github):
            with self.assertRaises(github_pr.GitHubError):
                github_pr.publish("o/r", 5, COMMIT, self.reports, "", 10)
            (self.reports / "result.json").write_text(json.dumps({"analysis_health": "passed", "commit": "bbbbbbb"}))
            (self.reports / "problems.json").write_text("[]")
            with self.assertRaises(github_pr.GitHubError):
                github_pr.publish("o/r", 5, COMMIT, self.reports, "", 10)
        self.assertIn(" open -->", self.github.review[0]["body"])

    def test_coverage_gap_does_not_close_a_comment_on_the_skipped_path(self):
        self.publish([problem(1)])
        listing = self.reports / "not-analyzed.tsv"
        listing.write_text("cppcheck\tsrc/a.c\ttimeout\n")
        self.publish([])
        self.assertIn(" open -->", self.github.review[0]["body"])
        listing.write_text("opengrep\t(flows between files)\ttimeout\n")
        self.publish([])
        self.assertIn(" open -->", self.github.review[0]["body"])
        listing.write_text("cppcheck\tsrc/other.c\ttimeout\n")
        self.publish([])
        self.assertIn(" closed -->", self.github.review[0]["body"])

    def test_lines_outside_the_diff_and_the_limit(self):
        self.publish([problem(1), problem(50), problem(3, path="big.bin")])
        self.assertEqual(len(self.github.review), 1)
        self.publish([problem(n) for n in range(1, 8)], limit=2)
        self.assertEqual(len(self.github.review), 3)

    def test_comments_of_other_people_are_left_alone(self):
        self.github.issue.append({"id": 1, "user": {"login": "eve"}, "body": github_pr.SUMMARY_MARK})
        self.github.review.append({"id": 2, "user": {"login": "eve"}, "body": "<!-- gandalf:x open -->"})
        self.publish([])
        self.assertEqual(self.github.count("PATCH", ""), 0)
        self.assertEqual(len(self.github.issue), 2)

    def test_diff_lines(self):
        self.assertEqual(github_pr.diff_lines("@@ -1,3 +5,3 @@ f()\n a\n-b\n+c\n d\n\\ No newline\n@@ -9 +20 @@\n+x"),
                         {5, 6, 7, 20})


class AcceptTest(unittest.TestCase):
    def setUp(self):
        self.github = FakeGitHub()
        self.report([problem(1), problem(2, also=["beef000000000000"]), problem(3, secret=True)])

    def report(self, problems, user=None, head=COMMIT):
        marker = f"<!-- gandalf-head:{head} -->" if head else ""
        self.github.issue = [{"id": 1, "user": user or BOT,
                              "body": github_pr.SUMMARY_MARK + marker + github_pr.encode_problems(problems)}]

    def accept(self, body):
        with mock.patch.object(github_pr, "GitHub", return_value=self.github), mock.patch.object(github_pr.time, "sleep"):
            github_pr.accept("o/r", 5, 9, body, "dev", "gandalf.yml")
        return self.github.issue[-1]["body"]

    def test_accepts_several_findings_and_starts_the_scan(self):
        self.github.conflicts = 1
        answer = self.accept("/gandalf accept 000001, `000002` -- facade owns \"it\": see #7")
        self.assertIn("git pull", answer)
        self.assertIn(("POST", "actions/workflows/gandalf.yml/dispatches",
                       {"ref": "feature/x", "inputs": {"pull-request": "5"}}), self.github.log)
        text = self.github.files[".gandalf.yml"]
        self.assertIn("# src/a.c:11, accepted by dev in #5", text)
        if HAS_YAML:
            import policy
            path = Path(tempfile.mkdtemp()) / ".gandalf.yml"
            path.write_text(text)
            entries = policy.load_suppressions(path)
            self.assertEqual([e["reason"] for e in entries], ['facade owns "it": see #7'] * 2)
            self.assertEqual(entries[1]["also"], ["beef000000000000"])
        self.assertIn("already in", self.accept("/gandalf accept 000001 the same one again"))
        self.github.files[".gandalf.yml"] = "version: 1\nsuppressions:\n  - fingerprint: 'beef000000000000'\n"
        self.assertIn("already in", self.accept("/gandalf accept 000002 -- through another finding"))

    def test_a_wrong_id_or_an_old_report_accepts_nothing(self):
        for body in ("/gandalf accept 000001 000099 checked in the caller",  # a typo must not become the reason
                     "/gandalf accept 000001 facade owns it, checked"):  # a reason that looks like an id needs --
            with self.subTest(body):
                self.assertIn("put `--` before it", self.accept(body))
        self.report([problem(1)], head="b" * 40)
        self.assertIn("older commit", self.accept("/gandalf accept 000001 -- a good long reason"))
        self.report([problem(1)], head="")  # a report from before the marker
        self.assertIn("in aaaaaaa", self.accept("/gandalf accept 000001 -- a good long reason"))
        self.assertEqual(self.github.count("PUT", ""), 1)

    def test_a_scan_that_cannot_start_is_reported(self):
        call = self.github.call

        def failing(method, path, body=None):
            if path.startswith("actions/workflows/"):
                raise github_pr.GitHubError("dispatch refused", 422)
            return call(method, path, body)

        self.github.call = failing
        with self.assertRaises(github_pr.GitHubError):
            self.accept("/gandalf accept 000001 -- a good long reason")
        self.assertIn("could not be started", self.github.issue[-1]["body"])

    def test_only_the_waiting_scan_is_removed(self):
        def run(number, name, conclusion):
            return {"id": number, "path": f".github/workflows/{name}", "conclusion": conclusion}

        self.github.runs = [run(1, "tests.yml", "action_required"), run(2, "gandalf.yml", "success"),
                            run(3, "gandalf.yml", "action_required")]
        self.accept("/gandalf accept 000001 a good long reason")
        self.assertEqual([p for m, p, _ in self.github.log if m == "DELETE"], ["actions/runs/3"])

    def test_rejections_explain_themselves_and_commit_nothing(self):
        for body, expected in (
            ("/gandalf accept 000001", "why this is not a defect"),
            ("/gandalf accept 000001 ok", "why this is not a defect"),
            ("/gandalf accept 000001 <why this is not a defect>", "why this is not a defect"),
            ("/gandalf accept abcdef a good long reason", "No open finding"),
            ("/gandalf accept because I say so", "Which finding"),
            ("/gandalf accept 000003 only a test key here", "Secrets cannot"),
            ("/gandalf merge", "Unknown command"),
        ):
            with self.subTest(body):
                self.assertIn(expected, self.accept(body))
        self.github.permission = "read"
        self.assertIn("write access", self.accept("/gandalf accept 000001 a good long reason"))
        self.github.permission, self.github.fork = "write", True
        self.assertIn("fork", self.accept("/gandalf accept 000001 a good long reason"))
        self.github.fork = False
        self.report([problem(1)], user={"login": "eve"})
        self.assertIn("no Gandalf report", self.accept("/gandalf accept 000001 a good long reason"))
        self.assertEqual(self.github.count("PUT", ""), 0)
        self.assertEqual(self.github.count("POST", "actions/"), 0)

    def test_existing_file_is_extended(self):
        old = "version: 1\n# our list\nsuppressions:\n- rule: \"x/y\"\n  path: \"b\"\n  fingerprint: \"1\"\n  reason: \"long enough\"\n"
        new = github_pr.add_entries(old, [problem(1)], "a good long reason", "n")
        self.assertTrue(new.startswith(old))
        self.assertIn("\n- rule: \"cppcheck/leak\"\n  path:", new)
        self.assertIn("suppressions:\n  # src", github_pr.add_entries("version: 1\nsuppressions: []\n", [problem(1)], "r", "n"))
        with self.assertRaises(github_pr.Rejected):
            github_pr.add_entries("suppressions:\n  - x\nversion: 1\n", [problem(1)], "r", "n")


if __name__ == "__main__":
    unittest.main()
