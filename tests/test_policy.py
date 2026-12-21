import contextlib
import datetime
import importlib.util
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCANNER = Path(__file__).resolve().parents[1] / ".scanner"
sys.path.insert(0, str(SCANNER))
import policy  # noqa: E402
import to_sarif  # noqa: E402

HAS_YAML = importlib.util.find_spec("yaml") is not None


def result(uri, line, rule="r", level="error", text="message"):
    return {"ruleId": rule, "level": level, "message": {"text": text}, "locations": [to_sarif.make_location(uri, line)]}


class PolicyTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name).resolve()
        self.reports = self.ws / "reports"
        self.reports.mkdir()
        self.listing = self.reports / "not-analyzed.tsv"
        self.listing.write_text("")
        (self.ws / "a.cpp").write_text("int a;\nfoo();\nint b;\n\nint a;\nfoo();\nint b;\nbar();\n")

    def write(self, tool, results):
        to_sarif.write_sarif(self.reports / f"{tool}.sarif", to_sarif.build_sarif(tool, "", {}, results))

    def run_policy(self, command, *extra):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = policy.main([command, "--report-dir", str(self.reports), "--workspace", str(self.ws),
                              "--not-analyzed", str(self.listing), *extra])
        return rc, out.getvalue()

    def findings(self, tool):
        return list(policy.load_findings(to_sarif.read_sarif(self.reports / f"{tool}.sarif"), tool))

    def suppress(self, entries, *extra):
        config = self.ws / ".gandalf.yml"
        config.write_text(json.dumps({"version": 1, "suppressions": entries}))  # JSON is valid YAML
        return self.run_policy("suppress", "--config", str(config), *extra)

    def entry(self, finding, **extra):
        return {"rule": finding.rule, "path": finding.location[0], "fingerprint": finding.fingerprint,
                "reason": "checked: cannot happen here", **extra}

    def test_fingerprint_survives_moved_code_but_not_changed_code(self):
        self.write("cppcheck", [result("a.cpp", 8)])
        self.run_policy("suppress", "--config", "missing")
        before = self.findings("cppcheck")[0].fingerprint
        source = (self.ws / "a.cpp").read_text()
        (self.ws / "a.cpp").write_text("// new first line\n" + source)
        self.write("cppcheck", [result("a.cpp", 9)])
        self.run_policy("suppress", "--config", "missing")
        self.assertEqual(self.findings("cppcheck")[0].fingerprint, before)
        (self.ws / "a.cpp").write_text("// new first line\n" + source.replace("bar()", "bar(1)"))
        self.write("cppcheck", [result("a.cpp", 9)])
        self.run_policy("suppress", "--config", "missing")
        self.assertNotEqual(self.findings("cppcheck")[0].fingerprint, before)

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed")
    def test_entry_accepts_one_of_two_identical_findings(self):
        self.write("cppcheck", [result("a.cpp", 2), result("a.cpp", 6)])
        self.run_policy("suppress", "--config", "missing")
        first, second = self.findings("cppcheck")
        self.assertEqual(second.fingerprint, first.fingerprint + ":2")
        self.assertEqual(self.suppress([self.entry(first)])[0], 0)
        self.assertEqual([bool(f.suppression) for f in self.findings("cppcheck")], [True, False])
        self.assertEqual(self.run_policy("gate")[0], 1)
        self.assertEqual(self.suppress([self.entry(first), self.entry(second)])[0], 0)
        rc, summary = self.run_policy("gate")
        self.assertEqual(rc, 0)
        self.assertIn("2 suppressed", summary)

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed")
    def test_summary_entry_is_rejected_until_a_reason_is_written(self):
        self.write("cppcheck", [result("a.cpp", 8)])
        self.run_policy("suppress", "--config", "missing")
        _, summary = self.run_policy("gate")
        snippet = summary.split("```yaml\n")[1].split("```")[0]
        config = self.ws / ".gandalf.yml"
        config.write_text(snippet)
        self.assertEqual(self.run_policy("check-config", "--config", str(config))[0], policy.EXIT_CONFIG)
        config.write_text(snippet.replace("<why this is not a defect>", "bar() never returns null"))
        self.assertEqual(self.run_policy("suppress", "--config", str(config))[0], 0)
        self.assertEqual(self.run_policy("gate")[0], 0)

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed")
    def test_invalid_config_lists_every_problem(self):
        config = self.ws / ".gandalf.yml"
        config.write_text("exclude: [src]\nsuppressions:\n  - {rule: gitleaks/key, path: k, fingerprint: x, "
                          "reason: test key only, expires: soon}\n  - {rule: cppcheck/r, path: a.cpp}\n")
        rc, out = self.run_policy("check-config", "--config", str(config))
        self.assertEqual(rc, policy.EXIT_CONFIG)
        for text in ("central", "version: 1", "secrets cannot", "YYYY-MM-DD", "'fingerprint' is required", "'reason'"):
            self.assertIn(text, out)
            self.assertIn(text, (self.reports / "summary.md").read_text())

    def test_suppression_status(self):
        today = datetime.date(2026, 12, 18)
        run = {"tool": {"driver": {}}}
        found = policy.Finding("cppcheck", run, result("a.cpp", 1))
        found.result["partialFingerprints"] = {policy.FINGERPRINT_KEY: "f1"}
        base = {"rule": "cppcheck/r", "reason": "long enough reason"}
        entries = [{**base, "path": "a.cpp", "fingerprint": "f1", "expires": "2026-12-01"},
                   {**base, "path": "a.cpp", "fingerprint": "f2"},
                   {**base, "path": "broken.cpp", "fingerprint": "f3"}]
        skipped = {("cppcheck", "broken.cpp")}
        full = policy.apply_suppressions([found], entries, today, skipped, True)
        self.assertEqual([e["status"] for e in full], ["expired", "stale", "unverified"])
        self.assertFalse(found.suppression)
        pull = policy.apply_suppressions([found], entries, today, skipped, False)
        self.assertEqual([e["status"] for e in pull], ["expired", "unverified", "unverified"])

    def test_failed_required_checks_affect_health_and_suppressions(self):
        self.listing.write_text("ruff\t(all files)\texited with code 2\n"
                                "gitleaks\t(all files)\tmissing or invalid SARIF report\n")
        self.run_policy("health")
        rc, summary = self.run_policy("gate", "--mode", "report", "--scope", "full")
        self.assertEqual(rc, policy.EXIT_ANALYSIS)
        self.assertIn("`(ruff)`: exited with code 2", summary)
        self.assertIn("`(gitleaks)`: missing or invalid SARIF report", summary)
        self.assertNotIn("not-analyzed-logs/", summary)
        self.assertEqual(self.run_policy("gate", "--mode", "shadow", "--health", "warn")[0], 0)
        self.assertEqual(json.loads((self.reports / "result.json").read_text())["analysis_health"], "incomplete")
        entry = {"rule": "ruff/F821", "path": "app.py", "fingerprint": "a1"}
        skipped = policy.missing_coverage([("ruff", "(all files)", "exited with code 2")])
        status = policy.apply_suppressions([], [entry], datetime.date.today(), skipped, True)
        self.assertEqual(status[0]["status"], "unverified")

    def test_shadow_mode_blocks_enforced_rules_only(self):
        self.write("clang-tidy", [result("a.cpp", 2, "core.NullDereference")])
        shadow = ("--mode", "shadow", "--enforced-rules", "^gitleaks/ ^ruff/(F632|F821)$")
        rc, summary = self.run_policy("gate", *shadow)
        self.assertEqual(rc, 0)
        self.assertIn("1 would block (shadow mode)", summary)
        self.assertEqual(json.loads((self.reports / "result.json").read_text())["would_block"],
                         ["clang-tidy/core.NullDereference"])
        self.assertEqual(self.run_policy("gate")[0], 1)
        self.write("gitleaks", [result("key.pem", 1, "private-key")])
        self.assertEqual(self.run_policy("gate", *shadow)[0], 1)

    def test_full_scan_groups_existing_findings(self):
        self.write("cppcheck", [result("a.cpp", n, "leak") for n in (1, 11, 21)] + [result("b.cpp", 1, "free")])
        self.write("gitleaks", [result("key.pem", 1, "private-key")])
        rc, summary = self.run_policy("gate", "--mode", "report", "--scope", "full", "--enforced-rules", "^gitleaks/")
        self.assertEqual(rc, 0)
        self.assertIn("| cppcheck/leak | 3 | 1 | `a.cpp:1` |", summary)
        self.assertNotIn("```yaml", summary)

    def test_advisory_tools_and_lower_levels_do_not_block(self):
        self.write("jscpd", [result("a.cpp", 1)])
        self.write("ruff", [result("a.py", 1, "B019", "warning"), result("a.py", 2, "E501", "note")])
        self.assertEqual(self.run_policy("gate", "--advisory", "jscpd")[0], 0)

    def test_health_blames_the_changed_header(self):
        logs = self.reports / "not-analyzed-logs"
        logs.mkdir()
        (logs / "src_user.cpp.txt").write_text(
            f"{self.ws}/inc/a.h:3:1: error: unknown type name 'x' [clang-diagnostic-error]\n")
        (logs / "src_old.cpp.txt").write_text(
            f"{self.ws}/inc/a.h:3:1: error: finding [bugprone-x,-warnings-as-errors]\n"
            f"{self.ws}/inc/legacy.h:9:1: error: ambiguous [clang-diagnostic-error]\n")
        entries = [("clang-tidy", "src/user.cpp", "compiler errors"), ("clang-tidy", "src/old.cpp", "compiler errors"),
                   ("clang-tidy", "src/changed.cpp", "timeout after 600s"), ("cppcheck", "src/changed.cpp", "timeout")]
        changes = {"inc/a.h": {3}, "src/changed.cpp": {1}}
        self.assertEqual(policy.health_problems(entries, changes, logs, self.ws, 50), [
            ("src/changed.cpp", "timeout after 600s"), ("src/user.cpp", "does not compile since inc/a.h changed")])
        self.assertEqual(policy.health_problems(entries, None, logs, self.ws, 50), [])
        self.assertEqual(policy.health_problems(entries, None, logs, self.ws, 3)[0][0], "(all C/C++ files)")  # nothing analyzed at all

    def test_gate_reports_health_separately(self):
        self.write("clang-tidy", [])
        self.listing.write_text("clang-tidy\ta.cpp\tcompiler errors\nclang-tidy\tb.cpp\tcrashed (exit 134)\n"
                                "compile-db\tt.cpp\tnot built\n")
        (self.reports / "health.tsv").write_text("a.cpp\tcompiler errors\n")
        rc, summary = self.run_policy("gate", "--cpp-files", "10")
        self.assertEqual(rc, policy.EXIT_ANALYSIS)
        self.assertIn("clang-tidy 2 of 10 C/C++ files (20 %)", summary)
        self.assertIn("1 of 10 C/C++ files are not part of this build and were not analyzed: `t.cpp`.", summary)
        self.assertIn("| Quality gate | ✅ PASSED", summary)
        self.assertNotIn("First error", summary)
        logs = self.reports / "not-analyzed-logs"
        logs.mkdir()
        (logs / "a.cpp.txt").write_text(f"1 error generated.\n{self.ws}/a.cpp:2:1: error: unknown type "
                                        "[clang-diagnostic-error]\n    2 | foo();\n")
        _, summary = self.run_policy("gate")
        self.assertIn("a.cpp:2:1: error: unknown type [clang-diagnostic-error]\n    2 | foo();", summary)
        self.assertNotIn(str(self.ws), summary)
        self.assertEqual(self.run_policy("gate", "--health", "warn")[0], 0)
        self.write("clang-tidy", [result("a.cpp", 2)])
        self.assertEqual(self.run_policy("gate")[0], policy.EXIT_QUALITY)

    def test_annotations_are_escaped_and_limited(self):
        self.write("cppcheck", [result("a,b.cpp", 2 + 10 * n, text="100% bad\nreally") for n in range(12)]
                   + [result("a.cpp", 1, level="note"), result("a.cpp", 1, level="warning")])
        _, out = self.run_policy("annotate")
        self.assertEqual(len(out.splitlines()), 10)
        self.assertEqual(out.splitlines()[0], "::error file=a%2Cb.cpp,line=2,title=cppcheck/r::100%25 bad really")

    def test_one_defect_found_by_several_tools_is_one_problem(self):
        self.write("clang-tidy", [result("a.cpp", 5, "unix.Malloc", text="Potential leak of memory pointed to by 'path'"),
                                  result("a.cpp", 8, "unix.Malloc", text="Use of memory after it is freed")])
        self.write("cppcheck", [result("a.cpp", 5, "memleak", text="Memory leak: path"),
                                result("a.cpp", 6, "memleak", text="Memory leak: other"),
                                result("a.cpp", 7, "deallocret", text="Returning 'copy' after it is deallocated")])
        self.run_policy("suppress", "--config", "missing")
        rc, summary = self.run_policy("gate")
        self.assertEqual(rc, 1)
        self.assertIn("Blocking findings (3)", summary)
        self.assertIn("<sub>also: cppcheck/memleak</sub>", summary)
        self.assertIn("<sub>also: line 7; cppcheck/deallocret</sub>", summary)
        problems = json.loads((self.reports / "problems.json").read_text())
        self.assertEqual([(p["line"], p["rule"], len(p["also"])) for p in problems],
                         [(5, "clang-tidy/unix.Malloc", 1), (6, "cppcheck/memleak", 0), (8, "clang-tidy/unix.Malloc", 1)])
        if not HAS_YAML:
            return
        entry = {key: problems[0][key] for key in ("rule", "path", "fingerprint", "also")}
        self.suppress([{**entry, "reason": "owned by the caller"}])
        _, summary = self.run_policy("gate")
        self.assertIn("Blocking findings (2)", summary)
        self.assertIn("1 suppressed", summary)
        self.write("cppcheck", [result("a.cpp", 5, "memleak", text="Memory leak: path")])  # new scan
        self.suppress([{**entry, "also": [], "reason": "owned by the caller"}])  # nothing is accepted silently
        self.assertIn("**cppcheck/memleak** Memory leak: path", self.run_policy("gate")[1])

    def test_warnings_are_listed_but_folded(self):
        self.write("clang-tidy", [result("a.cpp", 2, "narrow", "warning", "cut to int")])
        self.write("vulture", [result("a.py", 2, "dead", "warning")])
        rc, summary = self.run_policy("gate")
        self.assertEqual(rc, 0)
        self.assertIn("<details><summary>Worth a look: 1 warning(s)", summary)
        self.assertIn("- `a.cpp:2` **clang-tidy/narrow** cut to int", summary)
        self.assertNotIn("Worth a look", self.run_policy("gate", "--scope", "full")[1])

    def test_full_scan_with_many_failed_files_is_not_healthy(self):
        logs = self.reports / "not-analyzed-logs"
        logs.mkdir()
        for name in ("a.c", "b.c", "c.c"):
            (logs / f"{name}.txt").write_text(f"/w/{name}:1:2: error: 'omp.h' file not found [clang-diagnostic-error]\n")
        self.listing.write_text("".join(f"clang-tidy\t{n}\tcompiler errors\n" for n in ("a.c", "b.c", "c.c")))
        self.run_policy("health", "--cpp-analyzed", "20")
        self.assertEqual(self.run_policy("gate", "--scope", "full")[0], 0)  # 15 %
        self.assertEqual(policy.health_problems([("clang-tidy", "a.c", "x"), ("clang-tidy", "b.c", "x")], None, logs, self.ws, 3), [])
        self.run_policy("health", "--cpp-analyzed", "10")
        rc, summary = self.run_policy("gate", "--scope", "full", "--mode", "report")
        self.assertEqual(rc, policy.EXIT_ANALYSIS)
        self.assertIn("could not analyze 3 of 10", summary)
        self.assertIn("- 3 file(s): `'omp.h' file not found`", summary)

    def test_partly_parsed_files_are_not_a_warning(self):
        partly = "".join(f"opengrep\t{n}.c\tparse error at line 4, taint flows may be missed\n" for n in "ab")
        self.listing.write_text(partly)
        summary = self.run_policy("gate", "--scope", "full")[1]
        self.assertNotIn("[!WARNING]", summary)
        self.assertIn("cannot parse (often macros) in 2 file(s)", summary)
        self.listing.write_text(partly + "cppcheck\tc.c\ttimeout\n")
        summary = self.run_policy("gate", "--scope", "full")[1]
        self.assertIn("**Not analyzed:** cppcheck 1", summary)
        self.assertNotIn("opengrep 2 files", summary)

    def test_incomplete_scan_does_not_mark_earlier_findings_as_fixed(self):
        base = self.ws / "base"
        scan = ("gate", "--scope", "full", "--mode", "report")
        self.write("cppcheck", [result("a.cpp", 2)])
        self.run_policy(*scan)
        shutil.copytree(self.reports, base)
        self.write("cppcheck", [])
        (self.reports / "health.tsv").write_text("(whole package)\tanalysis failed\n")
        for mode, code in (("enforce", policy.EXIT_ANALYSIS), ("warn", 0)):
            with self.subTest(mode=mode):
                rc, summary = self.run_policy(*scan, "--baseline", str(base), "--health", mode)
                self.assertEqual(rc, code)
                self.assertIn("Baseline comparison skipped", summary)
                self.assertNotIn("1 fixed", summary)
                data = json.loads((self.reports / "result.json").read_text())
                self.assertNotIn("fixed", data)
                self.assertNotIn("new", data)

    def test_repeated_syntax_errors_are_one_problem_led_by_the_first(self):
        self.write("ruff", [result("sample.py", i, "invalid-syntax") for i in (18, 3)])
        self.run_policy("gate", "--scope", "full", "--mode", "report")
        problems = json.loads((self.reports / "problems.json").read_text())
        self.assertEqual([(p["line"], len(p["also"])) for p in problems], [(3, 1)])

    def test_passed_scan_distinguishes_coverage_limits_from_failures(self):
        self.listing.write_text("compile-db\tother.cpp\tnot built\n"
                                "opengrep\ta.cpp\tparse error at line 1, taint flows may be missed\n"
                                "opengrep\ta.cpp\tparse error at line 2, taint flows may be missed\n"
                                "opengrep\t(flows between files)\tcross-file taint analysis stopped\n"
                                "cppcheck\ta.cpp\ttimeout\n")
        rc, summary = self.run_policy("gate", "--scope", "full", "--cpp-files", "2")
        self.assertEqual(rc, 0)
        self.assertIn("coverage limits", summary)
        report = json.loads((self.reports / "result.json").read_text())
        self.assertEqual(report["analysis_health"], "passed")
        self.assertEqual(report["coverage"], {
            "cpp_outside_build": 1, "opengrep_partial_files": 1, "opengrep_interfile_fallback": True,
            "failed_tools": [], "failed_files_by_tool": {"cppcheck": 1},
        })

    def test_new_and_fixed_counts_only_compare_covered_files_by_tool(self):
        base = self.ws / "base"
        scan = ("gate", "--scope", "full", "--mode", "report")
        self.listing.write_text("compile-db\ta.cpp\tnot built\n")
        self.write("opengrep", [result("a.cpp", 2, "old")])
        self.suppress([])
        self.run_policy(*scan)
        shutil.copytree(self.reports, base)
        self.listing.write_text("opengrep\t(flows between files)\tcross-file taint analysis stopped\n")
        self.write("opengrep", [])
        self.write("cppcheck", [result("a.cpp", 8, "new")])
        self.suppress([])
        _, summary = self.run_policy(*scan, "--baseline", str(base))
        self.assertIn("0 new, 0 fixed", summary)
        self.assertIn("earlier coverage", summary)
        (base / "not-analyzed.tsv").write_text("opengrep\ta.cpp\tpartial\n")
        self.listing.write_text("cppcheck\tother.cpp\ttimeout\n")
        _, summary = self.run_policy(*scan, "--baseline", str(base))
        self.assertIn("1 new, 1 fixed", summary)

    def test_malformed_baseline_never_creates_counts(self):
        base = self.ws / "base"
        base.mkdir()
        (base / "result.json").write_text(json.dumps({"scope": "full", "analysis_health": "passed"}))
        for raw in (b"\xff", b"{", b"[{}]", b"[null]"):
            with self.subTest(raw=raw):
                (base / "problems.json").write_bytes(raw)
                _, summary = self.run_policy("gate", "--scope", "full", "--baseline", str(base))
                self.assertIn("Baseline comparison skipped", summary)
                self.assertNotIn("fixed", json.loads((self.reports / "result.json").read_text()))

    def test_bad_baseline_does_not_make_existing_findings_look_new(self):
        base = self.ws / "base"
        base.mkdir()
        (base / "problems.json").write_text("[]")
        self.write("cppcheck", [result("a.cpp", 2)])
        for scope, health in (("full", "failed"), ("full", "incomplete"), ("lines", "passed")):
            with self.subTest(scope=scope, health=health):
                (base / "result.json").write_text(json.dumps({"scope": scope, "analysis_health": health}))
                rc, summary = self.run_policy("gate", "--scope", "full", "--mode", "report", "--baseline", str(base))
                self.assertEqual(rc, 0)
                self.assertIn("Baseline comparison skipped", summary)
                self.assertNotIn("1 new", summary)
                data = json.loads((self.reports / "result.json").read_text())
                self.assertNotIn("new", data)
                self.assertNotIn("fixed", data)

    def test_full_scan_lists_what_changed_since_the_baseline(self):
        base = self.ws / "base"
        base.mkdir()
        scan = ("gate", "--scope", "full", "--mode", "report", "--commit", "abc1234", "--image", "i1")
        old = [result("a.cpp", 2, "r1"), result("a.cpp", 8, "r2"), result("gone.cpp", 1, "r3")]
        self.write("cppcheck", old)
        self.suppress([])
        self.assertNotIn("Since the last scan", self.run_policy(*scan, "--baseline", str(base))[1])
        for name in ("problems.json", "result.json"):
            shutil.copy(self.reports / name, base / name)
        source = self.ws / "a.cpp"
        source.write_text("// moved\n" + source.read_text() + "baz();\n")  # r1 moves, r2 is fixed, r4 is new
        self.listing.write_text("cppcheck\tgone.cpp\ttimeout\n")
        self.write("cppcheck", [result("a.cpp", 3, "r1"), result("a.cpp", 10, "r4")])
        self.suppress([])
        summary = self.run_policy(*scan[:-1], "i2", "--baseline", str(base))[1]
        self.assertIn("### Since the last scan of `abc1234`: 1 new, 1 fixed", summary)
        self.assertRegex(summary, r"New:\n\n- `[0-9a-f]{6}` `a.cpp:10` \*\*cppcheck/r4\*\*")
        self.assertIn("- `a.cpp:8` **cppcheck/r2**", summary)
        self.assertIn("1 earlier finding(s) could not be verified", summary)
        self.assertIn("The scanner was updated in between", summary)
        self.assertEqual([json.loads((self.reports / "result.json").read_text())[k] for k in ("new", "fixed")], [1, 1])

    def test_pull_request_lists_what_it_causes_in_unchanged_code(self):
        def git(*args):
            return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=self.ws,
                                  check=True, capture_output=True, text=True).stdout.strip()
        (self.ws / "other.cpp").write_text("one();\ntwo();\nthree();\nfour();\nfive();\nsix();\nseven();\neight();\n")
        (self.ws / ".gitignore").write_text("reports/\nbase/\n.gandalf.yml\n")
        git("init", "-q", "-b", "main")
        git("add", ".")
        git("commit", "-q", "-m", "base")
        base = self.ws / "base"
        base.mkdir()
        self.write("cppcheck", [result("other.cpp", 1, "old"), result("a.cpp", 4, "near")])
        self.suppress([])
        self.run_policy("gate", "--scope", "full", "--mode", "report", "--commit", git("rev-parse", "--short", "HEAD"), "--image", "i1")
        for name in ("problems.json", "result.json", "not-analyzed.tsv"):
            shutil.copy(self.reports / name, base / name)
        git("checkout", "-q", "-b", "pr")
        source = self.ws / "a.cpp"
        source.write_text(source.read_text().replace("int b;\n\nint a;", "int c;\n\nint a;"))
        git("commit", "-q", "-a", "-m", "change")
        # in the changed line, an old finding next to it, another old one, and two the change causes elsewhere
        self.write("cppcheck", [result("a.cpp", 3, "mine"), result("a.cpp", 4, "near"), result("other.cpp", 1, "old"),
                                result("other.cpp", 4, "caused"), result("other.cpp", 8, "minor", "warning")])
        self.suppress([])
        with contextlib.redirect_stdout(io.StringIO()):
            to_sarif.main(["filter", "--report-dir", str(self.reports), "--workspace", str(self.ws), "--diff-base", "main"])
        scan = ("gate", "--mode", "enforce", "--diff-base", "main", "--baseline", str(base), "--image")
        rc, summary = self.run_policy(*scan, "i1")
        self.assertIn("### New in unchanged code (1)", summary)
        self.assertIn("- `other.cpp:4` **cppcheck/caused**", summary)
        self.assertEqual(json.loads((self.reports / "result.json").read_text())["new_in_unchanged_code"], ["cppcheck/caused"])
        self.assertEqual([p["rule"] for p in json.loads((self.reports / "problems.json").read_text())], ["cppcheck/mine"])
        # nothing to say after a scanner update, or when the earlier scan could not analyze the file
        self.assertNotIn("New in unchanged code", self.run_policy(*scan, "i2")[1])
        baseline = json.loads((base / "result.json").read_text())
        (base / "result.json").write_text(json.dumps({**baseline, "analysis_health": "incomplete"}))
        self.assertNotIn("New in unchanged code", self.run_policy(*scan, "i1")[1])
        (base / "result.json").write_text(json.dumps(baseline))
        (self.reports / "health.tsv").write_text("(opengrep)\tfailed\n")
        self.assertNotIn("New in unchanged code", self.run_policy(*scan, "i1")[1])
        (self.reports / "health.tsv").unlink()
        (base / "not-analyzed.tsv").write_text("cppcheck\tother.cpp\ttimeout\n")
        self.assertNotIn("New in unchanged code", self.run_policy(*scan, "i1")[1])
        (base / "not-analyzed.tsv").write_text("")
        # the target branch changed the file after that scan
        git("checkout", "-q", "main")
        (self.ws / "other.cpp").write_text((self.ws / "other.cpp").read_text() + "nine();\n")
        git("commit", "-q", "-a", "-m", "main goes on")
        git("checkout", "-q", "pr")
        info = json.loads((base / "result.json").read_text())
        (base / "result.json").write_text(json.dumps({**info, "commit": git("rev-parse", "main")}))
        self.assertNotIn("New in unchanged code", self.run_policy(*scan, "i1")[1])  # behind main, which changed this file
        git("branch", "-q", "-f", "main", "main~1")
        tree = git("commit-tree", "main^{tree}", "-p", "main", "-m", "main changes nothing here")
        git("update-ref", "refs/heads/main", tree)
        (base / "result.json").write_text(json.dumps({**info, "commit": tree}))
        self.assertIn("### New in unchanged code (1)", self.run_policy(*scan, "i1")[1])  # behind main, same file
        (base / "result.json").write_text(json.dumps(info))
        git("checkout", "-q", "main")
        (self.ws / "other.cpp").write_text((self.ws / "other.cpp").read_text() + "nine();\n")
        git("commit", "-q", "-a", "-m", "main changes the file")
        git("checkout", "-q", "pr")
        git("rebase", "-q", "main")
        self.assertNotIn("New in unchanged code", self.run_policy(*scan, "i1")[1])

    def test_different_names_on_one_line_are_separate_problems(self):
        (self.ws / "t.py").write_text("x = 1\nprint(left, right)\ny = 2\n")
        names = ("left", "right")
        self.write("ruff", [result("t.py", 2, "F821", text=f"Undefined name `{n}`") for n in names])
        self.run_policy("suppress", "--config", "missing")
        both = self.findings("ruff")
        self.assertEqual(len(policy.group_problems((f, "block") for f in both)), 2)
        self.write("ruff", [result("t.py", 2, "F821", text="Undefined name `right`")])
        self.run_policy("suppress", "--config", "missing")
        alone = self.findings("ruff")[0]
        # Fixing `left` gives `right` neither the fingerprint of `left` nor its acceptance.
        left = next(f for f in both if "left" in f.message)
        self.assertNotEqual(alone.fingerprint, left.fingerprint)
        # A finding alone on its code keeps the fingerprint it always had, so existing entries still match.
        self.assertEqual(alone.fingerprint, policy.context_key(alone, policy.Sources(self.ws)))
        same = [result("a.cpp", 2, "nullPointer", text="Null pointer dereference: p"),
                result("a.cpp", 2, "nullPointerRedundantCheck", text="Either the condition is redundant or there is possible null pointer dereference: p")]
        self.write("cppcheck", same)
        self.run_policy("suppress", "--config", "missing")
        self.assertEqual(len(policy.group_problems((f, "block") for f in self.findings("cppcheck"))), 1)

    def test_one_defect_reported_across_a_file_is_one_problem(self):
        (self.ws / "old.py").write_text("".join(f"line{i}\n" for i in range(60)))
        self.write("ruff", [result("old.py", n, "invalid-syntax", text="unindent does not match") for n in (5, 30, 55)])
        escape = "Address of stack memory associated with local variable '{}' is still referred to by the global variable '{}'"
        self.write("clang-tidy", [result("m.cpp", n, "clang-analyzer-core.StackAddressEscape", text=escape.format(v, g))
                                  for n in (10, 40) for v, g in (("exp", "gExp"), ("imp", "gImp"))])
        self.run_policy("suppress", "--config", "missing")
        syntax = policy.group_problems((f, "block") for f in self.findings("ruff"))
        self.assertEqual([len(p.findings) for p in syntax], [3])
        escapes = policy.group_problems((f, "block") for f in self.findings("clang-tidy"))
        self.assertEqual(sorted(len(p.findings) for p in escapes), [2, 2])

    def test_entry_for_a_file_outside_the_build_is_not_stale(self):
        entry = {"rule": "clang-tidy/x", "path": "t.cpp", "fingerprint": "f", "reason": "checked: never here"}
        skipped = policy.missing_coverage([("compile-db", "t.cpp", "not built")])
        self.assertEqual(policy.apply_suppressions([], [entry], datetime.date.today(), skipped, True)[0]["status"], "unverified")
        self.assertEqual(policy.apply_suppressions([], [entry], datetime.date.today(), set(), True)[0]["status"], "stale")

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed")
    def test_duplicate_keys_are_rejected(self):
        config = self.ws / ".gandalf.yml"
        config.write_text("version: 1\nsuppressions: []\nsuppressions: []\n")
        with self.assertRaisesRegex(policy.ConfigError, ":3: 'suppressions' appears twice"):
            policy.load_suppressions(config)

    def test_html_script_is_valid_javascript(self):
        script = policy.HTML_TEMPLATE.rsplit("<script>", 1)[1].split("</script>")[0]
        for line in script.splitlines():  # an unescaped newline in the template breaks a string over two lines
            self.assertEqual(line.count("'") % 2, 0, line)
        if shutil.which("node"):
            path = self.ws / "report.js"
            path.write_text(script)
            subprocess.run(["node", "--check", str(path)], check=True)

    def test_secrets_are_never_merged(self):
        self.write("gitleaks", [result("k", 1, "key"), result("k", 2, "key")])
        self.assertIn("Blocking findings (2)", self.run_policy("gate")[1])

    def test_html_escapes_code_and_hides_secrets(self):
        (self.ws / "a.cpp").write_text("x </script><script>alert(1)</script>\n")
        (self.ws / "key.pem").write_text("SECRET-LINE\n")
        self.write("cppcheck", [result("a.cpp", 1)])
        self.write("gitleaks", [result("key.pem", 1)])
        self.assertEqual(self.run_policy("html")[0], 0)
        page = (self.reports / "report.html").read_text()
        self.assertNotIn("<script>alert(1)", page)
        self.assertNotIn("SECRET-LINE", page)
        self.assertEqual(page.count("</script>"), 2)


if __name__ == "__main__":
    unittest.main()
