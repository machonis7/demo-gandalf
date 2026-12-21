import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "to_sarif", Path(__file__).resolve().parents[1] / ".scanner" / "to_sarif.py"
)
to_sarif = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(to_sarif)

DIFF = """\
diff --git a/app/web.py b/app/web.py
--- a/app/web.py
+++ b/app/web.py
@@ -10,0 +11,2 @@ def handler():
+    name = request.args["name"]
+    util.run(name)
@@ -20 +22 @@ def other():
-    old()
+    new()
diff --git a/new.sh b/new.sh
--- /dev/null
+++ b/new.sh
@@ -0,0 +1,3 @@
+#!/bin/bash
+echo hi
+ls
"""


def result(uri, line, end=None, flow=None, level=None, rule="r"):
    res = {
        "ruleId": rule,
        "message": {"text": "m"},
        "locations": [to_sarif.make_location(uri, line, 1, end)],
    }
    if level:
        res["level"] = level
    if flow:
        res["codeFlows"] = [
            {"threadFlows": [{"locations": [{"location": to_sarif.make_location(uri_, line_)} for uri_, line_ in flow]}]}
        ]
    return res


class DiffFilterTest(unittest.TestCase):
    def setUp(self):
        self.changes = to_sarif.parse_unified_diff(DIFF)

    def test_diff_body_is_not_parsed_as_headers(self):
        diff = "--- a/a.c\n+++ b/a.c\n@@ -3 +3,2 @@\n--- i;\n+++ i;\n+\fx\n@@ -9,0 +11 @@\n+y\n--- a/b.c\n+++ b/b.c\n@@ -1 +0,0 @@\n-z\n"
        self.assertEqual(to_sarif.parse_unified_diff(diff), {"a.c": {3, 4, 11}, "b.c": set()})

    def test_changed_lines_of_a_latin1_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args):
                subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=tmp, check=True, capture_output=True)
            git("init", "-q")
            for n, content in enumerate((b"a\n", b"a\n\x0c\n// \xe9\n")):
                (Path(tmp) / "\u00e9 x.c").write_bytes(content)
                git("add", ".")
                git("commit", "-q", "-m", str(n))
            self.assertEqual(to_sarif.changed_lines("HEAD~1", Path(tmp)), {"\u00e9 x.c": {2, 3}})
            self.assertEqual(to_sarif.source_lines(Path(tmp) / "\u00e9 x.c")[:2], ["a", "\f"])

    def test_parse_unified_diff(self):
        self.assertEqual(self.changes["app/web.py"], {11, 12, 22})
        self.assertEqual(self.changes["new.sh"], {1, 2, 3})

    def test_line_and_file_scope(self):
        self.assertTrue(to_sarif.result_is_new(result("app/web.py", 12), self.changes, "lines"))
        self.assertFalse(to_sarif.result_is_new(result("app/web.py", 15), self.changes, "lines"))
        self.assertTrue(to_sarif.result_is_new(result("app/web.py", 15), self.changes, "files"))
        self.assertFalse(to_sarif.result_is_new(result("other.py", 1), self.changes, "files"))

    def test_multiline_region_overlapping_change(self):
        self.assertTrue(to_sarif.result_is_new(result("app/web.py", 5, end=11), self.changes, "lines"))

    def test_taint_sink_in_unchanged_file_kept_when_source_changed(self):
        res = result("app/util.py", 4, flow=[("app/web.py", 11), ("app/util.py", 4)])
        self.assertTrue(to_sarif.result_is_new(res, self.changes, "lines"))


class NormalizeAndGateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, results):
        doc = to_sarif.build_sarif(name, "", {}, results)
        (self.dir / f"{name}.sarif").write_text(json.dumps(doc))

    def test_header_change_preserves_compilation_scope_but_filters_unrelated_opengrep_gaps(self):
        listing = self.dir / "not-analyzed.tsv"
        targets = ("compile-db\toptional.cpp\tnot built\n"
                   "clang-tidy\tcaller.cpp\tcompiler errors\n"
                   "cppcheck\tcaller.cpp\ttimeout\n"
                   "opengrep\tconfig.h\tparse error\n"
                   "opengrep\t(flows between files)\tstopped\n")
        listing.write_text(targets + "opengrep\tunrelated.py\tparse error\n")
        with mock.patch.object(to_sarif, "changed_lines", return_value={"config.h": {3}}):
            self.assertEqual(to_sarif.main(["filter", "--report-dir", str(self.dir), "--diff-base", "main",
                                            "--not-analyzed", str(listing)]), 0)
        self.assertEqual(listing.read_text(), targets)

    def test_required_tool_needs_valid_output_even_on_success(self):
        listing = self.dir / "not-analyzed.tsv"
        path = self.dir / "gitleaks.sarif"
        cmd = ["normalize", "--report-dir", str(self.dir), "--not-analyzed", str(listing),
               "--required-tool", "gitleaks", "0"]
        self.write("gitleaks", [])
        self.assertEqual(to_sarif.main(cmd), 0)
        self.assertTrue(path.is_file())
        self.assertEqual(to_sarif.read_not_analyzed(listing), [])
        path.unlink()
        for raw in (None, b"{", b"\xff", b'{"runs":[]}', b'{"runs":[{}]}', b'{"runs":[null]}'):
            with self.subTest(raw=raw):
                listing.write_text("")
                if raw is not None:
                    path.write_bytes(raw)
                self.assertEqual(to_sarif.main(cmd), 0)
                self.assertFalse(path.exists())
                self.assertEqual(to_sarif.read_not_analyzed(listing),
                                 [("gitleaks", "(all files)", "missing or invalid SARIF report")])

    def test_required_tool_detects_failed_invocation_even_with_results(self):
        listing = self.dir / "not-analyzed.tsv"
        data = to_sarif.build_sarif("Opengrep", "", {}, [result("a.py", 2)])
        data["runs"][0]["invocations"] = [{"executionSuccessful": False}]
        path = self.dir / "opengrep.sarif"
        path.write_text(json.dumps(data))
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--not-analyzed", str(listing),
                       "--required-tool", "opengrep", "0"])
        self.assertIn("unsuccessful", listing.read_text())
        self.assertEqual(to_sarif.count_results(path), 1)

    def test_required_tool_rejects_wrong_driver_and_malformed_invocations(self):
        data = to_sarif.build_sarif("Bandit", "", {}, [])
        self.assertTrue(to_sarif.complete_report(data, "bandit"))
        self.assertFalse(to_sarif.complete_report(data, "ruff"))
        data["runs"][0]["invocations"] = [None]
        self.assertFalse(to_sarif.complete_report(data, "bandit"))

    def test_cppcheck_merge_reports_corruption_and_preserves_valid_results(self):
        self.write("Cppcheck", [result("a.c", 3)])
        bad = self.dir / "invalid.sarif"
        bad.write_text("{")
        out = self.dir / "merged.sarif"
        self.assertEqual(to_sarif.main(["merge", "--output", str(out),
                                        str(self.dir / "Cppcheck.sarif"), str(bad)]), 2)
        self.assertEqual(to_sarif.count_results(out), 1)

    def test_required_tool_failure_keeps_usable_findings(self):
        listing = self.dir / "not-analyzed.tsv"
        self.write("ruff", [result("app.py", 2, rule="F821")])
        self.write("gitleaks", [])
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--not-analyzed", str(listing),
                       "--required-tool", "ruff", "2", "--required-tool", "gitleaks", "0"])
        self.assertEqual(to_sarif.read_not_analyzed(listing), [("ruff", "(all files)", "exited with code 2")])
        self.assertEqual(to_sarif.count_results(self.dir / "ruff.sarif"), 1)

    def test_jscpd_second_fragment_becomes_related_location(self):
        res = result("/ws/a.py", 79, end=95)
        res["message"]["text"] = "Clone detected in python, - /ws/a.py[79:28 - 95:68] and /ws/b.py[60:27 - 76:68]"
        self.write("jscpd", [res])
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--workspace", "/ws"])
        out = json.loads((self.dir / "jscpd.sarif").read_text())["runs"][0]["results"][0]
        uris = [loc["physicalLocation"]["artifactLocation"]["uri"] for loc in out["locations"] + out["relatedLocations"]]
        self.assertEqual(uris, ["a.py", "b.py"])

    def test_opengrep_rule_ids_and_workspace_paths_are_cleaned(self):
        res = result("/ws/a.py", 1, rule="opt.scanner.rules.custom.py-taint-command-injection")
        res["message"]["text"] = "secret found in /ws/a.py"
        self.write("opengrep", [res])
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--workspace", "/ws"])
        out = json.loads((self.dir / "opengrep.sarif").read_text())["runs"][0]["results"][0]
        self.assertEqual(out["ruleId"], "py-taint-command-injection")
        self.assertEqual(out["message"]["text"], "secret found in a.py")

    def test_duplicates_removed_and_test_paths_demoted(self):
        dup = result("src/a.c", 5, level="error", rule="nullPointer")
        self.write("cppcheck", [dup, dup, result("tests/t.c", 1, level="error", rule="memleak")])
        self.write("gitleaks", [result("tests/key.pem", 1, level="warning", rule="private-key")])
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--advisory-paths", r"(^|/)tests/"])
        cpp = json.loads((self.dir / "cppcheck.sarif").read_text())["runs"][0]["results"]
        self.assertEqual([(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], r["level"]) for r in cpp],
                         [("src/a.c", "error"), ("tests/t.c", "note")])
        leak = json.loads((self.dir / "gitleaks.sarif").read_text())["runs"][0]["results"][0]
        self.assertEqual(leak["level"], "warning")

    def test_findings_in_untracked_files_are_dropped(self):
        self.write("opengrep", [result("src/a.c", 1, level="error"), result("libtool", 9, level="warning")])
        tracked = self.dir / "tracked.txt"
        tracked.write_text("src/a.c\nREADME\n")
        to_sarif.main(["normalize", "--report-dir", str(self.dir), "--tracked-files", str(tracked)])
        out = json.loads((self.dir / "opengrep.sarif").read_text())["runs"][0]["results"]
        self.assertEqual([r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in out], ["src/a.c"])

    def test_excluded_files_are_dropped_but_never_secrets(self):
        self.write("cppcheck", [result("src/a.c", 1), result("contrib/z.h", 2)])
        self.write("gitleaks", [result("contrib/key", 1), result("deleted.key", 1)])
        (self.dir / "tracked.txt").write_text("src/a.c\ncontrib/z.h\ncontrib/key\n")
        (self.dir / "excluded.txt").write_text("contrib/z.h\ncontrib/key\n")

        def uris(*extra):
            to_sarif.main(["normalize", "--report-dir", str(self.dir), "--tracked-files", str(self.dir / "tracked.txt"),
                           "--excluded-files", str(self.dir / "excluded.txt"), *extra])
            return [[r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in
                     json.loads((self.dir / f"{tool}.sarif").read_text())["runs"][0]["results"]]
                    for tool in ("cppcheck", "gitleaks")]

        self.assertEqual(uris("--keep-untracked", "gitleaks"), [["src/a.c"], ["contrib/key", "deleted.key"]])
        self.assertEqual(uris(), [["src/a.c"], ["contrib/key"]])

    def test_entry_about_the_whole_scan_is_not_counted_as_a_file(self):
        entries = [("opengrep", "(flows between files)", "stopped"), ("opengrep", "a.c", "parse error")]
        self.assertEqual(to_sarif.not_analyzed_counts(entries, 0), "opengrep flows between files · opengrep 1 file")

    def test_compile_db_uses_one_entry_per_file_without_openmp(self):
        entries = [{"directory": f"/ws/{d}", "file": "../a.c", "arguments": ["gcc", "-fopenmp", "-c", "../a.c"]} for d in ("b1", "b2")]
        self.assertEqual([e["directory"] for e in to_sarif.one_entry_per_file(entries)], ["/ws/b1"])
        self.assertNotIn("-fopenmp", to_sarif.absolutize_entry(entries[0], sanitize_clang=True)["arguments"])

    def test_risky_integer_conversions_are_warnings(self):
        text = "".join(f"/ws/a.c:{n}:1: warning: {m}\n" for n, m in enumerate((
            "narrowing conversion from 'size_t' (aka 'unsigned long') to signed type 'int' is x [bugprone-narrowing-conversions]",
            "narrowing conversion from 'double' to 'float' [bugprone-narrowing-conversions]",
            "result of multiplication in type 'int' is x [bugprone-implicit-widening-of-multiplication-result]"), 1))
        results = to_sarif.convert_clang_tidy(text, Path("/ws"))["runs"][0]["results"]
        self.assertEqual([r["level"] for r in results], ["warning", "note", "warning"])

    def test_clang_tidy_path_and_assertions(self):
        (self.dir / "a.cpp").write_text("void f(int *p) {\n  my_assert(p);\n  use(*p);\n  if (p) go();\n  use(*p);\n}\n")
        rule = "[clang-analyzer-core.NullDereference,-warnings-as-errors]"
        text = "".join(f"{self.dir}/a.cpp:{line}:3: {text}\n" for line, text in (
            (3, f"error: Dereference of null pointer {rule}"), (2, "note: Assuming 'p' is null"),
            (1, "note: expanded from macro 'my_assert'"), (3, "note: Dereference of null pointer"),
            (5, f"error: Dereference of null pointer {rule}"), (4, "note: Assuming 'p' is null"), (4, "note: Taking false branch")))
        first, second = to_sarif.convert_clang_tidy(text, self.dir)["runs"][0]["results"]
        self.assertEqual((first["level"], second["level"]), ("warning", "error"))
        self.assertIn("only if an assertion fails", first["message"]["text"])
        steps = second["codeFlows"][0]["threadFlows"][0]["locations"]
        self.assertEqual([s["location"]["message"]["text"] for s in steps], ["Assuming 'p' is null", "Taking false branch"])
        # A change in a branch on the path does not bring up an old finding.
        data = {"runs": [{"results": [second]}]}
        self.assertEqual(to_sarif.filter_report(data, {"a.cpp": {4}}, "lines", False), (1, 0))

    def test_leak_inside_std_function_is_a_warning(self):
        rule = "[clang-analyzer-cplusplus.NewDeleteLeaks,-warnings-as-errors]"
        lib = "/sysroot/usr/include/c++/12/bits/std_function.h"
        text = "".join(f"{where}: {what}\n" for where, what in (
            (f"{self.dir}/a.cpp:3:5", f"error: Potential memory leak {rule}"),
            (f"{lib}:198:3", "note: Returned allocated memory"), (f"{self.dir}/a.cpp:3:5", "note: Potential memory leak"),
            (f"{self.dir}/a.cpp:9:5", f"error: Potential memory leak {rule}"),
            (f"{self.dir}/a.cpp:7:5", "note: Memory is allocated"), (f"{lib}:198:3", "note: Returned allocated memory"),
            (f"{self.dir}/a.cpp:12:5", f"error: Potential leak of memory pointed to by 'q' {rule}"),
            (f"{lib}:198:3", "note: Returned allocated memory")))
        results = to_sarif.convert_clang_tidy(text, self.dir)["runs"][0]["results"]
        # Memory allocated in the project's code, or a named pointer, still blocks.
        self.assertEqual([r["level"] for r in results], ["warning", "error", "error"])

    def test_rule_level_override(self):
        normalize = ["normalize", "--report-dir", str(self.dir), "--rule-level", "ruff:^(E|W)=note"]
        def levels():
            return [r["level"] for r in json.loads((self.dir / "ruff.sarif").read_text())["runs"][0]["results"]]

        self.write("ruff", [result("a.py", 1, level="error", rule="E501"), result("a.py", 2, level="error", rule="B006")])
        to_sarif.main(normalize)
        self.assertEqual(levels(), ["note", "error"])

    def test_first_matching_rule_level_wins(self):
        self.write("ruff", [result("a.py", 1, level="error", rule="F821"),
                            result("a.py", 2, level="error", rule="E501"),
                            result("a.py", 3, level="error", rule="B019")])
        to_sarif.main(["normalize", "--report-dir", str(self.dir),
                       "--rule-level", "ruff:^F82=error", "--rule-level", "ruff:^E=note",
                       "--rule-level", "ruff:.*=warning"])
        out = json.loads((self.dir / "ruff.sarif").read_text())["runs"][0]["results"]
        self.assertEqual([(r["ruleId"], r["level"]) for r in out],
                         [("F821", "error"), ("E501", "note"), ("B019", "warning")])

    def test_level_falls_back_to_rule_default(self):
        run = {"tool": {"driver": {"rules": [{"id": "x", "defaultConfiguration": {"level": "note"}}]}}}
        self.assertEqual(to_sarif.result_level({"ruleId": "x"}, run), "note")
        self.assertEqual(to_sarif.result_level({"ruleId": "y"}, run), "warning")


class CompileDbTest(unittest.TestCase):
    def test_autotools_entry_becomes_absolute(self):
        entry = {"directory": "/ws/src", "file": "usrstore.c",
                 "arguments": ["gcc", "-DHAVE_CONFIG_H", "-I.", "-I", "../include", "-isystem/opt/sdk",
                               "-c", "-o", "usrstore.o", "usrstore.c"]}
        out = to_sarif.absolutize_entry(entry)
        self.assertEqual(out["file"], "/ws/src/usrstore.c")
        self.assertEqual(out["arguments"], ["gcc", "-DHAVE_CONFIG_H", "-I/ws/src", "-I", "/ws/include",
                                            "-isystem/opt/sdk", "-c", "-o", "usrstore.o", "/ws/src/usrstore.c"])

    def test_bear_style_absolute_file_relative_argument(self):
        entry = {"directory": "/ws/src", "file": "/ws/src/tool.c",
                 "arguments": ["/usr/bin/gcc", "-I.", "-c", "-o", "tool.o", "tool.c"]}
        out = to_sarif.absolutize_entry(entry)
        self.assertEqual(out["arguments"], ["/usr/bin/gcc", "-I/ws/src", "-c", "-o", "tool.o", "/ws/src/tool.c"])

    def test_command_string_is_supported(self):
        out = to_sarif.absolutize_entry({"directory": "/ws/b", "file": "../a.c", "command": "cc -I.. -c ../a.c"})
        self.assertEqual(out["arguments"], ["cc", "-I/ws", "-c", "/ws/a.c"])


class ConvertTest(unittest.TestCase):
    def test_clang_tidy_only_warnings_as_errors_block(self):
        text = (
            "/ws/src/a.cpp:9:12: error: Dereference of null pointer "
            "[clang-analyzer-core.NullDereference,-warnings-as-errors]\n"
            "/ws/src/a.cpp:20:5: warning: function has high complexity "
            "[readability-function-cognitive-complexity]\n"
            "/ws/src/a.cpp:1:10: error: 'x.h' file not found [clang-diagnostic-error]\n"
        )
        results = to_sarif.convert_clang_tidy(text, Path("/ws"))["runs"][0]["results"]
        self.assertEqual(
            [(r["ruleId"], r["level"]) for r in results],
            [
                ("clang-analyzer-core.NullDereference", "error"),
                ("readability-function-cognitive-complexity", "note"),
                ("clang-diagnostic-error", "note"),
            ],
        )
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "src/a.cpp")

    def test_shellcheck_accepts_concatenated_arrays(self):
        item = '{"file": "/ws/a.sh", "line": 3, "column": 1, "level": "warning", "code": 2034, "message": "x"}'
        raw = f"[{item}]\n[]\n[{item}, {item}]\n"
        results = to_sarif.convert_shellcheck(raw, Path("/ws"))["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "a.sh")

    def test_vulture_skips_unused_imports(self):
        text = (
            "app/h.py:6: unused import 'os' (90% confidence)\n"
            "app/h.py:12: unused function 'parse' (60% confidence, 4 lines)\n"
        )
        results = to_sarif.convert_vulture(text, Path("/ws"))["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["ruleId"], "vulture/unused-function")
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["region"]["endLine"], 15)


class BuildServerIntegrationTest(unittest.TestCase):
    def test_file_uri_is_decoded_once_and_plain_paths_are_literal(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d).resolve()
            for name in ("пример файла.py", "a%20b.py", "a+b.py"):
                self.assertEqual(to_sarif.normalize_uri((ws / name).as_uri(), ws), name)
                self.assertEqual(to_sarif.normalize_uri(name, ws), name)

    def test_normalize_uri_strips_build_relative_prefix(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d)
            (ws / "src").mkdir()
            (ws / "src" / "main.cpp").write_text("int main() {}\n", encoding="utf-8")
            self.assertEqual(to_sarif.normalize_uri("../../src/main.cpp", ws), "src/main.cpp")
            self.assertEqual(to_sarif.normalize_uri("../../other/missing.cpp", ws), "../../other/missing.cpp")

    def test_compile_db_sanitize_sysroot_and_cppcheck(self):
        with tempfile.TemporaryDirectory() as d:
            tmp = Path(d)
            sysroot = tmp / "sysroot"
            (sysroot / "c++" / "12").mkdir(parents=True)
            (sysroot / "x86_64-linux-gnu" / "c++" / "12").mkdir(parents=True)
            (sysroot / "vendor-sdk" / "1.0").mkdir(parents=True)

            raw_cdb = [
                {
                    "directory": "/workdir/src/build/app",
                    "file": "/workdir/src/src/app.cpp",
                    "arguments": [
                        "g++",
                        "-Werror",
                        "-fconserve-stack",
                        "-I/usr/include",
                        "-I/usr/include/vendor-sdk/1.0",
                        "-isystem",
                        "/usr/include",
                        "-lfoo",
                        "-Wl,--as-needed",
                        "/workdir/src/src/app.cpp",
                    ],
                }
            ]
            in_path = tmp / "compile_commands.json"
            in_path.write_text(json.dumps(raw_cdb), encoding="utf-8")

            clang_out = tmp / "clang"
            cpp_out = tmp / "cppcheck"
            rc = to_sarif.main([
                "compile-db",
                "--input", str(in_path),
                "--output-dir", str(clang_out),
                "--cppcheck-output-dir", str(cpp_out),
                "--src-prefix-from", "/workdir/src",
                "--src-prefix-to", "/workspace",
                "--sysroot-include", str(sysroot),
                "--sanitize-clang",
            ])
            self.assertEqual(rc, 0)

            clang_entry = json.loads((clang_out / "compile_commands.json").read_text())[0]
            self.assertEqual(clang_entry["file"], "/workspace/src/app.cpp")
            # /workspace/build/app does not exist here: an existing parent is recorded instead.
            self.assertTrue(Path(clang_entry["directory"]).is_dir())
            self.assertNotIn("-Werror", clang_entry["arguments"])
            self.assertNotIn("-lfoo", clang_entry["arguments"])
            self.assertNotIn("-Wl,--as-needed", clang_entry["arguments"])
            self.assertIn("-Wno-enum-constexpr-conversion", clang_entry["arguments"])
            # Build-environment headers are system headers for clang: no diagnostics inside them, and
            # libstdc++ (-isystem c++/12, inserted first) stays ahead of them for #include_next.
            args = clang_entry["arguments"]
            self.assertIn(f"-isystem{sysroot}/vendor-sdk/1.0", args)
            self.assertNotIn(f"-I{sysroot}/vendor-sdk/1.0", args)
            self.assertFalse(any(a.startswith(f"-I{sysroot}") for a in args))
            self.assertLess(args.index(str(sysroot / "c++" / "12")), args.index(f"-isystem{sysroot}/vendor-sdk/1.0"))

            cpp_entry = json.loads((cpp_out / "compile_commands.json").read_text())[0]
            self.assertNotIn("/usr/include", cpp_entry["arguments"])
            self.assertNotIn(f"-I{sysroot}", cpp_entry["arguments"])
            self.assertIn(f"-I{sysroot}/vendor-sdk/1.0", cpp_entry["arguments"])

    def test_old_c_is_a_warning_like_in_gcc(self):
        flag = "-Wno-error=implicit-function-declaration"
        for name, expected in (("/a.c", True), ("/a.cpp", False)):
            entry = {"directory": "/", "file": name, "arguments": ["cc", "-Werror=implicit-function-declaration", "-c", name]}
            args = to_sarif.absolutize_entry(entry, sanitize_clang=True)["arguments"]
            self.assertEqual(flag in args, expected)
            if expected and "-Werror=implicit-function-declaration" in args:  # a package that forbids it keeps its rule
                self.assertLess(args.index(flag), args.index("-Werror=implicit-function-declaration"))

    def test_include_directories_outside_usr_include(self):
        with tempfile.TemporaryDirectory() as sysroot:
            glib = "/usr/lib/aarch64-linux-gnu/glib-2.0/include"
            Path(sysroot + "/_root" + glib).mkdir(parents=True)
            entry = {"directory": "/", "file": "/a.c", "arguments": ["cc", f"-I{glib}", "-I/usr/lib/none", "-c", "/a.c"]}
            args = to_sarif.absolutize_entry(entry, sysroot_include=sysroot, sanitize_clang=True)["arguments"]
            self.assertIn(f"-isystem{sysroot}/_root{glib}", args)
            self.assertIn("-I/usr/lib/none", args)

    def test_compile_db_uses_the_originals_of_copied_sources(self):
        # expat: debian/rules copies expat/ to src/ and srcw/ and compiles the copies
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        ws, gen = Path(tmp.name) / "ws", Path(tmp.name) / "gen"
        for path, text in ((ws / "expat/lib/a.c", "int a;"), (ws / "old/lib/a.c", "int old;"), (gen / "src/lib/a.c", "int a;"),
                           (gen / "srcw/lib/a.c", "int a;"), (gen / "src/lib/made.c", "int made;"),
                           (ws / "one/t.c", ""), (ws / "two/t.c", ""), (gen / "three/t.c", "")):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        entries = [{"directory": "/", "file": f"{ws}/{name}",
                    "arguments": ["cc", f"-I{gen}/src/lib", "-I", f"{ws}/src/lib", "-c", f"{ws}/{name}"]}
                   for name in ("src/lib/a.c", "srcw/lib/a.c", "src/lib/made.c", "three/t.c")]
        result = to_sarif.use_original_sources(entries, str(ws), str(gen))
        # both copies are one file; a generated file and a file with two possible originals stay as they are
        self.assertEqual([e["file"] for e in result], [f"{ws}/{n}" for n in ("expat/lib/a.c", "src/lib/made.c", "three/t.c")])
        self.assertEqual(result[0]["arguments"], ["cc", f"-I{ws}/expat/lib", f"-I{gen}/src/lib", "-I", f"{ws}/expat/lib",
                                                  "-I", f"{ws}/src/lib", "-c", f"{ws}/expat/lib/a.c"])
        self.assertEqual(result[1:], entries[2:])
        self.assertEqual(to_sarif.use_original_sources(entries, str(ws), ""), entries)

    def test_missing_out_of_tree_build_directory_is_replaced(self):
        # dh -B build: the build directory is not in the mounted sources; clang-tidy aborts with
        # "Cannot chdir" (exit 134) unless "directory" exists. Relative paths still resolve against it.
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d).resolve() / "workspace"
            gen = Path(d).resolve() / "gen-src"
            (ws / "src").mkdir(parents=True)
            (gen / "build").mkdir(parents=True)
            entry = {"directory": "/workdir/src/build/src", "file": "../../src/a.cpp",
                     "arguments": ["g++", "-I.", "-I../../src", "-c", "-o", "a.o", "../../src/a.cpp"]}
            out = to_sarif.absolutize_entry(entry, src_from="/workdir/src", src_to=str(ws))
            self.assertEqual(out["directory"], str(ws))
            self.assertEqual(out["file"], f"{ws}/src/a.cpp")
            self.assertEqual(out["arguments"], ["g++", f"-I{ws}/build/src", f"-I{ws}/src", "-c", "-o", "a.o",
                                                f"{ws}/src/a.cpp"])
            # A mirror of the build directory under the generated sources is preferred.
            out = to_sarif.absolutize_entry(dict(entry, directory="/workdir/src/build"), src_from="/workdir/src",
                                            src_to=str(ws), generated_src_dir=str(gen))
            self.assertEqual(out["directory"], str(gen / "build"))
            # An existing directory is kept as is.
            out = to_sarif.absolutize_entry(dict(entry, directory="/workdir/src/src"), src_from="/workdir/src",
                                            src_to=str(ws))
            self.assertEqual(out["directory"], f"{ws}/src")

    def test_sysroot_cxx_only_and_newest_gcc(self):
        with tempfile.TemporaryDirectory() as d:
            sysroot = Path(d)
            for ver in ("9", "12"):
                (sysroot / "c++" / ver).mkdir(parents=True)
            cxx = to_sarif.absolutize_entry(
                {"directory": "/src", "file": "/src/a.cpp", "arguments": ["g++", "-c", "/src/a.cpp"]},
                sysroot_include=str(sysroot), sanitize_clang=True)["arguments"]
            self.assertIn("-nostdinc++", cxx)
            self.assertIn(str(sysroot / "c++" / "12"), cxx)
            self.assertNotIn(str(sysroot / "c++" / "9"), cxx)
            c = to_sarif.absolutize_entry(
                {"directory": "/src", "file": "/src/a.c", "arguments": ["gcc", "-c", "/src/a.c"]},
                sysroot_include=str(sysroot), sanitize_clang=True)["arguments"]
            self.assertNotIn("-nostdinc++", c)
            self.assertIn(str(sysroot), c)

    def test_is_cxx(self):
        self.assertTrue(to_sarif._is_cxx(["cc", "-x", "c++", "a.h"], "a.h"))
        self.assertTrue(to_sarif._is_cxx(["cc", "-std=gnu++17", "a.inc"], "a.inc"))
        self.assertTrue(to_sarif._is_cxx(["/usr/bin/x86_64-linux-gnu-g++-12", "a.c"], "a.c"))
        self.assertFalse(to_sarif._is_cxx(["gcc", "-std=c11", "a.c"], "a.c"))

    def test_merge_combines_rules_and_drops_rule_index(self):
        def report(rule, uri):
            return {"runs": [{"tool": {"driver": {"name": "Cppcheck", "rules": [{"id": rule}]}},
                              "results": [{"ruleId": rule, "ruleIndex": 0, "level": "error",
                                           "message": {"text": rule},
                                           "locations": [to_sarif.make_location(uri, 1)]}]}]}
        merged = to_sarif.merge_sarif([report("nullPointer", "a.c"), report("uninitvar", "b.c"),
                                       report("nullPointer", "c.c")])
        run = merged["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Cppcheck")
        self.assertEqual([r["id"] for r in run["tool"]["driver"]["rules"]], ["nullPointer", "uninitvar"])
        self.assertEqual(len(run["results"]), 3)
        self.assertTrue(all("ruleIndex" not in r for r in run["results"]))
        self.assertIsNone(to_sarif.merge_sarif([]))

    def test_merge_without_inputs_writes_nothing(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / "cppcheck.sarif"
            self.assertEqual(to_sarif.main(["merge", "--output", str(out), str(Path(d) / "*.sarif")]), 0)
            self.assertFalse(out.exists())

    def test_normalize_moves_parse_failures_to_not_analyzed(self):
        with tempfile.TemporaryDirectory() as d:
            ws = Path(d).resolve()
            reports = ws / "reports"
            reports.mkdir()

            def result(rule, uri):
                return {"ruleId": rule, "level": "error", "message": {"text": rule},
                        "locations": [to_sarif.make_location(uri, 3)]}

            to_sarif.write_sarif(reports / "cppcheck.sarif", {"runs": [{"tool": {"driver": {"name": "Cppcheck"}},
                "results": [result("syntaxError", "src/a.cpp"), result("internalAstError", "src/b.cpp"),
                            result("nullPointer", "src/c.cpp")]}]})
            to_sarif.write_sarif(reports / "opengrep.sarif", {"runs": [{"tool": {"driver": {"name": "opengrep"}},
                "results": [], "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": [
                    {"level": "warning", "descriptor": {"id": "Other syntax error"},
                     "message": {"text": f"Other syntax error at line {ws}/src/c.cpp:469:\n single name expected"}},
                    {"level": "warning", "descriptor": {"id": "Syntax error"},
                     "message": {"text": f"Syntax error at line {ws}/build/gen.sh:2:\n `(){{` was unexpected"}},
                ]}]}]})
            tracked = ws / "tracked.txt"
            tracked.write_text("src/a.cpp\nsrc/b.cpp\nsrc/c.cpp\n", encoding="utf-8")
            listing = reports / "not-analyzed.tsv"
            listing.write_text("", encoding="utf-8")
            rc = to_sarif.main(["normalize", "--report-dir", str(reports), "--workspace", str(ws),
                                "--tracked-files", str(tracked), "--not-analyzed", str(listing),
                                "--parse-failure-rule", "cppcheck:^(syntaxError|internalAstError)$"])
            self.assertEqual(rc, 0)
            cppcheck = to_sarif.read_sarif(reports / "cppcheck.sarif")["runs"][0]["results"]
            self.assertEqual([r["ruleId"] for r in cppcheck], ["nullPointer"])
            self.assertEqual(to_sarif.read_not_analyzed(listing), [
                ("cppcheck", "src/a.cpp", "parse error (syntaxError)"),
                ("cppcheck", "src/b.cpp", "parse error (internalAstError)"),
                ("opengrep", "src/c.cpp", "parse error at line 469, taint flows may be missed"),
            ])  # build/gen.sh is not tracked by git: not listed

    def test_tidy_errors_keeps_error_blocks_and_drops_warning_blocks(self):
        raw = (
            "/sysroot/usr/include/boost/sml.hpp:900:3: warning: reserved identifier [bugprone-reserved-identifier]\n"
            "  900 | #define __BOOST_SML_X 1\n"
            "      |         ^\n"
            "/sysroot/usr/include/boost/sml.hpp:10:1: note: expanded from here\n"
            "   10 | template <class T>\n"
            "/ws/src/a.cpp:224:21: error: 'signed char' to 'int32_t' [bugprone-signed-char-misuse,-warnings-as-errors]\n"
            "  224 |     value = *data;\n"
            "/sysroot/usr/include/vendor-sdk/Handle.h:143:14: error: reference to 'Handle' is ambiguous [clang-diagnostic-error]\n"
            "  143 |     return Handle::FIRST;\n"
            "/sysroot/usr/include/vendor-log/Entities.hpp:418:8: note: candidate found by name lookup is 'format::Handle'\n"
            "  418 | struct Handle : BaseId\n"
            "Suppressed 190000 warnings (190000 in non-user code).\n"
            "190001 warnings and 2 errors generated.\n"
            "Error while processing /ws/src/a.cpp.\n"
        )
        out = to_sarif.tidy_error_blocks(raw).splitlines()
        self.assertEqual(out[:2], ["190001 warnings and 2 errors generated.", "Error while processing /ws/src/a.cpp."])
        # The compiler error and its candidate note come first, then the finding promoted to error.
        self.assertIn("reference to 'Handle' is ambiguous", out[2])
        self.assertIn("candidate found by name lookup", out[4])
        self.assertIn("bugprone-signed-char-misuse", out[6])
        self.assertFalse(any("sml.hpp" in line or "__BOOST_SML_X" in line or "template <class T>" in line
                             for line in out))
        self.assertFalse(any(line.startswith("Suppressed") for line in out))

    def test_tidy_errors_keeps_crash_tail(self):
        raw = "".join(f"/ws/a.cpp:{i}:1: warning: w [x]\n" for i in range(5)) + \
            'LLVM ERROR: Cannot chdir into "/workspace/build/src"!\nStack dump:\n0. Program arguments: clang-tidy\n'
        out = to_sarif.tidy_error_blocks(raw, max_lines=3)
        self.assertEqual(out.splitlines(), ['LLVM ERROR: Cannot chdir into "/workspace/build/src"!', "Stack dump:",
                                            "0. Program arguments: clang-tidy"])

    def test_affected_units_follow_includes(self):
        sources = {
            "inc/a.h": "", "inc/b.h": '#include "a.h"\n', "src/direct.cpp": "  #  include <lib/a.h>\n",
            "src/indirect.cc": '#include "../inc/b.h"\n', "src/other.cpp": '#include "c.h"\n// #include "a.h"\n',
            "src/macro.c": "#include CONFIG_HEADER\n", "gen/x.pb.cc": '#include "x.pb.h"\n', "gen/x.pb.h": '#include "b.h"\n',
        }
        self.assertEqual(to_sarif.affected_units(["inc/a.h"], sources),
                         ["gen/x.pb.cc", "src/direct.cpp", "src/indirect.cc", "src/macro.c"])
        self.assertEqual(to_sarif.affected_units(["c.h"], sources), ["src/macro.c", "src/other.cpp"])

    def test_group_not_analyzed_folds_line_numbers(self):
        groups = to_sarif.group_not_analyzed([
            ("opengrep", "a.cpp", "parse error at line 4, taint flows may be missed"),
            ("opengrep", "b.cpp", "parse error at line 90, taint flows may be missed"),
            ("clang-tidy", "c.cpp", "crashed or out of memory (exit 134)"),
        ])
        self.assertEqual(groups, [(("opengrep", "parse error, taint flows may be missed"), 2),
                                  (("clang-tidy", "crashed or out of memory"), 1)])


if __name__ == "__main__":
    unittest.main()
