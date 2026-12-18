import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CLI = Path(__file__).resolve().parents[1] / "cli" / "gandalf"
sys.path.insert(0, str(CLI.parent))
LOADER = importlib.machinery.SourceFileLoader("gandalf_cli", str(CLI))
gandalf = importlib.util.module_from_spec(importlib.util.spec_from_loader("gandalf_cli", LOADER))
LOADER.exec_module(gandalf)


class CliTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.src = self.root / "src"
        (self.src / "debian").mkdir(parents=True)
        (self.src / "debian" / "changelog").write_text("demo (1.0-1) unstable; urgency=low\n")
        (self.src / "debian" / "control").write_text("Source: demo\n")
        (self.src / "a.cpp").write_text("int a;\n")
        self.git("init", "-q", "-b", "main")
        self.commit("base")
        self.git("checkout", "-q", "-b", "feature")

    def git(self, *args):
        subprocess.run(["git", "-C", str(self.src), "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                       check=True, capture_output=True)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def package(self, *args):
        return gandalf.Package(gandalf.parse_args(["run", str(self.src), "--workspace", str(self.root / "ws"), *args]))

    def change(self, name, text="x\n"):
        (self.src / name).write_text(text)
        self.commit(f"change {name}")

    def test_build_is_skipped_without_cpp_changes(self):
        self.change("README.md")
        package = self.package("--diff", "main")
        with mock.patch.object(package, "docker", return_value=0) as docker:
            self.assertEqual(package.run(), 0)
        self.assertEqual(docker.call_count, 1)
        self.assertNotIn("COMPILE_COMMANDS_DIR", " ".join(docker.call_args.args))
        self.change("a.cpp", "int b;\n")
        self.assertTrue(self.package("--diff", "main").cpp_in_scope())

    def test_cpp_scope_preserves_utf8_paths(self):
        self.git("rm", "-q", "a.cpp")
        self.change("проба файла.cpp", "int main() {}\n")
        self.assertTrue(self.package().cpp_in_scope())
        self.assertTrue(self.package("--diff", "main").cpp_in_scope())

    def test_baseline_may_be_missing(self):
        base = self.root / "base"
        with mock.patch.object(gandalf.Package, "cpp_in_scope", return_value=False):
            self.assertNotIn("BASELINE_DIR", " ".join(self.package("--baseline", str(base)).scan_args()))
            base.mkdir()
            (base / "problems.json").write_text("[]")
            self.assertIn(f"{base}:/baseline:ro", self.package("--baseline", str(base)).scan_args())
            self.assertIn("BASELINE_DIR=/baseline", self.package("--diff", "main", "--baseline", str(base)).scan_args())

    def test_package_without_cpp_is_not_built(self):
        self.git("rm", "-q", "a.cpp")
        self.change("tool.py", "print(1)\n")
        self.assertFalse(self.package().cpp_in_scope())

    def test_build_works_on_a_copy(self):
        (self.src / ".gitignore").write_text("out/\n")
        (self.src / "out").mkdir()
        (self.src / "out" / "old.o").write_text("")
        (self.src / "new file.cpp").write_text("int n;\n")  # not committed yet
        (self.src / "a.cpp").unlink()
        package = self.package()
        package.bw_dir.mkdir(parents=True)
        package.copy_sources()
        self.assertFalse((package.build_src / "out").exists())
        self.assertFalse((package.build_src / "a.cpp").exists())
        self.assertIn("./new file.cpp\n", (package.bw_dir / "sources.txt").read_text())
        (package.build_src / "debian" / "control").write_text("changed by the build")
        self.assertEqual((self.src / "debian" / "control").read_text(), "Source: demo\n")

    def test_scan_mounts_the_build_data(self):
        package = self.package("--diff", "origin/main", "--mode", "enforce")
        with mock.patch.object(package, "cpp_in_scope", return_value=True):
            with self.assertRaises(gandalf.GandalfError):
                package.scan_args()  # not built yet
            (package.staging / "usr-include").mkdir(parents=True)
            (package.staging / "usr-include" / "stdio.h").write_text("")
            (package.staging / "gen-src").mkdir()
            (package.bw_dir / "compile_commands.json").write_text("[]")
            args = package.scan_args()
        self.assertIn(f"{self.src}:/workspace:ro", args)
        for setting in ("BASE_REF=main", "SCAN_SCOPE=lines", "GATE_MODE=enforce", "POLICY_LOCKED=true",
                        "CDB_SRC_PREFIX=/workdir/src", "SYSROOT_INCLUDE_DIR=/sysroot/usr/include"):
            self.assertIn(setting, args)
        self.assertFalse(any(arg.startswith("GENERATED_SRC_DIR") for arg in args))  # nothing generated

    def test_scanner_exit_code_is_kept_and_container_failure_is_not_a_finding(self):
        package = self.package()
        with mock.patch.object(package, "scan_args", return_value=["run"]):
            with mock.patch.object(package, "docker", return_value=1):
                self.assertEqual(package.scan(), 1)
            with mock.patch.object(package, "docker", return_value=125), self.assertRaises(gandalf.GandalfError) as ctx:
                package.scan()
        self.assertEqual(ctx.exception.code, gandalf.EXIT_ANALYSIS)

    def test_build_failure_is_explained(self):
        package = self.package()
        package.output.mkdir(parents=True)
        (package.output / "health.tsv").write_text("old")  # earlier scan of the same commit

        def build(*_args, **_kwargs):
            (package.bw_dir / "build.log").write_text(
                "g++ -Werror=format -Wno-error -c a.cpp\n/workdir/src/a.cpp:1:5: error: 'x' is uninitialized\n"
                "    1 | int a;\nmake: *** [Makefile:1: all] Error 1\n")
            raise gandalf.GandalfError("docker run failed (exit 2)")

        with mock.patch.object(package, "buildenv_image", return_value="img"), \
                mock.patch.object(package, "docker", side_effect=build), \
                self.assertRaises(gandalf.GandalfError) as ctx:
            package.run()
        self.assertEqual(ctx.exception.code, gandalf.EXIT_ANALYSIS)
        self.assertIn("does not build", str(ctx.exception))
        summary = (package.output / "summary.md").read_text()
        self.assertIn("```\na.cpp:1:5: error: 'x' is uninitialized\n    1 | int a;", summary)
        self.assertFalse((package.output / "health.tsv").exists())

    def test_bad_package_name_is_rejected_before_workspace_use(self):
        for name in ("", "invalid/name", "."):
            with self.subTest(name=name):
                (self.src / "debian/changelog").write_text(name)
                with self.assertRaises(gandalf.GandalfError) as error:
                    self.package()
                self.assertEqual(error.exception.code, gandalf.EXIT_CONFIG)

    def test_failed_config_check_cannot_start_a_build(self):
        (self.src / ".gandalf.yml").write_text("version: 1\n")
        package = self.package()
        with mock.patch.object(package, "docker", return_value=125), mock.patch.object(package, "build") as build:
            with self.assertRaises(gandalf.GandalfError) as error:
                package.run()
            self.assertEqual(error.exception.code, gandalf.EXIT_ANALYSIS)
            build.assert_not_called()
        with mock.patch.object(package, "docker", return_value=3):
            self.assertEqual(package.run(), gandalf.EXIT_CONFIG)

    def test_not_a_package(self):
        with mock.patch.dict(os.environ), self.assertRaises(gandalf.GandalfError) as ctx:
            gandalf.Package(gandalf.parse_args(["run", str(self.root)]))
        self.assertEqual(ctx.exception.code, gandalf.EXIT_CONFIG)


if __name__ == "__main__":
    unittest.main()
