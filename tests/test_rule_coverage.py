import importlib.util
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class CoverageTest(unittest.TestCase):
    @unittest.skipUnless(importlib.util.find_spec("yaml"), "PyYAML required")
    def test_each_custom_rule_has_positive_and_negative_examples(self):
        import yaml

        seen = set()
        for source in sorted((ROOT / ".scanner/rules").glob("*.yaml")):
            cases = list((ROOT / "tests/rules").glob(source.stem + ".*"))
            self.assertTrue(cases, source.name)
            examples = "\n".join(path.read_text(encoding="utf-8") for path in cases)
            ids = [rule["id"] for rule in yaml.safe_load(source.read_text(encoding="utf-8"))["rules"]]
            for name in ids:
                self.assertNotIn(name, seen)
                seen.add(name)
            for marker in ("ruleid", "ok"):
                with self.subTest(file=source.name, marker=marker):
                    annotated = re.findall(r"(?:#|//)\s*" + marker + r":\s*([\w.-]+)", examples)
                    self.assertEqual(set(annotated), set(ids))
        self.assertTrue(seen)
