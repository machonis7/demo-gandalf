#!/usr/bin/env python3
"""codeql-levels.py FILE: write the level of the rule into every result, where compare.py looks for it."""
import collections
import json
import sys

data = json.load(open(sys.argv[1]))
count = collections.Counter()
for run in data["runs"]:
    components = [run["tool"]["driver"], *run["tool"].get("extensions", [])]
    levels = {rule["id"]: (rule.get("defaultConfiguration") or {}).get("level", "warning")
              for component in components for rule in component.get("rules", [])}
    for result in run["results"]:
        result.setdefault("level", levels[result["ruleId"]])
        count[result["level"], result["ruleId"]] += 1
json.dump(data, open(sys.argv[1], "w"))
by_level = collections.Counter()
for (level, _), n in count.items():
    by_level[level] += n
print("findings", dict(by_level), "top:", count.most_common(8))
