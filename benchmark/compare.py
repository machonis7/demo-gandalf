#!/usr/bin/env python3
"""compare.py PACKAGE...: which security patches does the scanner notice?

A finding counts as a detection only when it is in the vulnerable version, gone in the fixed version, and within
NEAR lines of code the patch changes. "near" shows patches with any finding there, also one that stays after the fix.
"""
import collections
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WS = os.environ.get("BENCH_WS", "ws")
NEAR = 10
SKIP = {"gitleaks", "jscpd", "vulture"}


def findings(package, variant):
    out = []
    for report in glob.glob(f"{HERE}/{WS}/{package}/{variant}/GANDALF/*/*/*.sarif"):
        tool = os.path.basename(report)[:-6]
        if tool in SKIP:
            continue
        for run in json.load(open(report))["runs"]:
            for res in run.get("results") or []:
                loc = res["locations"][0]["physicalLocation"]
                path, line = loc["artifactLocation"]["uri"], loc.get("region", {}).get("startLine", 1)
                out.append((path, line, f"{tool}/{res['ruleId']}", res.get("level", "warning"), res["message"]["text"]))
    return out


CACHE = {}


def normalized(package, variant, path):
    key = (package, variant, path)
    cache = CACHE
    if key not in cache:
        try:
            with open(f"{HERE}/{package}/{variant}/{path}", errors="replace") as src:
                cache[key] = [" ".join(line.split()) for line in src]
        except OSError:
            cache[key] = []
    return cache[key]


def signature(package, variant, finding):
    path, line, rule, _, message = finding
    lines = normalized(package, variant, path)
    return path, rule, lines[line - 1] if line <= len(lines) else "", re.sub(r"\d+", "N", message)


def patch_places(package, name):
    """Code the patch changes, as line numbers of the vulnerable tree (found by text: other patches shift lines)."""
    places = collections.defaultdict(set)
    path, after = None, []

    def flush():
        # `after` is the pre-image of one hunk: (text, changed)
        if not path or not after:
            return
        source = normalized(package, "vuln", path)
        wanted = [text for text, _ in after]
        for start in range(len(source) - len(wanted) + 1):
            if source[start:start + len(wanted)] == wanted:
                places[path].update(start + i + 1 for i, (_, changed) in enumerate(after) if changed)
                return
    for raw in open(f"{HERE}/{package}/fixed/debian/patches/{name}", errors="replace"):
        line = raw.rstrip("\n")
        if line.startswith("--- "):
            flush()
            after = []
            path = None
        elif line.startswith("+++ "):
            path = line[4:].split("\t")[0].strip().split("/", 1)[-1]
        elif line.startswith("@@"):
            flush()
            after = []
        elif path and line[:1] in (" ", "-", ""):
            after.append((" ".join(line[1:].split()), line[:1] == "-"))
        elif path and line[:1] == "+" and after:
            after[-1] = (after[-1][0], True)  # insertion point
    flush()
    return {p: lines for p, lines in places.items() if re.search(r"\.(c|cc|cpp|h|hpp|py|sh)$", p) and "test" not in p.lower()}


total = collections.Counter()
rules = collections.Counter()
for package in sys.argv[1:]:
    vuln, fixed = findings(package, "vuln"), findings(package, "fixed")
    left = collections.Counter(signature(package, "fixed", f) for f in fixed)
    vanished = []
    for finding in vuln:
        sig = signature(package, "vuln", finding)
        if left[sig]:
            left[sig] -= 1
        else:
            vanished.append(finding)
    by_file = collections.defaultdict(list)
    for finding in vuln:
        by_file[finding[0]].append(finding)
    gone = set(vanished)
    groups = collections.defaultdict(list)
    for name in open(f"{HERE}/{package}/reversed.txt").read().split():
        match = re.search(r"(CVE|GHSA)-[0-9a-zA-Z]+-[0-9a-zA-Z]+", name)
        groups[match.group(0) if match else name].append(name)
    count = collections.Counter()
    print(f"\n== {package}: {len(vuln)} findings in the vulnerable version, {len(vanished)} of them gone after the patches")
    for cve, names in sorted(groups.items()):
        places = collections.defaultdict(set)
        for name in names:
            for path, lines in patch_places(package, name).items():
                places[path] |= lines
        if not places:
            count["no source change"] += 1
            continue
        count["usable"] += 1
        near = [f for path, lines in places.items() for f in by_file[path] if any(abs(f[1] - n) <= NEAR for n in lines)]
        hits = [f for f in near if f in gone]
        levels = {f[3] for f in hits}
        kind = "error" if "error" in levels else "warning" if "warning" in levels else "note" if levels else \
            "near only" if near else "nothing"
        count[kind] += 1
        for rule in {(f[2], f[3]) for f in hits}:
            rules[rule] += 1
        if hits:
            print(f"  {cve}: {kind}")
            for f in sorted(set(hits), key=lambda f: ("error", "warning", "note").index(f[3]))[:4]:
                print(f"      {f[3]:7} {f[0]}:{f[1]} {f[2]}: {f[4][:110]!r}")
    print("  " + ", ".join(f"{k}: {v}" for k, v in count.most_common()))
    total += count
print("\nTOTAL", dict(total))
print("\nRules that noticed a patched defect (number of CVEs):")
for (rule, level), n in rules.most_common(40):
    print(f"  {n:3} {level:7} {rule}")
