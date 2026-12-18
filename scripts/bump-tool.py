#!/usr/bin/env python3
"""Check and bump the tool versions pinned in .scanner/Dockerfile.

  scripts/bump-tool.py --check            # pinned vs. latest version of every tool
  scripts/bump-tool.py opengrep           # bump to the latest release, checksum recomputed
  scripts/bump-tool.py node 22.24.0       # bump to a given version

Afterwards open a pull request: CI rebuilds the image and runs the end-to-end test and Trivy.
For analyser upgrades also run the False-Positive Benchmark workflow before releasing.
Set GITHUB_TOKEN to avoid GitHub API rate limits.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, Optional

DOCKERFILE = Path(__file__).resolve().parents[1] / ".scanner" / "Dockerfile"


def http_get(url: str) -> bytes:
    headers = {"User-Agent": "gandalf-bump"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=300) as response:
        return response.read()


def http_json(url: str):
    return json.loads(http_get(url))


def gh_latest(repo: str) -> str:
    tag = http_json(f"https://api.github.com/repos/{repo}/releases/latest")["tag_name"]
    return tag[1:] if tag.startswith("v") else tag


def pypi_latest(name: str) -> str:
    return http_json(f"https://pypi.org/pypi/{name}/json")["info"]["version"]


def npm_latest(name: str, major: Optional[str] = None) -> str:
    data = http_json(f"https://registry.npmjs.org/{name}")
    if major is None:
        return data["dist-tags"]["latest"]
    versions = [v for v in data["versions"] if v.split(".")[0] == major and "-" not in v]
    return max(versions, key=lambda v: tuple(int(x) for x in v.split(".")))


def node_latest(major: str) -> str:
    releases = http_json("https://nodejs.org/dist/index.json")
    return next(r["version"][1:] for r in releases if r["version"].startswith(f"v{major}."))


def go_latest() -> str:
    return http_json("https://go.dev/dl/?mode=json")[0]["version"][2:]


def rules_latest() -> str:
    return http_json("https://api.github.com/repos/opengrep/opengrep-rules/commits/main")["sha"]


def major_of(version: str) -> str:
    return version.split(".")[0]


@dataclass
class Tool:
    version_arg: str
    latest: Callable[[str], str]
    url: Optional[str] = None
    checksum_arg: Optional[str] = None
    note: str = ""
    arch: Optional[Dict[str, str]] = None  # Docker TARGETARCH -> name in the download URL ({a})


TOOLS = {
    "cppcheck": Tool("CPPCHECK_VERSION", lambda cur: gh_latest("danmar/cppcheck"),
                     "https://github.com/danmar/cppcheck/archive/refs/tags/{v}.tar.gz", "CPPCHECK_SHA256"),
    "go": Tool("GO_VERSION", lambda cur: go_latest(),
               "https://go.dev/dl/go{v}.linux-{a}.tar.gz", "GO_SHA256", "toolchain used to rebuild Gitleaks",
               {"amd64": "amd64", "arm64": "arm64"}),
    "gitleaks": Tool("GITLEAKS_VERSION", lambda cur: gh_latest("gitleaks/gitleaks"),
                     "https://github.com/gitleaks/gitleaks/archive/refs/tags/v{v}.tar.gz", "GITLEAKS_SRC_SHA256",
                     "review GITLEAKS_MODULE_UPGRADES and drop modules the new release already includes"),
    "node": Tool("NODE_VERSION", lambda cur: node_latest(major_of(cur)),
                 "https://nodejs.org/dist/v{v}/node-v{v}-linux-{a}.tar.xz", "NODE_SHA256", "same major only",
                 {"amd64": "x64", "arm64": "arm64"}),
    "npm": Tool("NPM_VERSION", lambda cur: npm_latest("npm")),
    "jscpd": Tool("JSCPD_VERSION", lambda cur: npm_latest("jscpd", major_of(cur)), note="same major only"),
    "shellcheck": Tool("SHELLCHECK_VERSION", lambda cur: gh_latest("koalaman/shellcheck"),
                       "https://github.com/koalaman/shellcheck/releases/download/v{v}/shellcheck-v{v}.linux.{a}.tar.xz",
                       "SHELLCHECK_SHA256", arch={"amd64": "x86_64", "arm64": "aarch64"}),
    "opengrep": Tool("OPENGREP_VERSION", lambda cur: gh_latest("opengrep/opengrep"),
                     "https://github.com/opengrep/opengrep/releases/download/v{v}/opengrep_linux_{a}", "OPENGREP_SHA256",
                     arch={"amd64": "x86", "arm64": "aarch64"}),
    "opengrep-rules": Tool("OPENGREP_RULES_SHA", lambda cur: rules_latest(),
                           "https://github.com/opengrep/opengrep-rules/archive/{v}.tar.gz", "OPENGREP_RULES_SHA256",
                           "commit of opengrep/opengrep-rules"),
    "ruff": Tool("RUFF_VERSION", lambda cur: pypi_latest("ruff")),
    "bandit": Tool("BANDIT_VERSION", lambda cur: pypi_latest("bandit")),
    "vulture": Tool("VULTURE_VERSION", lambda cur: pypi_latest("vulture")),
}


def read_arg(text: str, name: str) -> str:
    match = re.search(rf"^ARG {name}=(.*)$", text, flags=re.M)
    if not match:
        sys.exit(f"ARG {name} not found in {DOCKERFILE}")
    return match.group(1).strip().strip('"')


def write_arg(text: str, name: str, value: str) -> str:
    return re.sub(rf"^ARG {name}=.*$", f"ARG {name}={value}", text, count=1, flags=re.M)


def check(text: str) -> None:
    print(f"{'tool':16} {'pinned':42} latest")
    for name, tool in TOOLS.items():
        current = read_arg(text, tool.version_arg)
        try:
            latest = tool.latest(current)
        except Exception as exc:  # one unreachable registry must not hide the other tools
            latest = f"? ({exc.__class__.__name__})"
        hint = ""
        if latest != current and not latest.startswith("?"):
            hint = "  <- update available" + (f" ({tool.note})" if tool.note else "")
        print(f"{name:16} {current:42} {latest}{hint}")
    print(f"{'llvm (apt)':16} {read_arg(text, 'LLVM_VERSION'):42} tied to the Ubuntu release; change with the base image")


def bump(text: str, name: str, version: Optional[str]) -> str:
    tool = TOOLS[name]
    current = read_arg(text, tool.version_arg)
    version = version or tool.latest(current)
    if version == current:
        print(f"{name} is already at {version}")
        return text
    print(f"{name}: {current} -> {version}")
    text = write_arg(text, tool.version_arg, version)
    if tool.url and tool.checksum_arg:
        for arch, name_in_url in (tool.arch or {"": ""}).items():
            url = tool.url.format(v=version, a=name_in_url)
            arg = f"{tool.checksum_arg}_{arch.upper()}" if arch else tool.checksum_arg
            print(f"  downloading {url}")
            digest = hashlib.sha256(http_get(url)).hexdigest()
            text = write_arg(text, arg, digest)
            print(f"  {arg}={digest}")
    if tool.note:
        print(f"  note: {tool.note}")
    return text


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("tool", nargs="?", choices=sorted(TOOLS))
    parser.add_argument("version", nargs="?", help="target version (default: latest)")
    parser.add_argument("--check", action="store_true", help="list pinned and latest versions")
    args = parser.parse_args()

    text = DOCKERFILE.read_text(encoding="utf-8")
    if args.check or not args.tool:
        check(text)
        return 0
    new_text = bump(text, args.tool, args.version)
    if new_text != text:
        DOCKERFILE.write_text(new_text, encoding="utf-8")
        print(f"Updated {DOCKERFILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
