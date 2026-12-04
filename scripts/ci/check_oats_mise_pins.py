#!/usr/bin/env python3
"""Keep task-scoped Mise OATS/GCX assets aligned with OBI's installer pins."""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
INSTALLER = ROOT / ".obi-src/scripts/install-oats-tools.sh"
LOCK = ROOT / "mise.lock"
TASKS = ROOT / ".mise/tasks/make.toml"
TOOL_REPOS = {"oats": "grafana/oats", "gcx": "grafana/gcx"}
ARCHES = {"amd64": "linux-x64", "arm64": "linux-arm64"}


def fail(message: str) -> None:
    print(f"OATS Mise pin check: {message}", file=sys.stderr)
    raise SystemExit(1)


def installer_pins() -> dict[str, dict[str, tuple[str, str]]]:
    text = INSTALLER.read_text()
    pins: dict[str, dict[str, tuple[str, str]]] = {}
    for arch in ARCHES:
        match = re.search(
            rf"(?m)^{arch}\)\s*(.*?)\s*;;", text, flags=re.DOTALL
        )
        if not match:
            fail(f"could not find {arch} pins in {INSTALLER.relative_to(ROOT)}")
        block = match.group(1)
        pins[arch] = {}
        for tool in TOOL_REPOS:
            version_match = re.search(
                rf"^[ \t]*{tool.upper()}_VERSION=(v\S+)$", block, re.M
            )
            checksum_match = re.search(
                rf"^[ \t]*{tool.upper()}_SHA256=([0-9a-f]{{64}})$", block, re.M
            )
            if not version_match or not checksum_match:
                fail(f"could not parse {tool} {arch} version/checksum from installer")
            pins[arch][tool] = (version_match.group(1), checksum_match.group(1))
    return pins


def lock_tools() -> dict[str, dict[str, object]]:
    data = tomllib.loads(LOCK.read_text())
    found: dict[str, dict[str, object]] = {}
    entries = data.get("tools", {})
    for name, repo in TOOL_REPOS.items():
        alias = f"github:{repo}"
        tool_entries = entries.get(alias, [])
        if len(tool_entries) > 1:
            fail(f"duplicate lock entries for {alias}")
        if tool_entries:
            found[name] = tool_entries[0]
    return found


def check() -> None:
    pins = installer_pins()
    locked = lock_tools()
    for tool, repo in TOOL_REPOS.items():
        if tool not in locked:
            fail(f"missing github:{repo} from mise.lock")
        entry = locked[tool]
        arch_versions = {pins[arch][tool][0] for arch in ARCHES}
        if len(arch_versions) != 1:
            fail(f"OBI installer has inconsistent {tool} versions across Linux architectures")
        version = next(iter(arch_versions))
        if entry.get("version") != version.removeprefix("v"):
            fail(f"mise.lock {tool} version does not match OBI installer ({version})")
        for arch, platform in ARCHES.items():
            platform_entry = entry.get(f"platforms.{platform}")
            if not isinstance(platform_entry, dict):
                fail(f"mise.lock is missing {tool} for {platform}")
            installer_version, checksum = pins[arch][tool]
            archive = f"{tool}_{installer_version.removeprefix('v')}_linux_{arch}.tar.gz"
            expected_url = (
                f"https://github.com/grafana/{tool}/releases/download/"
                f"{installer_version}/{archive}"
            )
            if platform_entry.get("url") != expected_url:
                fail(f"mise.lock {tool} {platform} URL does not match OBI installer")
            if platform_entry.get("checksum") != f"sha256:{checksum}":
                fail(f"mise.lock {tool} {platform} checksum does not match OBI installer")

    # TOML files in .mise/tasks are file-task maps keyed directly by task name.
    task_map = tomllib.loads(TASKS.read_text())
    oats_tasks = {
        name: task
        for name, task in task_map.items()
        if name == "oats:test" or name.startswith("oats:test:")
    }
    if not oats_tasks:
        fail("no OATS test tasks found in generated Mise tasks")
    for name, task in oats_tasks.items():
        task_tools = task.get("tools", {})
        for tool in TOOL_REPOS:
            tool_config = task_tools.get(f"github:grafana/{tool}")
            expected_version = pins["amd64"][tool][0]
            if not isinstance(tool_config, dict) or tool_config.get("version") != expected_version:
                fail(f"task {name} must task-scope github:grafana/{tool}@{expected_version}")
    for name, task in task_map.items():
        if name not in oats_tasks and task.get("tools"):
            if TOOL_REPOS and any(
                f"github:{repo}" in task["tools"] for repo in TOOL_REPOS.values()
            ):
                fail(f"OATS/GCX tools must not be provisioned by non-OATS task {name}")

    root_config = tomllib.loads((ROOT / "mise.toml").read_text())
    if any(f"github:{repo}" in root_config.get("tools", {}) for repo in TOOL_REPOS.values()):
        fail("OATS/GCX must remain task-scoped, not in root [tools]")
    print("OATS Mise pin check: task-scoped assets match OBI installer pins")


if __name__ == "__main__":
    check()
