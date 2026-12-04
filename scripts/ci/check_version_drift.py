#!/usr/bin/env python3
"""Check deliberately shared tool versions and exercise mismatch diagnostics.

Run from any directory with ``python3 scripts/ci/check_version_drift.py``.
Only compare versions that are intentionally shared. In particular, this does
not compare native clang to the conda LLVM tools, nor image digests to tags.
"""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
GRADLE_DOCKERFILES = (
    Path("Dockerfile"),
    Path("javaagent.Dockerfile"),
    Path("internal/test/beyla_extensions/components/beyla/Dockerfile-with-javaagent"),
)
GRADLE_FROM = re.compile(r"^\s*FROM(?:\s+--platform=\S+)?\s+gradle:(\S+)", re.IGNORECASE)
GRADLE_COPY = re.compile(r"--from=gradle:(\S+)", re.IGNORECASE)
PINNED_GRADLE_IMAGE = re.compile(r"(\d+\.\d+\.\d+)-jdk21-noble@sha256:[0-9a-f]{64}\Z")
GRADLE_WORKFLOWS = (
    Path(".github/workflows/release-binaries-base.yml"),
    Path(".github/workflows/pull_request.yml"),
)
GRADLE_WORKFLOW_VERSION = re.compile(r'^\s*gradle-version:\s*["\']?(\S+?)["\']?\s*(?:#.*)?$')
JAVA_WORKFLOWS = (
    Path(".github/workflows/release-binaries-base.yml"),
    Path(".github/workflows/pull_request.yml"),
)
JAVA_WORKFLOW_VERSION = re.compile(r'^\s*java-version:\s*["\']?(\d+\.\d+\.\d+)["\']?\s*(?:#.*)?$')
JAVA_MISE_VERSION = re.compile(r"(?:temurin-)?(\d+\.\d+\.\d+)")
LINTER_IMAGES = {
    "shellcheck": "SHELLCHECK_IMG",
    "actionlint": "ACTIONLINT_IMG",
    "hadolint": "HADOLINT_IMG",
    "rumdl": "RUMDL_IMG",
    "taplo": "TAPLO_IMG",
}
PINNED_IMAGE_VERSION = re.compile(r":v?(\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}\b")


def gradle_drift(mise_toml: str, dockerfiles: dict[str, str]) -> list[str]:
    """Return concise diagnostics for mismatched intentional Gradle pins."""
    try:
        configured = tomllib.loads(mise_toml)["tools"]["gradle"]
    except (KeyError, tomllib.TOMLDecodeError) as error:
        return [f"mise.toml: unable to read [tools].gradle ({error})"]
    diagnostics = []
    for path, contents in dockerfiles.items():
        refs = []
        for line_number, line in enumerate(contents.splitlines(), start=1):
            match = GRADLE_FROM.search(line) or GRADLE_COPY.search(line)
            if match:
                refs.append((line_number, match.group(1)))
        if not refs:
            diagnostics.append(f"{path}: no Gradle FROM/COPY image reference found")
            continue
        for line_number, image in refs:
            match = PINNED_GRADLE_IMAGE.fullmatch(image)
            if not match:
                diagnostics.append(
                    f"{path}:{line_number}: Gradle image {image} must use a versioned jdk21-noble tag "
                    "and sha256 digest"
                )
            elif match.group(1) != configured:
                diagnostics.append(
                    f"{path}:{line_number}: Gradle image {match.group(1)} differs from mise.toml Gradle {configured}"
                )
    return diagnostics


def gradle_workflow_drift(mise_toml: str, workflows: dict[str, str]) -> list[str]:
    """Check explicit setup-gradle versions against Mise's shared Gradle pin."""
    try:
        configured = tomllib.loads(mise_toml)["tools"]["gradle"]
    except (KeyError, tomllib.TOMLDecodeError) as error:
        return [f"mise.toml: unable to read [tools].gradle ({error})"]
    diagnostics = []
    for path, contents in workflows.items():
        versions = [
            (line_number, match.group(1))
            for line_number, line in enumerate(contents.splitlines(), start=1)
            if (match := GRADLE_WORKFLOW_VERSION.match(line))
        ]
        if not versions:
            diagnostics.append(f"{path}: expected an explicit gradle-version input")
        for line_number, version in versions:
            if version != configured:
                diagnostics.append(
                    f"{path}:{line_number}: Gradle version {version} differs from mise.toml Gradle {configured}"
                )
    return diagnostics


def lock_drift(mise_toml: str, lockfile: str) -> list[str]:
    """Check locked Gradle/JDK selectors still match the declared Mise pins."""
    try:
        configured = tomllib.loads(mise_toml)["tools"]
        locked = tomllib.loads(lockfile)["tools"]
    except (KeyError, tomllib.TOMLDecodeError) as error:
        return [f"Mise config/lock: unable to read tool versions ({error})"]
    diagnostics = []
    for tool in ("gradle", "java"):
        entries = locked.get(tool, [])
        if isinstance(entries, dict):
            entries = [entries]
        if len(entries) != 1:
            diagnostics.append(f"mise.lock: expected one locked {tool} entry, found {len(entries)}")
            continue
        entry = entries[0]
        expected = configured.get(tool)
        if entry.get("version") != expected or entry.get("specifiers") != [expected]:
            diagnostics.append(
                f"mise.lock: {tool} version/specifier {entry.get('version')!r}/"
                f"{entry.get('specifiers')!r} differs from mise.toml {expected!r}"
            )
    return diagnostics


def java_workflow_drift(mise_toml: str, workflows: dict[str, str]) -> list[str]:
    """Compare setup-java patch version only where both selectors specify it."""
    try:
        configured = tomllib.loads(mise_toml)["tools"]["java"]
    except (KeyError, tomllib.TOMLDecodeError) as error:
        return [f"mise.toml: unable to read [tools].java ({error})"]
    match = JAVA_MISE_VERSION.search(configured)
    if not match:
        return [f"mise.toml: [tools].java selector {configured!r} has no numeric release version"]
    expected = match.group(1)
    diagnostics = []
    for path, contents in workflows.items():
        versions = [
            (line_number, java_match.group(1))
            for line_number, line in enumerate(contents.splitlines(), start=1)
            if (java_match := JAVA_WORKFLOW_VERSION.match(line))
        ]
        if not versions:
            diagnostics.append(f"{path}: expected an explicit java-version input")
        for line_number, version in versions:
            if version != expected:
                diagnostics.append(
                    f"{path}:{line_number}: Java version {version} differs from Mise release {expected}"
                )
    return diagnostics


def linter_image_drift(mise_toml: str, makefile: str) -> list[str]:
    """Check native Mise linter pins against their digest-pinned Make images."""
    try:
        tools = tomllib.loads(mise_toml)["tools"]
    except (KeyError, tomllib.TOMLDecodeError) as error:
        return [f"mise.toml: unable to read [tools] ({error})"]
    make_vars = {
        match.group(1): match.group(2).strip()
        for line in makefile.splitlines()
        if (match := re.match(r"^([A-Z_]+_IMG)\s*\?=\s*(.+)$", line))
    }
    diagnostics = []
    for tool, make_var in LINTER_IMAGES.items():
        expected = tools.get(tool)
        image = make_vars.get(make_var)
        match = PINNED_IMAGE_VERSION.search(image or "")
        if expected is None:
            diagnostics.append(f"mise.toml: [tools].{tool} is missing")
        elif match is None:
            diagnostics.append(f"Makefile: {make_var} has no versioned digest-pinned image")
        elif match.group(1) != str(expected).removeprefix("v"):
            diagnostics.append(
                f"Makefile: {make_var} image {match.group(1)} differs from mise.toml {tool} {expected}"
            )
    return diagnostics


def self_test() -> None:
    """Prove a deliberately stale Docker pin fails with a useful diagnostic."""
    message = gradle_drift(
        '[tools]\ngradle = "9.9.3"\n',
        {
            "Dockerfile": "FROM gradle:9.9.3-jdk21-noble@sha256:" + "a" * 64
            + "\nCOPY --from=gradle:9.9.3-jdk21-noble /headers /headers"
        },
    )
    expected = (
        "Dockerfile:2: Gradle image 9.9.3-jdk21-noble must use a versioned jdk21-noble tag and sha256 digest"
    )
    if message != [expected]:
        raise AssertionError(f"un-pinned image self-test expected {expected!r}, got {message!r}")
    message = gradle_drift(
        '[tools]\ngradle = "9.9.3"\n',
        {"Dockerfile": "FROM gradle:9.9.1-jdk21-noble@sha256:" + "a" * 64},
    )
    expected = "Dockerfile:1: Gradle image 9.9.1 differs from mise.toml Gradle 9.9.3"
    if message != [expected]:
        raise AssertionError(f"stale image self-test expected {expected!r}, got {message!r}")
    message = gradle_workflow_drift(
        '[tools]\ngradle = "9.9.3"\n',
        {"workflow.yml": '          gradle-version: "9.9.1"'},
    )
    expected = "workflow.yml:1: Gradle version 9.9.1 differs from mise.toml Gradle 9.9.3"
    if message != [expected]:
        raise AssertionError(f"workflow mismatch self-test expected {expected!r}, got {message!r}")
    message = java_workflow_drift(
        '[tools]\njava = "temurin-21.0.8+9.0.LTS"\n',
        {"workflow.yml": '          java-version: "21.0.7"'},
    )
    expected = "workflow.yml:1: Java version 21.0.7 differs from Mise release 21.0.8"
    if message != [expected]:
        raise AssertionError(f"Java mismatch self-test expected {expected!r}, got {message!r}")
    message = linter_image_drift(
        '[tools]\nshellcheck = "0.11.0"\nactionlint = "1.7.12"\n'
        'hadolint = "2.15.1"\nrumdl = "0.3.7"\ntaplo = "0.10.0"\n',
        "\n".join(
            f"{make_var} ?= example/image:{'v' if tool in ('shellcheck', 'hadolint') else ''}"
            f"{version}@sha256:{'b' * 64}"
            for tool, make_var, version in (
                ("shellcheck", "SHELLCHECK_IMG", "0.10.0"),
                ("actionlint", "ACTIONLINT_IMG", "1.7.12"),
                ("hadolint", "HADOLINT_IMG", "2.15.1"),
                ("rumdl", "RUMDL_IMG", "0.3.7"),
                ("taplo", "TAPLO_IMG", "0.10.0"),
            )
        ),
    )
    expected = "Makefile: SHELLCHECK_IMG image 0.10.0 differs from mise.toml shellcheck 0.11.0"
    if message != [expected]:
        raise AssertionError(f"linter mismatch self-test expected {expected!r}, got {message!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="verify a mismatched fixture is rejected")
    args = parser.parse_args()
    if args.self_test:
        self_test()
        print("version-drift mismatch self-test passed")
        return 0

    mise_toml = (ROOT / "mise.toml").read_text(encoding="utf-8")
    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    dockerfiles = {
        str(path): (ROOT / path).read_text(encoding="utf-8")
        for path in GRADLE_DOCKERFILES
        if (ROOT / path).is_file()
    }
    workflows = {
        str(path): (ROOT / path).read_text(encoding="utf-8")
        for path in GRADLE_WORKFLOWS
        if (ROOT / path).is_file()
    }
    java_workflows = {
        str(path): (ROOT / path).read_text(encoding="utf-8")
        for path in JAVA_WORKFLOWS
        if (ROOT / path).is_file()
    }
    diagnostics = gradle_drift(mise_toml, dockerfiles)
    diagnostics.extend(gradle_workflow_drift(mise_toml, workflows))
    diagnostics.extend(java_workflow_drift(mise_toml, java_workflows))
    diagnostics.extend(lock_drift(mise_toml, (ROOT / "mise.lock").read_text(encoding="utf-8")))
    diagnostics.extend(linter_image_drift(mise_toml, makefile))
    missing = [str(path) for path in GRADLE_DOCKERFILES if str(path) not in dockerfiles]
    diagnostics.extend(f"{path}: expected Java Dockerfile is missing" for path in missing)
    missing = [str(path) for path in GRADLE_WORKFLOWS if str(path) not in workflows]
    diagnostics.extend(f"{path}: expected Gradle workflow is missing" for path in missing)
    missing = [str(path) for path in JAVA_WORKFLOWS if str(path) not in java_workflows]
    diagnostics.extend(f"{path}: expected Java workflow is missing" for path in missing)
    if diagnostics:
        print("\n".join(diagnostics), file=sys.stderr)
        return 1
    print("shared native-tool and Docker image versions match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
