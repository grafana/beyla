#!/usr/bin/env python3
"""Contract tests for the explicit Mise-to-Make wrapper registry."""

import importlib.util
import re
import subprocess
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "mise_make_tasks.py"
spec = importlib.util.spec_from_file_location("mise_make_tasks", SCRIPT)
tasks = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(tasks)


class WrapperTests(unittest.TestCase):
    def test_hk_lint_tasks_use_changed_files_and_do_not_stage(self):
        config = tomllib.loads((SCRIPT.parents[1] / "mise.toml").read_text())
        lint = config["tasks"]["lint"]
        fix = config["tasks"]["lint:fix"]
        self.assertIn("hk check", lint["run"])
        self.assertNotIn("--all", lint["run"])
        self.assertIn("hk fix", fix["run"])
        self.assertNotIn("--all", fix["run"])
        self.assertIn("--no-stage", fix["run"])
        root = SCRIPT.parents[1]
        mise_lock = tomllib.loads((root / "mise.lock").read_text())
        hk_version = config["tools"]["hk"]["version"]
        locked_hk = mise_lock["tools"]["hk"][0]
        self.assertEqual(locked_hk["version"], hk_version)
        self.assertIn(hk_version, locked_hk["specifiers"])
        self.assertNotIn("hk", lint.get("tools", {}))
        self.assertNotIn("hk", fix.get("tools", {}))
        pkl_text = (root / "hk.pkl").read_text()
        pkl_package_versions = set(re.findall(r"package://[^\s]+/hk@([^/#]+)", pkl_text))
        pkl_release_versions = set(re.findall(r"package://[^\s]+/download/v([^/]+)/hk@", pkl_text))
        self.assertEqual(pkl_package_versions, {hk_version})
        self.assertEqual(pkl_release_versions, {hk_version})
        self.assertNotIn("renovate-deps", (root / "hk.pkl").read_text())

    def test_public_registry_is_explicit_and_expands_canonical_oats_suites(self):
        with patch.object(tasks, "makefile_suites", return_value=["sql", "mongo"]):
            registry = tasks.registry()
        self.assertEqual(registry["compile:coverage"][0], "compile-for-coverage")
        self.assertEqual(registry["build"][0], "build-verified-native")
        self.assertNotIn("fmt", registry)
        self.assertNotIn("clang:tidy", registry)
        self.assertEqual(registry["oats:test:sql"][0], "oats-test-sql")
        self.assertNotIn("//monorepo", registry)
        self.assertNotIn("vendor-obi-generated", {target for target, _ in registry.values()})

    def test_build_and_verify_dispatch_use_hk_at_lint_slot(self):
        for task in ("build", "build:verified-native", "verify", "verify:native"):
            with self.subTest(task=task), patch.object(tasks, "registry", return_value=tasks.TASKS), patch.object(
                tasks.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
            ) as run:
                self.assertEqual(tasks.dispatch(task, []), 0)
                self.assertIn("VERIFY_NATIVE_LINT=mise run lint", run.call_args.args[0])
        makefile = (SCRIPT.parents[1] / "Makefile").read_text()
        verify = makefile.split("verify-native:", 1)[1].split(".PHONY: all", 1)[0]
        self.assertLess(verify.index("check-bpf2go-version"), verify.index("vendor-obi-native"))
        self.assertLess(verify.index("vendor-obi-native"), verify.index("VERIFY_NATIVE_LINT"))
        self.assertLess(verify.index("VERIFY_NATIVE_LINT"), verify.index("lint-native"))
        self.assertLess(verify.index("lint-native"), verify.index("test"))
        self.assertIn("build: verify", makefile)
        self.assertIn("$(MAKE) lint-native", verify)
        workflow = (SCRIPT.parents[1] / ".github/workflows/pull_request.yml").read_text()
        self.assertIn("make lint-native", workflow)

    def test_hk_failure_is_propagated_without_native_retry(self):
        with patch.object(tasks, "registry", return_value=tasks.TASKS), patch.object(
            tasks.subprocess, "run", return_value=subprocess.CompletedProcess([], 1)
        ) as run:
            self.assertEqual(tasks.dispatch("verify", []), 1)
            self.assertIn("VERIFY_NATIVE_LINT=mise run lint", run.call_args.args[0])

    def test_intel_fallback_only_when_hk_is_absent(self):
        with patch.object(tasks.platform, "system", return_value="Darwin"), patch.object(
            tasks.platform, "machine", return_value="x86_64"
        ), patch.object(tasks.shutil, "which", return_value=None):
            self.assertEqual(tasks.native_lint_override(), "VERIFY_NATIVE_LINT=")
        with patch.object(tasks.platform, "system", return_value="Darwin"), patch.object(
            tasks.platform, "machine", return_value="x86_64"
        ), patch.object(tasks.shutil, "which", return_value="/bin/hk"):
            self.assertEqual(tasks.native_lint_override(), "VERIFY_NATIVE_LINT=mise run lint")
        with patch.object(tasks.platform, "system", return_value="Linux"), patch.object(
            tasks.platform, "machine", return_value="x86_64"
        ), patch.object(tasks.shutil, "which", return_value=None):
            self.assertEqual(tasks.native_lint_override(), "VERIFY_NATIVE_LINT=mise run lint")

    def test_hk_aliases_and_bpf_scope(self):
        config = tomllib.loads((SCRIPT.parents[1] / "mise.toml").read_text())
        self.assertEqual(config["tasks"]["lint:fix"]["alias"], "fmt")
        clang = config["tasks"]["clang:tidy"]["run"]
        self.assertIn("--step clang-tidy", clang)
        pkl = (SCRIPT.parents[1] / "hk.pkl").read_text()
        self.assertIn('glob = List("bpf/**/*.c", "bpf/**/*.h")', pkl)
        self.assertIn('exclude = List("bpf/bpfcore/**")', pkl)

    def test_shard_flags_are_adapted_as_one_make_variable_argument(self):
        with patch.object(tasks, "registry", return_value=tasks.TASKS), patch.object(
            tasks.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
        ) as run:
            self.assertEqual(tasks.dispatch("test:shard", ["--shard-id", "12", "--packages", "./pkg/a ./pkg/b"]), 0)
        self.assertEqual(
            run.call_args.args[0],
            ["make", "--no-print-directory", "run-unit-test-shard", "SHARD_ID=12", "UNIT_TEST_PACKAGES=./pkg/a ./pkg/b"],
        )

    def test_shard_rejects_make_expansion_and_shell_metacharacters(self):
        with self.assertRaises(RuntimeError):
            tasks.dispatch("test:shard", ["--shard-id", "1", "--packages", "$(touch nope)"])

    def test_shard_reads_mise_usage_environment(self):
        with patch.dict("os.environ", {"usage_shard_id": "4", "usage_packages": "./pkg/a ./pkg/b"}), patch.object(
            tasks, "registry", return_value=tasks.TASKS
        ), patch.object(tasks.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(tasks.dispatch("test:shard", []), 0)
        self.assertEqual(run.call_args.args[0][-2:], ["SHARD_ID=4", "UNIT_TEST_PACKAGES=./pkg/a ./pkg/b"])

    def test_dispatch_forwards_regular_arguments_without_shell_interpolation(self):
        with patch.object(tasks, "registry", return_value=tasks.TASKS), patch.object(
            tasks.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)
        ) as run:
            tasks.dispatch("compile", ["BUILD_TAGS=foo bar"])
        self.assertEqual(run.call_args.args[0][-1], "BUILD_TAGS=foo bar")

    def test_generated_task_registry_is_fresh(self):
        self.assertEqual(tasks.OUTPUT.read_text(), tasks.render())


if __name__ == "__main__":
    unittest.main()
