#!/usr/bin/env python3
"""Contract tests for the explicit Mise-to-Make wrapper registry."""

import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "mise_make_tasks.py"
spec = importlib.util.spec_from_file_location("mise_make_tasks", SCRIPT)
tasks = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(tasks)


class WrapperTests(unittest.TestCase):
    def test_public_registry_is_explicit_and_expands_canonical_oats_suites(self):
        with patch.object(tasks, "makefile_suites", return_value=["sql", "mongo"]):
            registry = tasks.registry()
        self.assertEqual(registry["compile:coverage"][0], "compile-for-coverage")
        self.assertEqual(registry["build"][0], "build-verified-native")
        self.assertEqual(registry["lint"][0], "lint-native")
        self.assertEqual(registry["oats:test:sql"][0], "oats-test-sql")
        self.assertNotIn("//monorepo", registry)
        self.assertNotIn("vendor-obi-generated", {target for target, _ in registry.values()})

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
