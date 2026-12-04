"""Contract tests for CI's Renovate inventory artifact generation."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / "scripts/ci/check_renovate_deps.sh"
INVENTORY = ".github/renovate-tracked-deps.json"


class CheckRenovateDepsTests(unittest.TestCase):
    def run_helper(self, flint_source: str) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        temp_path = Path(temp.name)
        repo = temp_path / "repo"
        (repo / "scripts/ci").mkdir(parents=True)
        (repo / ".github").mkdir()
        shutil.copy2(HELPER, repo / "scripts/ci/check_renovate_deps.sh")
        (repo / INVENTORY).write_text('{"files": {}}\n', encoding="utf-8")
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "add", INVENTORY], cwd=repo, check=True)
        bin_path = temp_path / "bin"
        bin_path.mkdir()
        flint = bin_path / "flint"
        flint.write_text(flint_source, encoding="utf-8")
        flint.chmod(0o755)

        env = os.environ.copy()
        env.update(
            {
                "PATH": f"{bin_path}{os.pathsep}{env['PATH']}",
                "GITHUB_OUTPUT": str(temp_path / "output"),
                "GITHUB_STEP_SUMMARY": str(temp_path / "summary"),
                "GITHUB_RUN_ATTEMPT": "2",
                "RUNNER_TEMP": str(temp_path / "runner"),
            }
        )
        result = subprocess.run(
            ["bash", str(HELPER)],
            cwd=repo,
            env=env,
            capture_output=True,
            check=False,
            text=True,
        )
        return result, temp_path, repo

    def test_stale_snapshot_creates_applicable_two_file_artifact_and_fails(self) -> None:
        flint = """#!/usr/bin/env python3
import json
import pathlib
import sys

if "--fix" in sys.argv:
    path = pathlib.Path(".github/renovate-tracked-deps.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    data["test-generated-entry"] = {"test": ["test"]}
    path.write_text(json.dumps(data, indent=2) + "\\n", encoding="utf-8")
    print('{"runs":[],"version":"2.1.0"}')
else:
    report = {"runs":[{"results":[{"message":{"text":"ERROR: renovate-tracked-deps.json is out of date."}}]}],"version":"2.1.0"}
    print(json.dumps(report))
    sys.exit(1)
"""
        result, temp, repo = self.run_helper(flint)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual((repo / INVENTORY).read_text(encoding="utf-8"), '{"files": {}}\n')
        self.assertEqual((temp / "output").read_text(encoding="utf-8").strip(), "stale=true")
        self.assertIn("renovate-deps-2", (temp / "summary").read_text(encoding="utf-8"))

        artifact = temp / "runner/renovate-deps"
        self.assertEqual(
            {path.name for path in artifact.iterdir()},
            {"renovate-tracked-deps.json", "renovate-deps.patch"},
        )
        generated = json.loads((artifact / "renovate-tracked-deps.json").read_text())
        self.assertIn("test-generated-entry", generated)
        patch_check = subprocess.run(
            ["git", "apply", "--check", str(artifact / "renovate-deps.patch")],
            cwd=repo,
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(patch_check.returncode, 0, patch_check.stderr)

    def test_checker_failure_does_not_create_stale_artifact(self) -> None:
        flint = """#!/usr/bin/env python3
import json
print(json.dumps({"runs":[{"results":[{"message":{"text":"flint: renovate-deps: failed to fetch dependencies"}}]}],"version":"2.1.0"}))
raise SystemExit(1)
"""
        result, temp, _repo = self.run_helper(flint)
        self.assertEqual(result.returncode, 1)
        self.assertFalse((temp / "output").exists())
        self.assertFalse((temp / "runner/renovate-deps").exists())


if __name__ == "__main__":
    unittest.main()
