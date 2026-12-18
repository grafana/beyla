"""Network-free integration coverage for the bounded OBI repair context path."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "adoption"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import obi_adoption_repair as repair
import test_obi_adoption_repair as repair_fixtures
import test_obi_adoption_supervisor_runtime as supervisor_runtime


PR = 123
TARGET = repair_fixtures.TARGET
BASE = repair_fixtures.BASE
HEAD = repair_fixtures.HEAD
TRIGGER_RUN_ID = 7001
SUPERVISOR_RUN_ID = 7002


def _blob_sha(text: str) -> str:
    raw = text.encode("utf-8")
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


class ContextGitHub(repair.GitHub):
    """API-shaped fake that exercises the real collector's identity guards."""

    def __init__(self) -> None:
        super().__init__("grafana/beyla", "test-token")
        self.calls: list[tuple[str, str]] = []
        self.logs: dict[int, bytes] = {
            7101: (
                "=== FAIL: pkg/beyla TestLoadConfigFiles_V2OverV1 (0.01s)\n"
                "panic: dst field .Rust: cannot find field Rust in source\n"
                "pkg/helpers/config/convert.go:115\n"
                "pkg/beyla/config_obi.go:61\n"
            ).encode(),
            7102: (
                "=== FAIL: pkg/webhook TestEmptySelectionClearsInjectorState (0.00s)\n"
                "panic: dst field .Discovery.InferGoServiceNamespace: cannot find field "
                "InferGoServiceNamespace in source\n"
                "pkg/helpers/config/convert.go:115\n"
                "pkg/beyla/config_obi.go:61\n"
            ).encode(),
            7103: b"--- FAIL: pkg/components TestRunBeylaGPUWithoutDiscovery (0.00s)\n",
            7104: b"mise install: hk checksum did not match expected value\n",
        }
        repo_root = Path(__file__).resolve().parents[3]
        first_party_paths = (
            "pkg/beyla/config.go",
            "pkg/beyla/config_obi.go",
            "pkg/services/criteria.go",
            "pkg/helpers/config/convert.go",
            "cmd/k8s-cache/cfg/config.go",
        )
        self.files = {
            path: (repo_root / path).read_text(encoding="utf-8")
            for path in first_party_paths
        }
        self.files.update(
            {
                "vendor/go.opentelemetry.io/obi/pkg/obi/config.go": (
                    "package obi\n"
                    "type Config struct {\n"
                    ' Rust RustConfig `yaml:"-" env:"-"`\n'
                    "}\n"
                    "type RustConfig struct {\n"
                    " Enabled bool\n"
                    "}\n"
                ),
                "vendor/go.opentelemetry.io/obi/pkg/appolly/services/criteria.go": (
                    "package services\n"
                    "type DiscoveryConfig struct {\n"
                    ' InferGoServiceNamespace bool `yaml:"-" env:"-"`\n'
                    "}\n"
                ),
            }
        )
        self.file_shas = {path: _blob_sha(text) for path, text in self.files.items()}
        self.jobs = [
            {
                "id": 7101,
                "name": "Unit test 0 - scripts and 15 others",
                "conclusion": "failure",
                "steps": [{"name": "Run unit tests", "conclusion": "failure"}],
            },
            {
                "id": 7102,
                "name": "Unit test 1 - pkg/webhook/lang and 14 others",
                "conclusion": "failure",
                "steps": [{"name": "Run unit tests", "conclusion": "failure"}],
            },
            {
                "id": 7103,
                "name": "Unit test 2 - pkg/webhook/configmap and 14 others",
                "conclusion": "failure",
                "steps": [{"name": "Run unit tests", "conclusion": "failure"}],
            },
            {
                "id": 7104,
                "name": "Lint",
                "conclusion": "failure",
                "steps": [{"name": "Set up mise", "conclusion": "failure"}],
            },
            {
                "id": 7105,
                "name": "Beyla core CI",
                "conclusion": "failure",
                "steps": [{"name": "Unit tests", "conclusion": "failure"}],
            },
        ]

    def pr(self, number: int) -> dict:
        assert number == PR
        return {
            "number": PR,
            "state": "open",
            "draft": True,
            "base": {"ref": "main", "sha": BASE},
            "head": {
                "ref": repair.managed_branch(TARGET),
                "sha": HEAD,
                "repo": {"full_name": "grafana/beyla"},
            },
            "user": {"login": "grafana-beyla-bot[bot]"},
            "body": f"<!-- grafana-beyla-obi-adoption:v1 target={TARGET} base={BASE} -->",
        }

    def comments(self, number: int) -> list[dict]:
        assert number == PR
        return [
            {
                "body": repair.encode_state_comment(
                    repair_fixtures.status_state(), "OBI adoption status"
                ),
                "user": {
                    "login": repair.TRUSTED_STATUS_LOGIN,
                    "id": repair.TRUSTED_STATUS_ID,
                },
            }
        ]

    def request(self, method: str, path: str, body=None, *, write: bool = False):
        self.calls.append((method, path))
        if method != "GET" or write or body is not None:
            raise AssertionError("collect_context must remain read-only")
        if path == "/commits/main":
            return {"sha": BASE}
        if path == f"/actions/runs/{TRIGGER_RUN_ID}":
            return {
                "event": "pull_request",
                "status": "completed",
                "conclusion": "failure",
                "head_sha": HEAD,
                "head_repository": {"full_name": "grafana/beyla"},
                "pull_requests": [{"number": PR}],
                "run_attempt": 1,
                "name": "Pull request checks",
                "html_url": f"https://github.com/grafana/beyla/actions/runs/{TRIGGER_RUN_ID}",
            }
        if path == f"/actions/runs/{TRIGGER_RUN_ID}/jobs?per_page=100&page=1":
            return {"total_count": len(self.jobs), "jobs": self.jobs}
        raise AssertionError(f"unexpected read-only API request: {method} {path}")

    def contents(self, path: str, ref: str) -> dict:
        self.calls.append(("GET", f"/contents/{path}?ref={ref}"))
        if path == ".obi-src":
            return {
                "type": "submodule",
                "sha": TARGET if ref == HEAD else "9" * 40,
            }
        if path not in self.files:
            raise AssertionError(f"unexpected content request: {path} at {ref}")
        raw = self.files[path].encode("utf-8")
        return {
            "type": "file",
            "encoding": "base64",
            "content": base64.b64encode(raw).decode("ascii"),
            "sha": self.file_shas[path],
        }

    def file_entry(self, path: str, ref: str) -> dict | None:
        del ref
        self.calls.append(("GET", f"/git/tree-entry/{path}"))
        if path not in self.file_shas:
            return None
        return {
            "path": path,
            "type": "blob",
            "mode": "100644",
            "sha": self.file_shas[path],
        }

    def request_bytes(self, path: str, max_bytes: int = 2_000_000) -> bytes:
        self.calls.append(("GET_BYTES", path))
        job_id = int(path.rstrip("/").split("/")[-2])
        if job_id not in self.logs:
            raise AssertionError(f"unexpected job log request {job_id}")
        return self.logs[job_id][: max_bytes + 1]


class CollectContextRuntimeTests(unittest.TestCase):
    def test_real_collector_bounds_five_failure_run_and_supplies_pinned_context(self):
        github = ContextGitHub()
        state = repair_fixtures.status_state()
        context = repair.collect_context(
            github,
            pr_number=PR,
            target_sha=TARGET,
            base_sha=BASE,
            head_sha=HEAD,
            trigger_run_id=TRIGGER_RUN_ID,
            attempt=1,
            max_attempts=2,
            reservation_digest=state["reservation"]["digest"],
        )

        self.assertEqual(context["identity"]["pr_number"], PR)
        self.assertEqual(context["identity"]["target_sha"], TARGET)
        self.assertEqual(context["identity"]["base_sha"], BASE)
        self.assertEqual(context["identity"]["expected_head_sha"], HEAD)
        self.assertEqual(context["identity"]["attempt"], 1)
        self.assertEqual(context["obi"]["target_sha"], TARGET)
        self.assertEqual(context["failure"]["run_id"], TRIGGER_RUN_ID)
        self.assertEqual(len(context["failure"]["jobs"]), repair.MAX_LOG_JOBS)
        self.assertEqual(context["failure"]["omission"]["total_failed_job_count"], 5)
        self.assertEqual(context["failure"]["omission"]["omitted_job_count"], 1)
        self.assertEqual(
            context["failure"]["omission"]["omitted_aggregate_job_count"], 1
        )
        self.assertEqual(
            context["failure"]["omission"]["omitted_job_samples"],
            [{"name": "Beyla core CI", "reason": "aggregate_summary"}],
        )
        log_paths = [path for method, path in github.calls if method == "GET_BYTES"]
        self.assertEqual(len(log_paths), 4)
        self.assertFalse(any(path.endswith("/7105") for path in log_paths))

        rendered_logs = "\n".join(
            line for job in context["failure"]["jobs"] for line in job["excerpt"]
        )
        self.assertIn("dst field .Rust", rendered_logs)
        self.assertIn("dst field .Discovery.InferGoServiceNamespace", rendered_logs)
        self.assertIn("hk checksum did not match", rendered_logs)
        self.assertIn(
            "pkg/services/criteria.go", {f["path"] for f in context["editable_files"]}
        )
        editable = {item["path"]: item for item in context["editable_files"]}
        self.assertIn("pkg/beyla/config.go", editable)
        self.assertIn("pkg/beyla/config_obi.go", editable)
        self.assertIn("pkg/services/criteria.go", editable)
        config_bytes = editable["pkg/beyla/config.go"]["content"].encode("utf-8")
        self.assertGreater(len(config_bytes), 32_000)
        self.assertLessEqual(len(config_bytes), repair.MAX_FILE_BYTES)
        self.assertLessEqual(
            sum(len(repair.canonical_json(item)) for item in context["editable_files"]),
            repair.MAX_CONTEXT_FILE_BYTES,
        )

        references = context["read_only_obi_references"]
        self.assertEqual(len(references), 2)
        self.assertTrue(all(item["editable"] is False for item in references))
        self.assertTrue(all(item["source_head_sha"] == HEAD for item in references))
        declarations = "\n".join(item["declarations"] for item in references)
        self.assertIn('Rust RustConfig `yaml:"-" env:"-"`', declarations)
        self.assertIn("Enabled bool", declarations)
        self.assertIn('InferGoServiceNamespace bool `yaml:"-" env:"-"`', declarations)
        self.assertFalse(
            any(repair.allowed_path(str(item["path"])) for item in references)
        )
        self.assertLessEqual(
            len(repair.canonical_json(context)), repair.MAX_CONTEXT_BYTES
        )
        self.assertFalse(
            any(method != "GET" and method != "GET_BYTES" for method, _ in github.calls)
        )

    def test_finalizer_records_bounded_failure_without_changing_reservation_ledger(
        self,
    ):
        fake = supervisor_runtime.FakeGitHub()
        failing_path = supervisor_runtime.supervisor.REQUIRED_WORKFLOW_PATHS[0]
        fake.conclusions[failing_path] = "failure"
        original = supervisor_runtime.make_state(stage="repairing", used=1)
        supervisor_runtime.attach(fake, original)

        with contextlib.redirect_stdout(io.StringIO()):
            result = supervisor_runtime.reconcile(
                fake,
                worker_finished=True,
                no_repair=True,
                repair_failure_stage="collect_failed",
                repair_supervisor_run_id=SUPERVISOR_RUN_ID,
            )

        updated = repair.extract_state_comment(fake.comment["body"])
        self.assertEqual(result["stage"], "blocked")
        self.assertEqual(
            result["reason"], "repair-context-collection-failed-before-model"
        )
        self.assertEqual(updated["repair_budget"], original["repair_budget"])
        self.assertEqual(updated["head_sha"], original["head_sha"])
        self.assertEqual(updated["base_sha"], original["base_sha"])
        self.assertEqual(updated["deadline_utc"], original["deadline_utc"])
        self.assertEqual(updated["last_repair_failure_stage"], "collect_failed")
        self.assertEqual(updated["last_repair_supervisor_run_id"], SUPERVISOR_RUN_ID)
        self.assertEqual(updated["repair_failed_heads"], [original["head_sha"]])
        self.assertEqual(updated["reservation"], {"attempt": 0, "digest": None})
        self.assertIn(
            f"https://github.com/grafana/beyla/actions/runs/{SUPERVISOR_RUN_ID}",
            fake.comment["body"],
        )


if __name__ == "__main__":
    unittest.main()
