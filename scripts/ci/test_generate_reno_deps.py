import base64
import importlib.util
import io
import json
import zipfile
from pathlib import Path
import unittest
from unittest.mock import patch

PATH = Path(__file__).parents[1] / "renovate-deps" / "generate.py"
spec = importlib.util.spec_from_file_location("generate_reno_deps", PATH)
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)


class CommandTests(unittest.TestCase):
    def event(self, body="/generate-reno-deps"):
        return {
            "repository": {"full_name": "grafana/beyla"},
            "issue": {"number": 5, "state": "open", "pull_request": {"url": "x"}},
            "comment": {"body": body, "user": {"login": "writer"}},
        }

    @patch.object(g, "json_api")
    def test_exact_top_level_comment_and_actual_permission(self, api):
        api.side_effect = [
            {"permission": "write"},
            {
                "state": "open",
                "head": {
                    "sha": "a" * 40,
                    "ref": "feature",
                    "repo": {"full_name": "grafana/beyla"},
                },
                "base": {"ref": "main", "repo": {"full_name": "grafana/beyla"}},
            },
            {"default_branch": "main"},
        ]
        self.assertEqual(
            g.check_comment(self.event(), "grafana/beyla", "token"),
            (5, "a" * 40, "feature"),
        )
        self.assertEqual(api.call_count, 3)

    @patch.object(g, "json_api")
    def test_author_association_is_not_used_and_non_exact_body_refused(self, api):
        with self.assertRaises(g.Refuse):
            g.check_comment(
                self.event(" /generate-reno-deps"), "grafana/beyla", "token"
            )
        api.assert_not_called()

    @patch.object(g, "json_api")
    def test_nonwriter_refused(self, api):
        api.return_value = {"permission": "read"}
        with self.assertRaises(g.Refuse):
            g.check_comment(self.event(), "grafana/beyla", "token")
        self.assertEqual(api.call_count, 1)

    def artifact_zip(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as archive:
            archive.writestr(
                "renovate-tracked-deps.json",
                b'{"meta":{},"files":{},"actionMeta":{}}',
            )
            archive.writestr(
                "renovate-deps.patch",
                "--- a/.github/renovate-tracked-deps.json\n"
                "+++ b/.github/renovate-tracked-deps.json\n"
                "@@ -1 +1 @@\n-old\n+new\n",
            )
        return output.getvalue()

    @patch.object(g, "api")
    @patch.object(g, "json_api")
    def test_selects_same_repo_exact_sha_attempt_artifact(self, json_api, api):
        sha = "a" * 40
        run = {
            "id": 99,
            "run_number": 4,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "failure",
            "path": ".github/workflows/pull_request.yml",
            "event": "pull_request",
            "head_sha": sha,
            "repository": {"id": 1},
            "head_repository": {"id": 1},
            "pull_requests": [{"number": 5}],
        }
        artifact = {
            "id": 7,
            "name": "renovate-deps-2",
            "expired": False,
            "workflow_run": {
                "id": 99,
                "repository_id": 1,
                "head_repository_id": 1,
                "head_sha": sha,
            },
        }
        json_api.side_effect = [{"workflow_runs": [run]}, {"artifacts": [artifact]}]
        api.return_value = (self.artifact_zip(), {})
        content, stale, selected = g.find_artifact("grafana/beyla", "token", 5, sha)
        self.assertTrue(stale)
        self.assertEqual(content, b'{"meta":{},"files":{},"actionMeta":{}}')
        self.assertEqual(selected["id"], 99)

    @patch.object(g, "api")
    @patch.object(g, "json_api")
    def test_missing_latest_attempt_artifact_does_not_fall_back(self, json_api, api):
        run = {
            "id": 99,
            "run_number": 4,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "failure",
            "path": ".github/workflows/pull_request.yml",
            "event": "pull_request",
            "head_sha": "a" * 40,
            "repository": {"id": 1},
            "head_repository": {"id": 1},
            "pull_requests": [{"number": 5}],
        }
        json_api.side_effect = [{"workflow_runs": [run]}, {"artifacts": []}]
        with self.assertRaisesRegex(g.Refuse, "latest matching run attempt"):
            g.find_artifact("grafana/beyla", "token", 5, "a" * 40)
        api.assert_not_called()

    @patch.object(g, "api")
    @patch.object(g.urllib.request, "build_opener")
    @patch.object(g, "json_api")
    def test_publish_uses_exact_head_cas_and_inventory_only(
        self, json_api, opener, api
    ):
        json_api.return_value = {
            "state": "open",
            "head": {
                "sha": "a" * 40,
                "ref": "feature",
                "repo": {"full_name": "grafana/beyla"},
            },
        }
        response = unittest.mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(
            {
                "data": {
                    "createCommitOnBranch": {"commit": {"oid": "b" * 40, "url": "url"}}
                }
            }
        ).encode()
        opener.return_value.open.return_value = response
        content = b'{"meta":{},"files":{},"actionMeta":{}}'
        result = g.publish(
            "grafana/beyla", "read-token", "app-token", 5, "a" * 40, "feature", content
        )
        request = opener.return_value.open.call_args.args[0]
        payload = json.loads(request.data)
        input_value = payload["variables"]["input"]
        self.assertEqual(input_value["expectedHeadOid"], "a" * 40)
        self.assertEqual(input_value["branch"]["branchName"], "feature")
        self.assertEqual(
            input_value["fileChanges"]["additions"],
            [
                {
                    "path": ".github/renovate-tracked-deps.json",
                    "contents": base64.b64encode(content).decode(),
                }
            ],
        )
        self.assertEqual(result["oid"], "b" * 40)

    @patch.object(g.urllib.request, "build_opener")
    @patch.object(g, "json_api")
    def test_publish_refuses_stale_head_before_graphql(self, json_api, opener):
        json_api.return_value = {
            "state": "open",
            "head": {
                "sha": "c" * 40,
                "ref": "feature",
                "repo": {"full_name": "grafana/beyla"},
            },
        }
        with self.assertRaisesRegex(g.Refuse, "head changed"):
            g.publish(
                "grafana/beyla",
                "read-token",
                "app-token",
                5,
                "a" * 40,
                "feature",
                b"{}",
            )
        opener.assert_not_called()

    def test_inventory_schema_and_size_are_bounded(self):
        raw = b'{"meta":{},"files":{},"actionMeta":{}}'
        self.assertEqual(g.inventory(raw), raw)
        with self.assertRaises(g.Refuse):
            g.inventory(b'{"unexpected":{}}')
        with self.assertRaises(g.Refuse):
            g.inventory(b" " * (g.MAX_JSON + 1))


if __name__ == "__main__":
    unittest.main()
