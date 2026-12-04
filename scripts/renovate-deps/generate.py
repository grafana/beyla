#!/usr/bin/env python3
"""Trusted, bounded publisher for /generate-reno-deps issue comments."""

from __future__ import annotations
import base64
import hashlib
import io
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

API = "https://api.github.com"
COMMAND = "/generate-reno-deps"
MAX_JSON = 2_000_000
MAX_PATCH = 4_000_000
SHA = re.compile(r"^[0-9a-f]{40}$")


class Refuse(Exception):
    pass


def api(path, token, method="GET", data=None):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        API + path,
        data=body,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    req.add_unredirected_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read(8_000_001), r.headers
    except urllib.error.HTTPError as e:
        raise Refuse(f"GitHub API refused the request ({e.code}).") from e


def json_api(path, token):
    return json.loads(api(path, token)[0])


def check_comment(event, repo, token):
    if event.get("repository", {}).get("full_name") != repo:
        raise Refuse("Comment must be on this repository's PR.")
    issue = event.get("issue", {})
    comment = event.get("comment", {})
    if not issue.get("pull_request") or issue.get("state") != "open":
        raise Refuse("The pull request is not open.")
    if comment.get("body") != COMMAND:
        raise Refuse("Comment must be exactly /generate-reno-deps.")
    actor = comment.get("user", {}).get("login")
    if not actor:
        raise Refuse("Comment author could not be verified.")
    permission = json_api(
        f"/repos/{repo}/collaborators/{urllib.parse.quote(actor, safe='')}/permission",
        token,
    ).get("permission")
    if permission not in {"admin", "maintain", "write"}:
        raise Refuse(
            "The commenter needs repository write, maintain, or admin permission."
        )
    pr = json_api(f"/repos/{repo}/pulls/{issue['number']}", token)
    if pr.get("state") != "open":
        raise Refuse("The pull request is no longer open.")
    base = pr.get("base", {})
    head = pr.get("head", {})
    if head.get("repo", {}).get("full_name") != repo:
        raise Refuse("Fork pull requests are not supported.")
    if base.get("repo", {}).get("full_name") != repo:
        raise Refuse("The PR base must be in this repository.")
    default = json_api(f"/repos/{repo}", token).get("default_branch")
    if not default or head.get("ref") == default:
        raise Refuse("Default-branch PRs are not supported.")
    if head.get("ref", "").startswith("release-") or head.get("ref") == base.get("ref"):
        raise Refuse("Release branches are not supported.")
    sha = head.get("sha", "")
    if not SHA.fullmatch(sha):
        raise Refuse("PR head SHA is invalid.")
    return int(issue["number"]), sha, head["ref"]


def inventory(raw):
    if len(raw) > MAX_JSON:
        raise Refuse("Inventory artifact exceeds the size limit.")
    try:
        value = json.loads(raw)
    except (ValueError, UnicodeDecodeError) as e:
        raise Refuse("Inventory artifact is invalid JSON.") from e
    if not isinstance(value, dict) or set(value) != {"meta", "files", "actionMeta"}:
        raise Refuse("Inventory has an unexpected schema.")
    for key in value:
        part = value[key]
        if not isinstance(part, dict) or len(part) > 10000:
            raise Refuse("Inventory section is invalid or too large.")
    if not all(
        isinstance(k, str) and isinstance(v, dict)
        for section in value.values()
        for k, v in section.items()
    ):
        raise Refuse("Inventory entries are invalid.")
    if not all(
        isinstance(v.get("packageName"), str) and isinstance(v.get("datasource"), str)
        for v in value["meta"].values()
    ):
        raise Refuse("Inventory package metadata is invalid.")
    for path, groups in value["files"].items():
        if path.startswith("/") or "\\" in path or ".." in path.split("/"):
            raise Refuse("Inventory contains an unsafe path.")
        if any(
            not isinstance(group, str)
            or not isinstance(deps, list)
            or len(deps) > 10000
            or not all(isinstance(dep, str) for dep in deps)
            for group, deps in groups.items()
        ):
            raise Refuse("Inventory dependency entries are invalid.")
    if not all(
        isinstance(v.get("packageName"), str) and isinstance(v.get("refKind"), str)
        for v in value["actionMeta"].values()
    ):
        raise Refuse("Inventory action metadata is invalid.")
    return raw


def find_artifact(repo, token, number, sha):
    runs = json_api(
        f"/repos/{repo}/actions/workflows/pull_request.yml/runs?event=pull_request&head_sha={sha}&per_page=100",
        token,
    ).get("workflow_runs", [])
    matches = []
    for r in runs:
        if (
            r.get("path") != ".github/workflows/pull_request.yml"
            or r.get("event") != "pull_request"
            or r.get("head_sha") != sha
        ):
            continue
        repository_id = r.get("repository", {}).get("id")
        if (
            not repository_id
            or r.get("head_repository", {}).get("id") != repository_id
            or not any(p.get("number") == number for p in r.get("pull_requests", []))
        ):
            continue
        matches.append(r)
    if not matches:
        raise Refuse(
            "No normal pull_request.yml run exists for this PR head. Run checks and retry."
        )
    run = max(
        matches,
        key=lambda r: (r.get("run_number", 0), r.get("run_attempt", 0), r.get("id", 0)),
    )
    # Never fall back to an older run or attempt when the newest matching run lacks its artifact.
    if run.get("status") != "completed" or run.get("conclusion") not in {
        "success",
        "failure",
    }:
        raise Refuse(
            "The newest matching PR checks have not completed normally; wait for checks and retry."
        )
    aid = run["id"]
    attempt = run.get("run_attempt", 1)
    artifacts = json_api(
        f"/repos/{repo}/actions/runs/{aid}/artifacts?per_page=100", token
    ).get("artifacts", [])
    artifact = next(
        (
            a
            for a in artifacts
            if a.get("name") == f"renovate-deps-{attempt}"
            and not a.get("expired")
            and a.get("workflow_run", {}).get("id") == aid
            and a.get("workflow_run", {}).get("repository_id")
            == run.get("repository", {}).get("id")
            and a.get("workflow_run", {}).get("head_sha") == sha
            and a.get("workflow_run", {}).get("head_repository_id")
            == a.get("workflow_run", {}).get("repository_id")
        ),
        None,
    )
    if not artifact:
        raise Refuse(
            f"No unexpired renovate-deps artifact for the latest matching run attempt ({attempt}); rerun normal PR checks."
        )
    raw, _ = api(f"/repos/{repo}/actions/artifacts/{artifact['id']}/zip", token)
    if len(raw) > MAX_JSON + MAX_PATCH + 1_000_000:
        raise Refuse("Artifact archive exceeds the size limit.")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as z:
            names = z.namelist()
            if (
                len(names) > 2
                or len(set(names)) != len(names)
                or set(names) != {"renovate-tracked-deps.json", "renovate-deps.patch"}
            ):
                raise Refuse("Artifact must contain exactly the expected root files.")
            if any(
                z.getinfo(n).file_size
                > (MAX_JSON if n.endswith(".json") else MAX_PATCH)
                for n in names
            ):
                raise Refuse("Artifact file exceeds the size limit.")
            data = z.read("renovate-tracked-deps.json")
            patch = (
                z.read("renovate-deps.patch")
                if "renovate-deps.patch" in names
                else None
            )
    except (zipfile.BadZipFile, StopIteration, KeyError) as e:
        raise Refuse("Artifact contents are missing or invalid.") from e
    if len(patch) > MAX_PATCH:
        raise Refuse("Patch exceeds the size limit.")
    patch_lines = patch.decode("utf-8", errors="strict").splitlines()
    if (
        len(patch_lines) < 3
        or patch_lines[:2]
        != [
            "--- a/.github/renovate-tracked-deps.json",
            "+++ b/.github/renovate-tracked-deps.json",
        ]
        or any(line.startswith(("--- ", "+++ ")) for line in patch_lines[2:])
    ):
        raise Refuse("Patch must update only the tracked dependency inventory.")
    digest = artifact.get("digest")
    if digest and digest != "sha256:" + hashlib.sha256(raw).hexdigest():
        raise Refuse("Artifact digest does not match the downloaded archive.")
    inventory(data)  # Validate the untrusted payload, but preserve exact Flint bytes.
    return data, bool(patch and patch.strip()), run


def publish(repo, token, app_token, number, expected, expected_branch, content):
    pr = json_api(f"/repos/{repo}/pulls/{number}", token)
    if (
        pr.get("state") != "open"
        or pr.get("head", {}).get("sha") != expected
        or pr.get("head", {}).get("ref") != expected_branch
        or pr.get("head", {}).get("repo", {}).get("full_name") != repo
    ):
        raise Refuse(
            "PR closed, head changed, or branch identity changed since validation; no commit was made."
        )
    query = "mutation($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input:$input) { commit { oid url } } }"
    inp = {
        "branch": {"repositoryNameWithOwner": repo, "branchName": pr["head"]["ref"]},
        "expectedHeadOid": expected,
        "message": {"headline": "chore: update tracked Renovate dependencies"},
        "fileChanges": {
            "additions": [
                {
                    "path": ".github/renovate-tracked-deps.json",
                    "contents": base64.b64encode(content).decode(),
                }
            ]
        },
    }
    req = urllib.request.Request(
        "https://api.github.com/graphql",
        data=json.dumps({"query": query, "variables": {"input": inp}}).encode(),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/vnd.github+json",
        },
    )
    req.add_unredirected_header("Authorization", "Bearer " + app_token)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    try:
        with urllib.request.build_opener(NoRedirect).open(req, timeout=30) as r:
            result = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise Refuse(f"Commit was not created (GraphQL HTTP {e.code}).") from e
    if result.get("errors"):
        raise Refuse(
            "Commit was not created; GitHub rejected the publish request (check head, branch rules, and app permissions)."
        )
    return result["data"]["createCommitOnBranch"]["commit"]


def main():
    mode = sys.argv[1]
    token = os.environ["GH_TOKEN"]
    repo = os.environ["GITHUB_REPOSITORY"]
    if mode == "check":
        event = json.load(open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8"))
        n, sha, branch = check_comment(event, repo, token)
        content, stale, run = find_artifact(repo, token, n, sha)
        if not stale:
            raise Refuse(
                "Tracked dependency inventory is current; no commit is needed."
            )
        stage = os.path.join(os.environ["RUNNER_TEMP"], "generate-reno-deps")
        os.makedirs(stage, mode=0o700, exist_ok=True)
        open(os.path.join(stage, "inventory.json"), "wb").write(content)
        print(
            f"Ready to publish inventory from PR check run {run['id']} attempt {run.get('run_attempt', 1)} "
            f"for head {sha}; https://github.com/{repo}/pull/{n}"
        )
        open(os.path.join(stage, "meta.json"), "w").write(
            json.dumps({"number": n, "head": sha, "branch": branch})
        )
    elif mode == "publish":
        stage = os.path.join(os.environ["RUNNER_TEMP"], "generate-reno-deps")
        meta = json.load(open(os.path.join(stage, "meta.json"), encoding="utf-8"))
        c = publish(
            repo,
            token,
            os.environ["APP_TOKEN"],
            meta["number"],
            meta["head"],
            meta["branch"],
            inventory(open(os.path.join(stage, "inventory.json"), "rb").read()),
        )
        print(
            f"Created commit {c['oid']}: {c.get('url', '')}\nhttps://github.com/{repo}/pull/{meta['number']}"
        )
    else:
        raise Refuse("Unknown mode.")


if __name__ == "__main__":
    try:
        main()
    except (Refuse, KeyError, ValueError) as e:
        print(f"::error::{e}", file=sys.stderr)
        sys.exit(1)
