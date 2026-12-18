# Release reconciliation

## Read-only release observer

Run the same collector used by CI:

```sh
scripts/release-reconciliation/observer/reconcile.sh
```

Requirements: authenticated `gh` with read-only GitHub API access, `jq`, and Python 3. Set `REPOSITORY=owner/name` to select a repository, or run within a repository recognized by `gh`. The workflow uses only `contents:read` and `actions:read`.

The observer samples Beyla `main` and its pinned `.obi-src` SHA, preparation/tag workflow runs, GitHub releases, and Beyla `release-` refs. It emits deterministic JSON between `BEGIN_RELEASE_RECONCILIATION_REPORT` / `END_RELEASE_RECONCILIATION_REPORT` and appends the same report to the Actions summary. Missing or malformed facts are `unknown`, not success. The report is an observation snapshot, not a resume checkpoint or release decision. Weekly cadence and stable/prerelease policy remain owner decisions.

## Checks

From the repository root:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts/release-reconciliation/tests -p 'test_*.py'
python3 -m py_compile scripts/release-reconciliation/observer/*.py
```

Run `actionlint` on changed workflows and the documented repository lint before publishing changes.
