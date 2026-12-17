"""pull-request-created-fields-read-back-by-get-pull-request."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pull-request-created-fields-read-back-by-get-pull-request"
GROUP = "pull-requests"
SERVICES = ["codecommit"]

_COMMIT_ID = re.compile(r"[0-9a-f]{40}")


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _seed_branches(cc, repo: str, base: str, topic: str) -> tuple[str, str]:
    """Commit to ``base``, branch ``topic`` from it and commit there; return both head ids."""
    first = cc.create_commit(
        repositoryName=repo,
        branchName=base,
        commitMessage="seed the base branch",
        putFiles=[{"filePath": "notes/base.txt", "fileContent": b"base line\n"}],
    )["commitId"]
    assert _COMMIT_ID.fullmatch(first), f"base commit id has an unexpected form: {first!r}"
    cc.create_branch(repositoryName=repo, branchName=topic, commitId=first)
    second = cc.create_commit(
        repositoryName=repo,
        branchName=topic,
        parentCommitId=first,
        commitMessage="change on the topic branch",
        putFiles=[{"filePath": "notes/topic.txt", "fileContent": b"topic line\n"}],
    )["commitId"]
    assert _COMMIT_ID.fullmatch(second), f"topic commit id has an unexpected form: {second!r}"
    return first, second


@tags("axis:happy-path", "cap:c2", "concern:representation", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """GetPullRequest returns the title, description and branch targets CreatePullRequest set,
    with the source, destination and merge-base commits resolved from the branch heads.
    """
    cc = ctx.client("codecommit")
    repo = ctx.unique_name("sim2real-pr-fields-")
    cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real pull request field read-back",
        tags={"sim2real": "pr-fields"},
    )
    ctx.on_cleanup(
        _teardown(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException")
    )

    base_ref, topic_ref = "refs/heads/trunk", "refs/heads/feature-x"
    base_head, topic_head = _seed_branches(cc, repo, "trunk", "feature-x")

    title = "Add the topic notes"
    description = "Résumé of <b>changes</b> & ünïcode ✓ — line one\nline two"
    created = cc.create_pull_request(
        title=title,
        description=description,
        targets=[{"repositoryName": repo, "sourceReference": topic_ref, "destinationReference": base_ref}],
    )["pullRequest"]
    pr_id = created["pullRequestId"]
    assert re.fullmatch(r"[0-9]+", pr_id or ""), f"pull request id has an unexpected form: {pr_id!r}"

    got = cc.get_pull_request(pullRequestId=pr_id)["pullRequest"]
    assert got["pullRequestId"] == pr_id, f"GetPullRequest answered for {got.get('pullRequestId')!r}"
    assert got.get("title") == title, f"title read back as {got.get('title')!r}, expected {title!r}"
    assert got.get("description") == description, (
        f"description read back as {got.get('description')!r}, expected {description!r}"
    )
    assert got.get("pullRequestStatus") == "OPEN", f"status is {got.get('pullRequestStatus')!r}, expected 'OPEN'"

    targets = got.get("pullRequestTargets") or []
    assert len(targets) == 1, f"expected one target, got {len(targets)}: {targets!r}"
    target = targets[0]
    assert target.get("repositoryName") == repo, f"target repository read back as {target.get('repositoryName')!r}"
    assert target.get("sourceReference") == topic_ref, (
        f"sourceReference read back as {target.get('sourceReference')!r}, expected {topic_ref!r}"
    )
    assert target.get("destinationReference") == base_ref, (
        f"destinationReference read back as {target.get('destinationReference')!r}, expected {base_ref!r}"
    )
    assert target.get("sourceCommit") == topic_head, "sourceCommit is not the head of the source branch"
    assert target.get("destinationCommit") == base_head, "destinationCommit is not the head of the destination branch"
    assert target.get("mergeBase") == base_head, "mergeBase is not the commit the topic branch was cut from"
    merged = (target.get("mergeMetadata") or {}).get("isMerged")
    assert merged is False, f"a freshly created pull request reports isMerged={merged!r}"

    pages = cc.get_paginator("list_pull_requests").paginate(repositoryName=repo, pullRequestStatus="OPEN")
    open_ids = [pid for page in pages for pid in page["pullRequestIds"]]
    assert open_ids == [pr_id], f"open pull requests in the repository are {open_ids!r}, expected only the created one"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
